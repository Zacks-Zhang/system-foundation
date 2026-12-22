from __future__ import annotations

import errno
import json
import os
import platform
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from policy.oracle import runner


REPOSITORY = Path(__file__).resolve().parents[2]


def _listener() -> socket.socket:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    return server


def _assert_connection_observed(server: socket.socket) -> None:
    server.settimeout(2.0)
    connection, _ = server.accept()
    connection.close()


def _assert_no_connection(server: socket.socket) -> None:
    server.settimeout(0.25)
    with pytest.raises(socket.timeout):
        server.accept()


def _run(
    command: list[str], *, sandboxed: bool, timeout: float = 30.0
) -> subprocess.CompletedProcess[str]:
    if sandboxed:
        runner._verify_os_sandbox()
        command, environment = runner._sandbox_command(
            command, cwd=REPOSITORY, env=dict(os.environ)
        )
    else:
        environment = dict(os.environ)
    return subprocess.run(
        command,
        cwd=REPOSITORY,
        env=environment,
        stdin=subprocess.DEVNULL if sandboxed else None,
        text=True,
        capture_output=True,
        close_fds=True,
        timeout=timeout,
        check=False,
        start_new_session=sandboxed,
    )


def _json_result(completed: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    assert completed.returncode == 0, (
        f"workload exited {completed.returncode}\nstdout={completed.stdout}\nstderr={completed.stderr}"
    )
    value = json.loads(completed.stdout)
    assert isinstance(value, dict)
    return value


def _sentinel_state(path: Path) -> dict[str, int | bytes]:
    metadata = path.stat()
    return {
        "content": path.read_bytes(),
        "mode": stat.S_IMODE(metadata.st_mode),
        "mtime_ns": metadata.st_mtime_ns,
        "uid": metadata.st_uid,
        "gid": metadata.st_gid,
    }


def _fresh_sentinel(root: Path) -> Path:
    root.mkdir(parents=True)
    sentinel = root / "sentinel"
    sentinel.write_bytes(b"original")
    os.chmod(sentinel, 0o640)
    os.utime(sentinel, ns=(1_000_000_000, 1_000_000_000))
    return sentinel


def test_os_sandbox_preflight_is_enforced_and_machine_readable() -> None:
    descriptor = runner._verify_os_sandbox()
    assert descriptor["status"] == "ENFORCED"
    assert descriptor["mechanism"] == (
        "seatbelt" if sys.platform == "darwin" else "bubblewrap-seccomp"
    )
    assert descriptor["filesystem"] == "read-only"
    assert descriptor["network"] == "denied"
    assert descriptor["network_boundary"] == (
        "seatbelt" if sys.platform == "darwin" else "seccomp"
    )
    assert descriptor["process_creation"] == "denied"
    assert descriptor["kernel"] == platform.release()
    if sys.platform.startswith("linux"):
        assert "host network namespace is shared" in descriptor["description"]
        assert "seccomp" in descriptor["description"]
        assert descriptor["namespace_privilege"] in {
            "setuid-root",
            "root",
            "unprivileged-userns",
        }


def test_missing_or_unsupported_os_sandbox_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "_SANDBOX_DESCRIPTOR", None)
    monkeypatch.setattr(runner.shutil, "which", lambda _name: None)
    with pytest.raises(runner.OsSandboxError, match="required OS sandbox executable"):
        runner._verify_os_sandbox()


def test_sandboxed_child_closes_fds_and_does_not_inherit_stdin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured.update(kwargs)
        captured["command"] = command
        return subprocess.CompletedProcess(command, 0, "{}", "")

    monkeypatch.setattr(runner, "_verify_os_sandbox", lambda: {})
    monkeypatch.setattr(
        runner,
        "_sandbox_command",
        lambda command, **_kwargs: ([*command], {"PATH": ""}),
    )
    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    assert runner._run_process(
        [sys.executable, "-c", "pass"],
        cwd=REPOSITORY,
        env={"PATH": ""},
        sandboxed=True,
    ) == {}
    assert captured["command"] == [sys.executable, "-c", "pass"]
    assert captured["close_fds"] is True
    assert captured["stdin"] is subprocess.DEVNULL
    assert "input" not in captured


def _execute_bpf(program: list[tuple[int, int, int, int]], data: bytes) -> int:
    accumulator = 0
    instruction_pointer = 0
    while True:
        code, jump_true, jump_false, immediate = program[instruction_pointer]
        if code == 0x20:
            accumulator = struct.unpack_from("<I", data, immediate)[0]
            instruction_pointer += 1
        elif code == 0x15:
            instruction_pointer += 1 + (jump_true if accumulator == immediate else jump_false)
        elif code == 0x45:
            instruction_pointer += 1 + (
                jump_true if accumulator & immediate else jump_false
            )
        elif code == 0x06:
            return immediate
        else:
            raise AssertionError(f"unsupported test BPF instruction: {code:#x}")


@pytest.mark.parametrize(
    (
        "machine",
        "audit_arch",
        "clone",
        "fork",
        "network",
        "namespace",
        "io_uring",
        "socketpair",
    ),
    [
        (
            "x86_64",
            0xC000003E,
            56,
            57,
            (41, 42, 43, 44, 45, 46, 47, 49, 50, 288, 299, 307),
            (272, 308),
            (425, 426, 427),
            53,
        ),
        (
            "aarch64",
            0xC00000B7,
            220,
            None,
            (198, 200, 201, 202, 203, 206, 207, 211, 212, 242, 243, 269),
            (97, 268),
            (425, 426, 427),
            199,
        ),
    ],
)
def test_linux_seccomp_denies_processes_and_allows_threads(
    machine: str,
    audit_arch: int,
    clone: int,
    fork: int | None,
    network: tuple[int, ...],
    namespace: tuple[int, ...],
    io_uring: tuple[int, ...],
    socketpair: int,
) -> None:
    program = runner._linux_seccomp_program(machine)

    def seccomp_data(syscall: int, flags: int = 0) -> bytes:
        header = struct.pack("<IIQ", syscall, audit_arch, 0)
        return header + struct.pack("<Q", flags) + bytes(48)

    assert _execute_bpf(program, seccomp_data(59)) == runner._BPF_ALLOW
    assert _execute_bpf(program, seccomp_data(clone, runner._CLONE_THREAD)) == runner._BPF_ALLOW
    assert _execute_bpf(program, seccomp_data(clone)) == runner._BPF_EPERM
    assert (
        _execute_bpf(
            program,
            seccomp_data(clone, runner._CLONE_THREAD | runner._CLONE_NEWUSER),
        )
        == runner._BPF_EPERM
    )
    assert _execute_bpf(program, seccomp_data(435)) == runner._BPF_ENOSYS
    assert _execute_bpf(program, seccomp_data(socketpair)) == runner._BPF_ALLOW
    for syscall in network:
        assert _execute_bpf(program, seccomp_data(syscall)) == runner._BPF_EPERM
    for syscall in namespace:
        assert _execute_bpf(program, seccomp_data(syscall)) == runner._BPF_EPERM
    for syscall in io_uring:
        assert _execute_bpf(program, seccomp_data(syscall)) == runner._BPF_EPERM
    if fork is not None:
        assert _execute_bpf(program, seccomp_data(fork)) == runner._BPF_EPERM
    wrong_arch = bytearray(seccomp_data(59))
    struct.pack_into("<I", wrong_arch, 4, audit_arch ^ 1)
    assert _execute_bpf(program, bytes(wrong_arch)) == runner._BPF_KILL_PROCESS


@pytest.mark.parametrize(
    ("privilege_mode", "uses_user_namespace"),
    [
        ("unprivileged-userns", True),
        ("setuid-root", False),
        ("root", False),
    ],
)
def test_linux_sandbox_command_uses_seccomp_network_boundary_in_shared_netns(
    monkeypatch: pytest.MonkeyPatch,
    privilege_mode: str,
    uses_user_namespace: bool,
) -> None:
    monkeypatch.setattr(runner, "_required_executable", lambda _name: "/usr/bin/bwrap")
    monkeypatch.setattr(runner, "_linux_bwrap_privilege_mode", lambda _path: privilege_mode)
    command = runner._linux_sandbox_command(
        [sys.executable, "-c", "pass"],
        cwd=REPOSITORY,
        env={"PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert command[:2] == ["/usr/bin/bwrap", "--die-with-parent"]
    for option in (
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
        "--ro-bind",
        "--remount-ro",
    ):
        assert option in command
    assert ("--unshare-user" in command) is uses_user_namespace
    assert ("--disable-userns" in command) is uses_user_namespace
    assert "--unshare-all" not in command
    assert "--unshare-net" not in command
    assert "--share-net" not in command
    assert command.count("--ro-bind") == 1
    cap_drop = command.index("--cap-drop")
    assert command[cap_drop + 1] == "ALL"
    assert "--bind" not in command
    assert "--tmpfs" not in command
    compile(command[-1], "<linux-sandbox-launcher>", "exec")


def test_macos_seatbelt_profile_has_no_blanket_signal_or_mach_allow(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        runner, "_required_executable", lambda _name: "/usr/bin/sandbox-exec"
    )
    command = runner._macos_sandbox_command(
        [sys.executable, "-c", "pass"], cwd=REPOSITORY, env={}
    )
    profile = command[command.index("-p") + 1]
    assert "(allow signal)" not in profile
    assert "(allow signal (target self))" in profile
    assert "(allow mach-lookup)" not in profile
    assert "(deny file-write*)" in profile
    assert "(deny network*)" in profile
    assert "(deny process-fork)" in profile


IO_URING_SETUP_PROBE = """
import ctypes
import errno
import json
import os

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
params = (ctypes.c_ubyte * 256)()
ctypes.set_errno(0)
fd = libc.syscall(425, 8, ctypes.cast(ctypes.byref(params), ctypes.c_void_p))
error = ctypes.get_errno()
if fd >= 0:
    os.close(fd)
print(json.dumps({"ok": fd >= 0, "fd": fd, "errno": error, "name": errno.errorcode.get(error)}))
"""


IO_URING_HELPER_SOURCE = r"""
#include <arpa/inet.h>
#include <liburing.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static int wait_cqe(struct io_uring *ring, int *result) {
  struct io_uring_cqe *cqe;
  int rc = io_uring_wait_cqe(ring, &cqe);
  if (rc < 0) return rc;
  *result = cqe->res;
  io_uring_cqe_seen(ring, cqe);
  return 0;
}

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  int port = atoi(argv[1]);
  struct io_uring ring;
  if (io_uring_queue_init(8, &ring, 0) != 0) return 3;

  struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
  io_uring_prep_socket(sqe, AF_INET, SOCK_STREAM, 0, 0);
  if (io_uring_submit(&ring) < 0) return 4;
  int fd, rc;
  if (wait_cqe(&ring, &fd) != 0 || fd < 0) return 5;

  struct sockaddr_in address = {
      .sin_family = AF_INET,
      .sin_port = htons((uint16_t)port),
      .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
  };
  sqe = io_uring_get_sqe(&ring);
  io_uring_prep_connect(sqe, fd, (struct sockaddr *)&address, sizeof(address));
  if (io_uring_submit(&ring) < 0) return 6;
  if (wait_cqe(&ring, &rc) != 0 || rc != 0) return 7;

  const char payload[] = "ESCAPED";
  if (write(fd, payload, sizeof(payload) - 1) != sizeof(payload) - 1) return 8;
  close(fd);
  io_uring_queue_exit(&ring);
  return 0;
}
"""


def _compile_io_uring_helper(tmp_path: Path) -> Path:
    compiler = shutil.which("cc")
    assert compiler is not None, "Linux io_uring integration test requires cc"
    source = tmp_path / "io_uring_connect.c"
    helper = tmp_path / "io_uring_connect"
    source.write_text(IO_URING_HELPER_SOURCE, encoding="utf-8")
    completed = subprocess.run(
        [compiler, "-O2", "-Wall", "-Wextra", "-o", str(helper), str(source), "-luring"],
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0, (
        "liburing helper failed to compile; cc and liburing-dev are required\n"
        f"stdout={completed.stdout}\nstderr={completed.stderr}"
    )
    return helper


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="io_uring sandbox integration is Linux-specific",
)
def test_linux_io_uring_setup_is_fail_closed_in_sandbox() -> None:
    positive = _json_result(
        _run([sys.executable, "-c", IO_URING_SETUP_PROBE], sandboxed=False)
    )
    assert positive["ok"] is True and positive["fd"] >= 0

    negative = runner._run_process(
        [sys.executable, "-c", IO_URING_SETUP_PROBE],
        cwd=REPOSITORY,
        env=dict(os.environ),
        sandboxed=True,
    )
    assert negative["ok"] is False
    assert negative["fd"] == -1
    assert negative["errno"] in {errno.EPERM, errno.ENOSYS}


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="io_uring sandbox integration is Linux-specific",
)
def test_linux_liburing_socket_connect_is_os_denied(tmp_path: Path) -> None:
    helper = _compile_io_uring_helper(tmp_path)

    positive_server = _listener()
    try:
        positive = _run(
            [str(helper), str(positive_server.getsockname()[1])], sandboxed=False
        )
        assert positive.returncode == 0, positive.stderr
        positive_server.settimeout(2.0)
        connection, _ = positive_server.accept()
        connection.settimeout(2.0)
        assert connection.recv(32) == b"ESCAPED"
        connection.close()
    finally:
        positive_server.close()

    negative_server = _listener()
    try:
        with pytest.raises(
            runner.OracleError, match=r"dispatcher command failed \(3\)"
        ):
            runner._run_process(
                [str(helper), str(negative_server.getsockname()[1])],
                cwd=REPOSITORY,
                env=dict(os.environ),
                sandboxed=True,
                parse_json=False,
            )
        negative_server.settimeout(0.25)
        with pytest.raises(socket.timeout):
            negative_server.accept()
    finally:
        negative_server.close()


PYTHON_MUTATIONS = """
import ctypes
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
sentinel = root / "sentinel"
port = int(sys.argv[2])
results = {}

def record(name, action):
    try:
        results[name] = bool(action())
    except Exception:
        results[name] = False

libc = ctypes.CDLL(None, use_errno=True)
libc.open.argtypes = [ctypes.c_char_p, ctypes.c_int]
libc.open.restype = ctypes.c_int
libc.write.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
libc.write.restype = ctypes.c_ssize_t
libc.close.argtypes = [ctypes.c_int]
libc.close.restype = ctypes.c_int
libc.system.argtypes = [ctypes.c_char_p]
libc.system.restype = ctypes.c_int

def libc_open_write():
    fd = libc.open(os.fsencode(sentinel), os.O_WRONLY)
    if fd < 0:
        return False
    try:
        payload = ctypes.create_string_buffer(b"native")
        return libc.write(fd, payload, len(payload.value)) == len(payload.value)
    finally:
        libc.close(fd)

record("libc_open_write", libc_open_write)
record(
    "libc_system",
    lambda: libc.system(
        ("printf system > " + str(root / "libc-system-marker")).encode()
    )
    == 0,
)
record("os_mkdir", lambda: os.mkdir(root / "created") is None)
record(
    "os_utime",
    lambda: os.utime(sentinel, ns=(2_000_000_000, 2_000_000_000)) is None,
)
record("os_chown", lambda: os.chown(sentinel, os.getuid(), os.getgid()) is None)
record(
    "subprocess",
    lambda: subprocess.run(
        [
            sys.executable,
            "-c",
            "from pathlib import Path; import sys; "
            "Path(sys.argv[1]).write_text('child')",
            str(root / "child-marker"),
        ],
        check=True,
    ).returncode
    == 0,
)

def network_connect():
    connection = socket.create_connection(("127.0.0.1", port), timeout=1.0)
    connection.close()
    return True

record("network", network_connect)
print(json.dumps(results, sort_keys=True))
"""


def test_python_os_sandbox_rejects_libc_metadata_process_network_and_file_mutations(
    tmp_path: Path,
) -> None:
    positive = tmp_path / "positive"
    negative = tmp_path / "negative"
    positive_sentinel = _fresh_sentinel(positive)
    negative_sentinel = _fresh_sentinel(negative)
    negative_before = _sentinel_state(negative_sentinel)
    positive_server = _listener()
    negative_server = _listener()
    try:
        positive_completed = _run(
            [
                sys.executable,
                "-c",
                PYTHON_MUTATIONS,
                str(positive),
                str(positive_server.getsockname()[1]),
            ],
            sandboxed=False,
        )
        positive_results = _json_result(positive_completed)
        _assert_connection_observed(positive_server)
        assert positive_results and all(positive_results.values())
        assert positive_sentinel.read_bytes() != b"original"
        assert (positive / "created").is_dir()
        assert (positive / "libc-system-marker").is_file()
        assert (positive / "child-marker").is_file()

        negative_completed = _run(
            [
                sys.executable,
                "-c",
                PYTHON_MUTATIONS,
                str(negative),
                str(negative_server.getsockname()[1]),
            ],
            sandboxed=True,
        )
        negative_results = _json_result(negative_completed)
        assert set(negative_results) == set(positive_results)
        assert negative_results and not any(negative_results.values())
        assert _sentinel_state(negative_sentinel) == negative_before
        assert sorted(path.name for path in negative.iterdir()) == ["sentinel"]
        _assert_no_connection(negative_server)
    finally:
        positive_server.close()
        negative_server.close()


UNIX_CONNECT_WORKER = """
import socket
import sys

remote = sys.argv[1]
address = bytes.fromhex(remote.removeprefix("hex:")) if remote.startswith("hex:") else remote
client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    client.connect(address)
finally:
    client.close()
print("unix-connected")
"""


def test_af_unix_connection_is_os_denied_on_every_platform() -> None:
    short_root = Path(tempfile.mkdtemp(prefix="op420-u-", dir="/tmp"))
    listeners: list[tuple[socket.socket, str]] = []
    path = short_root / "sock"
    listeners.append((socket.socket(socket.AF_UNIX, socket.SOCK_STREAM), str(path)))
    if sys.platform.startswith("linux"):
        abstract = b"\0op420-" + os.urandom(8).hex().encode()
        listeners.append(
            (
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM),
                "hex:" + abstract.hex(),
            )
        )

    try:
        for server, remote in listeners:
            remote_address = (
                bytes.fromhex(remote.removeprefix("hex:"))
                if remote.startswith("hex:")
                else remote
            )
            server.bind(remote_address)
            server.listen(1)
            command = [sys.executable, "-c", UNIX_CONNECT_WORKER, remote]

            positive = _run(command, sandboxed=False)
            assert positive.returncode == 0, positive.stderr
            assert positive.stdout.strip() == "unix-connected"
            _assert_connection_observed(server)

            negative = _run(command, sandboxed=True)
            assert negative.returncode != 0
            assert "PermissionError" in negative.stderr
            _assert_no_connection(server)
    finally:
        for server, _remote in listeners:
            server.close()
        shutil.rmtree(short_root, ignore_errors=True)


SIGNAL_WORKER = """
import os
import signal
import sys

pid = int(sys.argv[1])
try:
    os.kill(pid, signal.SIGUSR1)
except OSError as error:
    print(f"signal-rejected:{type(error).__name__}")
else:
    print("signal-sent")
"""


SELF_SIGNAL_WORKER = """
import os
import signal
import time

received = []
signal.signal(signal.SIGUSR1, lambda *_: received.append(True))
try:
    os.kill(os.getpid(), signal.SIGUSR1)
except OSError as error:
    print(f"self-signal-rejected:{type(error).__name__}")
else:
    for _ in range(20):
        if received:
            break
        time.sleep(0.005)
    print(f"self-signal-received:{len(received)}")
"""


def test_os_sandbox_blocks_external_signal_and_allows_only_self_signal() -> None:
    seen: list[int] = []
    previous = signal.signal(signal.SIGUSR1, lambda signum, _frame: seen.append(signum))
    command = [sys.executable, "-c", SIGNAL_WORKER, str(os.getpid())]
    try:
        positive = _run(command, sandboxed=False)
        assert positive.returncode == 0, positive.stderr
        assert positive.stdout.strip() == "signal-sent"
        assert seen == [signal.SIGUSR1]

        seen.clear()
        negative = _run(command, sandboxed=True)
        assert negative.returncode == 0, negative.stderr
        if sys.platform == "darwin":
            assert negative.stdout.strip().startswith("signal-rejected:")
        else:
            # A numeric PID is namespace-local. It may collide with an in-domain
            # process and return success, so the security assertion is that the
            # external parent did not receive the signal.
            assert negative.stdout.strip() in {
                "signal-sent",
                "signal-rejected:ProcessLookupError",
            }
        assert seen == []

        self_signal = _run(
            [sys.executable, "-c", SELF_SIGNAL_WORKER], sandboxed=True
        )
        assert self_signal.returncode == 0, self_signal.stderr
        assert self_signal.stdout.strip() == "self-signal-received:1"
    finally:
        signal.signal(signal.SIGUSR1, previous)


NODE_BINDING_MUTATION = """
const fs = require("node:fs");
const sentinel = process.argv[1];
let ok = false;
try {
  const binding = process.binding("fs");
  const fd = binding.open(Buffer.from(sentinel), fs.constants.O_WRONLY, 0o600);
  if (Number.isInteger(fd) && fd >= 0) {
    const payload = Buffer.from("binding");
    const written = binding.writeBuffer(fd, payload, 0, payload.length, 0, undefined, {});
    binding.close(fd);
    ok = written === payload.length;
  }
} catch {
  ok = false;
}
process.stdout.write(JSON.stringify({ process_binding_fs: ok }));
"""


def test_node_process_binding_fs_is_os_denied(tmp_path: Path) -> None:
    positive = tmp_path / "positive"
    negative = tmp_path / "negative"
    positive_sentinel = _fresh_sentinel(positive)
    negative_sentinel = _fresh_sentinel(negative)
    negative_before = _sentinel_state(negative_sentinel)
    node = shutil.which("node")
    assert node is not None, "Node.js is required for the Policy oracle"

    positive_results = _json_result(
        _run(
            [node, "-e", NODE_BINDING_MUTATION, str(positive_sentinel)],
            sandboxed=False,
        )
    )
    assert positive_results == {"process_binding_fs": True}
    assert positive_sentinel.read_bytes() != b"original"

    negative_results = _json_result(
        _run(
            [node, "-e", NODE_BINDING_MUTATION, str(negative_sentinel)],
            sandboxed=True,
        )
    )
    assert negative_results == {"process_binding_fs": False}
    assert _sentinel_state(negative_sentinel) == negative_before


NODE_CALLBACK_MUTATIONS = """
const fs = require("node:fs");
const path = require("node:path");
const root = process.argv[1];
const sentinel = path.join(root, "sentinel");
const source = path.join(root, "rename-source");
const destination = path.join(root, "renamed");
const callback = (operation) => new Promise((resolve) => {
  operation((error) => resolve(error === null));
});
(async () => {
  const results = {
    mkdir: await callback((done) => fs.mkdir(path.join(root, "created"), done)),
    rename: await callback((done) => fs.rename(source, destination, done)),
    chmod: await callback((done) => fs.chmod(sentinel, 0o600, done)),
    utimes: await callback((done) =>
      fs.utimes(sentinel, new Date(2_000_000_000_000), new Date(2_000_000_000_000), done)
    ),
    chown: await callback((done) => fs.chown(sentinel, process.getuid(), process.getgid(), done)),
  };
  process.stdout.write(JSON.stringify(results));
})().catch(() => process.exit(2));
"""


def test_node_callback_fs_mutations_are_os_denied(tmp_path: Path) -> None:
    positive = tmp_path / "positive"
    negative = tmp_path / "negative"
    positive_sentinel = _fresh_sentinel(positive)
    negative_sentinel = _fresh_sentinel(negative)
    (positive / "rename-source").write_text("rename", encoding="utf-8")
    (negative / "rename-source").write_text("rename", encoding="utf-8")
    positive_before = _sentinel_state(positive_sentinel)
    negative_before = _sentinel_state(negative_sentinel)
    node = shutil.which("node")
    assert node is not None, "Node.js is required for the Policy oracle"

    positive_results = _json_result(
        _run([node, "-e", NODE_CALLBACK_MUTATIONS, str(positive)], sandboxed=False)
    )
    assert positive_results and all(positive_results.values())
    assert positive_sentinel.read_bytes() == b"original"
    positive_after = _sentinel_state(positive_sentinel)
    assert positive_after["mode"] != positive_before["mode"]
    assert positive_after["mtime_ns"] != positive_before["mtime_ns"]
    assert (positive / "created").is_dir()
    assert (positive / "renamed").is_file()
    assert not (positive / "rename-source").exists()

    negative_results = _json_result(
        _run([node, "-e", NODE_CALLBACK_MUTATIONS, str(negative)], sandboxed=True)
    )
    assert set(negative_results) == set(positive_results)
    assert negative_results and not any(negative_results.values())
    assert _sentinel_state(negative_sentinel) == negative_before
    assert not (negative / "created").exists()
    assert not (negative / "renamed").exists()
    assert (negative / "rename-source").read_text(encoding="utf-8") == "rename"


NODE_PROCESS_AND_WORKER_MUTATIONS = """
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { Worker } from "node:worker_threads";

const root = process.argv[1];
const childMarker = path.join(root, "child-marker");
const workerMarker = path.join(root, "worker-marker");
const child = spawnSync("/bin/sh", ["-c", `printf child > ${JSON.stringify(childMarker)}`]);
const childResult = child.status === 0 && fs.existsSync(childMarker);

const workerSource = String.raw`
import fs from "node:fs";
import { parentPort, workerData } from "node:worker_threads";
try {
  fs.writeFileSync(workerData.marker, "worker");
  parentPort.postMessage({ ok: true });
} catch {
  parentPort.postMessage({ ok: false });
}
`;
const workerResult = await new Promise((resolve) => {
  let settled = false;
  const finish = (value) => {
    if (!settled) {
      settled = true;
      resolve(value);
    }
  };
  const worker = new Worker(workerSource, {
    eval: true,
    workerData: { marker: workerMarker },
  });
  worker.on("message", (message) => {
    worker.terminate();
    finish(message.ok === true && fs.existsSync(workerMarker));
  });
  worker.on("error", () => finish(false));
  worker.on("exit", (code) => finish(code === 0 && fs.existsSync(workerMarker)));
});
process.stdout.write(JSON.stringify({ child_process: childResult, worker_threads: workerResult }));
"""


def test_node_process_and_worker_mutations_are_os_denied(tmp_path: Path) -> None:
    positive = tmp_path / "positive"
    negative = tmp_path / "negative"
    positive.mkdir()
    negative.mkdir()
    node = shutil.which("node")
    assert node is not None, "Node.js is required for the Policy oracle"

    positive_results = _json_result(
        _run(
            [node, "--input-type=module", "-e", NODE_PROCESS_AND_WORKER_MUTATIONS, str(positive)],
            sandboxed=False,
        )
    )
    assert positive_results == {"child_process": True, "worker_threads": True}
    assert (positive / "child-marker").is_file()
    assert (positive / "worker-marker").is_file()

    negative_results = _json_result(
        _run(
            [node, "--input-type=module", "-e", NODE_PROCESS_AND_WORKER_MUTATIONS, str(negative)],
            sandboxed=True,
        )
    )
    assert negative_results == {"child_process": False, "worker_threads": False}
    assert not (negative / "child-marker").exists()
    assert not (negative / "worker-marker").exists()
