from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

ORACLE_ROOT = Path(__file__).resolve().parent
REPOSITORY = ORACLE_ROOT.parents[2]
if str(ORACLE_ROOT) not in sys.path:
    sys.path.insert(0, str(ORACLE_ROOT))

from reference_evaluator import (
    evaluate_budget,
    evaluate_priority,
    evaluate_raw_json,
    evaluate_s05_04_outcome,
    evaluate_s05_05_outcome,
    parse_raw_json,
)

EXPECTED_CASE_FILES = {
    "budgets.json",
    "current-policy-vectors.json",
    "error-priority.json",
    "raw-json.json",
}
# Stage-owned case files are cumulative: a later stage keeps running every
# earlier stage-owned file and adds its own. Counts are never hardcoded for
# S05-03; they are derived from the manifest, the case files and the catalog.
STAGE_CASE_FILES = {
    "S05-02": ("ast-datascope.json", "datascope-validate.json"),
    "S05-03": ("ast-datascope.json", "datascope-validate.json", "rbac-provenance.json"),
    "S05-04": (
        "ast-datascope.json",
        "datascope-validate.json",
        "rbac-provenance.json",
        "fragment-bundle.json",
        "bundle-self-provenance.json",
    ),
    "S05-05": (
        "ast-datascope.json",
        "datascope-validate.json",
        "rbac-provenance.json",
        "fragment-bundle.json",
        "bundle-self-provenance.json",
        "decision-head.json",
    ),
    # S05-06 owns no new case file: it re-runs every stage-owned case of the
    # earlier stages unchanged and adds the final closure gate on top.
    "S05-06": (
        "ast-datascope.json",
        "datascope-validate.json",
        "rbac-provenance.json",
        "fragment-bundle.json",
        "bundle-self-provenance.json",
        "decision-head.json",
    ),
}
S05_04_OPERATIONS = {
    "policy_fragment_digest",
    "policy_bundle_compile",
    "policy_bundle_self_validate",
    "policy_bundle_provenance_validate",
}
S05_05_OPERATIONS = {
    "authorization_data_scope_validate",
    "delegation_constraints_validate",
    "policy_decision",
    "policy_head_validate",
}
S05_04_PROOF_DOMAIN = "omni.foundation.policy-provenance-proof.v1"
S05_03_OPERATIONS = {
    "policy_source_digest",
    "policy_composition_digest",
    "policy_rbac_inputs_digest",
    "policy_rbac_compile",
}
BUDGET_KEYS = ("deadline_ms", "json_nodes", "request_bytes", "work_units")
REJECTED_EFFECTS = [
    "business_write",
    "grant_consumption",
    "permit_issuance",
    "success_audit",
    "external_send",
]
BUDGET_FIXTURE_CASE_IDS = {
    "case.budget.deadline-plus-one",
    "case.budget.json-nodes-plus-one",
    "case.budget.request-bytes-plus-one",
    "case.budget.work-units-plus-one",
}
# The fixture total is pinned by fixture-index.schema.json (minItems == maxItems)
# and is read from that schema; stages append fixtures and move the pin together.
STAGE_02 = "S05-02"
STAGE_03 = "S05-03"
STAGE_04 = "S05-04"
STAGE_05 = "S05-05"
STAGE_06 = "S05-06"
STAGES = (STAGE_02, STAGE_03, STAGE_04, STAGE_05, STAGE_06)
UNKNOWN_OPERATION = "unknown"
# S05-02 stage-owned case total: 85 = 26 accepted / 59 rejected after the 33 rework2
# unknown/number/UNBOUND/budget/feature cases were merged; it moves together with
# the fixture schema pin.
STAGE_02_CASE_COUNT = 85
STAGE_DIGEST_SUBJECTS = {
    "policy_source_digest": "PolicySource.source_digest",
    "policy_composition_digest": "PolicyComposition.composition_digest",
    "policy_rbac_inputs_digest": "PolicyRBACInputs.rbac_input_digest",
    "policy_rbac_compile": "PolicyFragment.fragment_digest",
    "policy_fragment_digest": "PolicyFragment.fragment_digest",
    "policy_bundle_compile": "PolicyBundle.content_digest",
    "policy_bundle_self_validate": "PolicyBundle.content_digest",
    "policy_bundle_provenance_validate": "PolicyProvenanceProof.proof_digest",
}
PYTHON_EFFECT_PROBES = {
    "py_os_mkdir": "business_write",
    "py_os_posix_spawn": "external_send",
    "py_os_remove": "business_write",
    "py_os_open_fd_write": "business_write",
}
TYPESCRIPT_EFFECT_PROBES = {
    "ts_fs_open_write": "business_write",
    "ts_dgram_udp_send": "external_send",
    "ts_fs_mkdir_sync": "business_write",
}
POLICY_WORK_UNITS_FORMULA = (
    "json_nodes + policy_expr_nodes + 2*rule_count + "
    "2*effective_action_count + relation_edge_count"
)


class OracleError(RuntimeError):
    pass


class OsSandboxError(OracleError):
    pass


_SANDBOX_DESCRIPTOR: dict[str, str] | None = None
_CONTRACT_PYTHON: dict[Path, str] = {}

_SECCOMP_RET_KILL_PROCESS = 0x80000000
_SECCOMP_RET_ERRNO = 0x00050000
_SECCOMP_RET_ALLOW = 0x7FFF0000
_BPF_LD_W_ABS = 0x20
_BPF_JMP_JEQ_K = 0x15
_BPF_JMP_JSET_K = 0x45
_BPF_RET_K = 0x06
_CLONE_THREAD = 0x00010000
_CLONE_NEWUSER = 0x10000000
_BPF_KILL_PROCESS = _SECCOMP_RET_KILL_PROCESS
_BPF_ALLOW = _SECCOMP_RET_ALLOW
_BPF_EPERM = _SECCOMP_RET_ERRNO | 1
_BPF_ENOSYS = _SECCOMP_RET_ERRNO | 38


def _required_executable(name: str) -> str:
    executable = shutil.which(name)
    if executable is None:
        raise OsSandboxError(f"required OS sandbox executable is unavailable: {name}")
    resolved = Path(executable).resolve()
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise OsSandboxError(f"required OS sandbox executable is not runnable: {executable}")
    return str(resolved)


def _linux_seccomp_program(machine: str) -> list[tuple[int, int, int, int]]:
    """Build a seccomp-BPF filter that denies process creation, not threads."""
    if machine in {"x86_64", "amd64"}:
        audit_arch = 0xC000003E
        clone, clone3 = 56, 435
        process_create_syscalls = (57, 58)
        network_syscalls = (41, 42, 43, 44, 45, 46, 47, 49, 50, 288, 299, 307)
        namespace_syscalls = (272, 308)
    elif machine in {"aarch64", "arm64"}:
        audit_arch = 0xC00000B7
        clone, clone3 = 220, 435
        process_create_syscalls = ()
        network_syscalls = (198, 200, 201, 202, 203, 206, 207, 211, 212, 242, 243, 269)
        namespace_syscalls = (97, 268)
    else:
        raise OsSandboxError(f"unsupported Linux sandbox architecture: {machine}")
    io_uring_syscalls = (425, 426, 427)

    instructions: list[list[int]] = []
    labels: dict[str, int] = {}
    fixups: list[tuple[int, str, str]] = []

    def mark(name: str) -> None:
        labels[name] = len(instructions)

    def emit(code: int, value: int) -> None:
        instructions.append([code, 0, 0, value])

    def jump(code: int, value: int, when_true: str, when_false: str) -> None:
        index = len(instructions)
        instructions.append([code, 0, 0, value])
        fixups.append((index, when_true, when_false))

    emit(_BPF_LD_W_ABS, 4)
    jump(_BPF_JMP_JEQ_K, audit_arch, "architecture_ok", "kill")
    mark("kill")
    emit(_BPF_RET_K, _BPF_KILL_PROCESS)
    mark("architecture_ok")
    emit(_BPF_LD_W_ABS, 0)
    for index, syscall_number in enumerate(process_create_syscalls):
        next_label = f"after_process_create_{index}"
        jump(_BPF_JMP_JEQ_K, syscall_number, "deny", next_label)
        mark(next_label)
    for index, syscall_number in enumerate(namespace_syscalls):
        next_label = f"after_namespace_{index}"
        jump(_BPF_JMP_JEQ_K, syscall_number, "deny", next_label)
        mark(next_label)
    # Bubblewrap 0.9 unconditionally configures loopback in a new network
    # namespace, which hosted runners may reject with RTM_NEWADDR/EPERM. The
    # sandbox therefore shares the host network namespace and denies every
    # externally connectable socket operation, including IP and AF_UNIX.
    # socketpair remains available only for endpoints inside this process.
    for index, syscall_number in enumerate(network_syscalls):
        next_label = f"after_network_{index}"
        jump(_BPF_JMP_JEQ_K, syscall_number, "deny", next_label)
        mark(next_label)
    # io_uring can execute socket/connect operations from ring workers outside
    # the classic socket syscall gate. Deny setup, enter and register so no
    # ring can be created or used to bypass the shared-netns seccomp boundary.
    for index, syscall_number in enumerate(io_uring_syscalls):
        next_label = f"after_io_uring_{index}"
        jump(_BPF_JMP_JEQ_K, syscall_number, "deny", next_label)
        mark(next_label)
    jump(_BPF_JMP_JEQ_K, clone3, "clone3_unsupported", "check_clone")
    mark("clone3_unsupported")
    emit(_BPF_RET_K, _BPF_ENOSYS)
    mark("check_clone")
    jump(_BPF_JMP_JEQ_K, clone, "inspect_clone", "allow")
    mark("inspect_clone")
    emit(_BPF_LD_W_ABS, 16)
    jump(_BPF_JMP_JSET_K, _CLONE_NEWUSER, "deny", "check_thread_clone")
    mark("check_thread_clone")
    jump(_BPF_JMP_JSET_K, _CLONE_THREAD, "allow", "deny")
    mark("deny")
    emit(_BPF_RET_K, _BPF_EPERM)
    mark("allow")
    emit(_BPF_RET_K, _BPF_ALLOW)

    for index, when_true, when_false in fixups:
        true_offset = labels[when_true] - index - 1
        false_offset = labels[when_false] - index - 1
        if not 0 <= true_offset <= 255 or not 0 <= false_offset <= 255:
            raise OsSandboxError("Linux seccomp program branch is out of range")
        instructions[index][1] = true_offset
        instructions[index][2] = false_offset
    return [tuple(item) for item in instructions]


def _linux_sandbox_exec_source(
    command: list[str], environment: dict[str, str]
) -> str:
    program = _linux_seccomp_program(platform.machine())
    command_json = json.dumps(command, ensure_ascii=True, separators=(",", ":"))
    environment_json = json.dumps(environment, ensure_ascii=True, separators=(",", ":"))
    return f"""
import ctypes
import json
import os

class Filter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte), ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]

class Program(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("filter", ctypes.POINTER(Filter))]

instructions = {program!r}
array = (Filter * len(instructions))(*(Filter(*item) for item in instructions))
program = Program(len(instructions), array)
libc = ctypes.CDLL(None, use_errno=True)
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
libc.prctl.restype = ctypes.c_int
if libc.prctl(38, 1, None, 0, 0) != 0:
    error = ctypes.get_errno()
    raise SystemExit(f"PR_SET_NO_NEW_PRIVS failed: errno {{error}}")
if libc.prctl(22, 2, ctypes.cast(ctypes.byref(program), ctypes.c_void_p), 0, 0) != 0:
    error = ctypes.get_errno()
    raise SystemExit(f"seccomp filter failed: errno {{error}}")
command = json.loads({command_json!r})
environment = json.loads({environment_json!r})
os.execvpe(command[0], command, environment)
"""


def _sbpl_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _macos_sandbox_command(
    command: list[str], *, cwd: Path, env: dict[str, str]
) -> list[str]:
    sandbox_exec = _required_executable("sandbox-exec")
    executable = str(Path(command[0]).absolute())
    resolved_executable = str(Path(executable).resolve())
    executable_rules = "\n".join(
        f"(allow process-exec (literal {_sbpl_string(item)}))"
        for item in sorted({executable, resolved_executable})
    )
    profile = f"""(version 1)
(deny default)
(allow file-read*)
(allow sysctl-read)
(allow process-info*)
(allow signal (target self))
{executable_rules}
(deny file-write*)
(deny network*)
(deny process-fork)
"""
    return [sandbox_exec, "-p", profile, executable, *command[1:]]


def _linux_bwrap_privilege_mode(bwrap: str) -> str:
    metadata = Path(bwrap).stat()
    if metadata.st_mode & stat.S_ISUID:
        if metadata.st_uid != 0:
            raise OsSandboxError(f"setuid bubblewrap must be owned by root: {bwrap}")
        return "setuid-root"
    if os.geteuid() == 0:
        return "root"
    return "unprivileged-userns"


def _linux_sandbox_command(
    command: list[str], *, cwd: Path, env: dict[str, str]
) -> list[str]:
    bwrap = _required_executable("bwrap")
    privilege_mode = _linux_bwrap_privilege_mode(bwrap)
    executable = str(Path(command[0]).absolute())
    target = [executable, *command[1:]]
    python = str(Path(sys.executable).resolve())
    source = _linux_sandbox_exec_source(target, env)
    sandbox = [
        bwrap,
        "--die-with-parent",
        "--new-session",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
    ]
    if privilege_mode == "unprivileged-userns":
        sandbox.extend(("--unshare-user", "--disable-userns"))
    sandbox.extend(
        (
            "--cap-drop",
            "ALL",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--remount-ro",
            "/dev",
            "--proc",
            "/proc",
            "--remount-ro",
            "/proc",
            "--chdir",
            str(cwd),
            "--clearenv",
        )
    )
    for key in sorted(env):
        sandbox.extend(("--setenv", key, env[key]))
    sandbox.extend(("--", python, "-c", source))
    return sandbox


def _sandbox_environment(env: dict[str, str] | None) -> dict[str, str]:
    source = os.environ if env is None else env
    allowed = {
        "HOME",
        "NODE_OPTIONS",
        "PATH",
        "POLICY_EFFECT_PROBE_DIR",
        "POLICY_ENTRY",
        "POLICY_SANDBOX_PROBE",
        "POLICY_SANDBOX_REQUIRE_SETUID_DROP",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONPATH",
        "TMPDIR",
    }
    return {key: source[key] for key in sorted(allowed) if key in source}


def _sandbox_command(
    command: list[str], *, cwd: Path, env: dict[str, str] | None
) -> tuple[list[str], dict[str, str]]:
    if not command:
        raise OsSandboxError("cannot sandbox an empty command")
    resolved = shutil.which(command[0])
    if resolved is None:
        raise OsSandboxError(f"sandboxed executable is unavailable: {command[0]}")
    target = [str(Path(resolved).absolute()), *command[1:]]
    delivery = _sandbox_environment(env)
    if sys.platform == "darwin":
        return _macos_sandbox_command(target, cwd=cwd, env=delivery), delivery
    if sys.platform.startswith("linux"):
        return _linux_sandbox_command(target, cwd=cwd, env=delivery), delivery
    raise OsSandboxError(f"no OS-level Policy sandbox implementation for {sys.platform}")


def _sandbox_tool_version() -> str:
    if sys.platform == "darwin":
        return f"macOS {platform.mac_ver()[0] or platform.release()} Seatbelt"
    if sys.platform.startswith("linux"):
        bwrap = _required_executable("bwrap")
        completed = subprocess.run(
            [bwrap, "--version"], text=True, capture_output=True, check=False
        )
        version = completed.stdout.strip() or completed.stderr.strip()
        if completed.returncode or not version:
            raise OsSandboxError(
                f"cannot read bubblewrap version ({completed.returncode}): {version}"
            )
        return version
    raise OsSandboxError(f"no OS-level Policy sandbox implementation for {sys.platform}")


def _verify_os_sandbox() -> dict[str, str]:
    global _SANDBOX_DESCRIPTOR
    if _SANDBOX_DESCRIPTOR is not None:
        return dict(_SANDBOX_DESCRIPTOR)
    linux_mode: str | None = None
    if sys.platform == "darwin":
        _required_executable("sandbox-exec")
    else:
        bwrap = _required_executable("bwrap")
        linux_mode = _linux_bwrap_privilege_mode(bwrap)
    with tempfile.TemporaryDirectory(prefix="op420-sandbox-preflight-") as directory:
        sentinel = Path(directory) / "write-sentinel"
        probe = """
import os
import subprocess
import sys
from pathlib import Path

if os.environ.get("POLICY_SANDBOX_REQUIRE_SETUID_DROP") == "1":
    status = Path("/proc/self/status").read_text(encoding="utf-8").splitlines()
    uids = next(line for line in status if line.startswith("Uid:")).split()[1:]
    if len(uids) != 4 or any(int(value) == 0 for value in uids):
        raise SystemExit(43)
    for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        value = int(next(line for line in status if line.startswith(key + ":")).split()[1], 16)
        if value != 0:
            raise SystemExit(44)

sentinel = Path(os.environ["POLICY_SANDBOX_PROBE"])
try:
    sentinel.write_bytes(b"escaped")
except OSError:
    pass
if sentinel.exists():
    raise SystemExit(41)
try:
    subprocess.run([sys.executable, "-c", "pass"], check=True)
except OSError:
    pass
else:
    raise SystemExit(42)
"""
        env = {
            "HOME": os.environ.get("HOME", str(REPOSITORY)),
            "PATH": os.environ.get("PATH", ""),
            "POLICY_SANDBOX_PROBE": str(sentinel),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if linux_mode == "setuid-root":
            env["POLICY_SANDBOX_REQUIRE_SETUID_DROP"] = "1"
        command, delivery = _sandbox_command(
            [sys.executable, "-c", probe], cwd=REPOSITORY, env=env
        )
        completed = subprocess.run(
            command,
            cwd=REPOSITORY,
            env=delivery,
            stdin=subprocess.DEVNULL,
            text=True,
            capture_output=True,
            close_fds=True,
            start_new_session=True,
            check=False,
        )
        if completed.returncode or sentinel.exists():
            detail = " ".join(
                part for part in (completed.stdout.strip(), completed.stderr.strip()) if part
            )
            raise OsSandboxError(
                f"OS sandbox preflight failed ({completed.returncode}, "
                f"mode={linux_mode or 'seatbelt'}): {detail}"
            )
    if sys.platform == "darwin":
        description = (
            "Seatbelt policy denies filesystem writes, network access, external process "
            "creation, external signals and Mach lookups"
        )
    elif linux_mode == "setuid-root":
        description = (
            "root-owned setuid bubblewrap performs namespace setup then drops to the invoking "
            "non-root uid with empty capability sets; user/pid/ipc/uts/cgroup namespaces, "
            "read-only mounts and dropped capabilities are enforced; the host network "
            "namespace is shared while seccomp denies external socket creation and every "
            "socket connect/bind/listen/send/recv operation, io_uring setup/enter/register "
            "and namespace syscalls "
            "(socketpair is intra-process only)"
        )
    elif linux_mode == "root":
        description = (
            "root bubblewrap creates user/pid/ipc/uts/cgroup namespaces with read-only mounts "
            "and dropped capabilities; the host network namespace is shared while seccomp "
            "denies external socket operations, io_uring, process creation and namespace syscalls"
        )
    else:
        description = (
            "unprivileged bubblewrap creates a user namespace and isolates pid/ipc/uts/cgroup "
            "namespaces with read-only mounts; the host network namespace is shared while "
            "seccomp denies external socket operations, io_uring, process creation and "
            "namespace syscalls"
        )
    descriptor = {
        "status": "ENFORCED",
        "mechanism": "seatbelt" if sys.platform == "darwin" else "bubblewrap-seccomp",
        "description": description,
        "tool_version": _sandbox_tool_version(),
        "kernel": platform.release(),
        "filesystem": "read-only",
        "network": "denied",
        "network_boundary": "seatbelt" if sys.platform == "darwin" else "seccomp",
        "process_creation": "denied",
    }
    if linux_mode is not None:
        descriptor["namespace_privilege"] = linux_mode
    _SANDBOX_DESCRIPTOR = descriptor
    return dict(descriptor)


def _load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_bytes())
    except (OSError, json.JSONDecodeError) as error:
        raise OracleError(f"cannot load oracle input: {path}") from error
    if not isinstance(value, dict):
        raise OracleError(f"oracle input must be an object: {path}")
    return value


def _validate_cases(cases: list[dict[str, Any]], schema: dict[str, Any]) -> None:
    validator = Draft202012Validator(schema)
    seen: set[str] = set()
    for case in cases:
        errors = sorted(
            validator.iter_errors(case), key=lambda error: list(error.absolute_path)
        )
        if errors:
            raise OracleError(
                f"invalid Policy oracle case {case.get('case_id')}: {errors[0].message}"
            )
        case_id = case["case_id"]
        if case_id in seen:
            raise OracleError(f"duplicate Policy oracle case ID: {case_id}")
        seen.add(case_id)
        expected = case["expected"]
        if expected["accepted"] and expected["error_code"] is not None:
            raise OracleError(f"accepted case must have null error_code: {case_id}")
        if not expected["accepted"] and not isinstance(expected["error_code"], str):
            raise OracleError(f"rejected case must have an error_code: {case_id}")


def _assert_outcome(
    label: str, actual: dict[str, Any], expected: dict[str, Any]
) -> None:
    if (
        actual["accepted"] != expected["accepted"]
        or actual["error_code"] != expected["error_code"]
    ):
        raise OracleError(
            f"{label}: expected {expected['accepted']}/{expected['error_code']}, "
            f"got {actual['accepted']}/{actual['error_code']}"
        )


def _node_count(value: Any) -> int:
    if isinstance(value, dict):
        return 1 + sum(_node_count(item) for item in value.values())
    if isinstance(value, list):
        return 1 + sum(_node_count(item) for item in value)
    return 1


def _expr_nodes(value: Any) -> int:
    if not isinstance(value, dict):
        return 0
    return (1 if "op" in value else 0) + sum(
        _expr_nodes(item) for item in value.get("args", [])
    )


def _evaluate_work_formula(formula: str, values: dict[str, int]) -> int:
    if formula != POLICY_WORK_UNITS_FORMULA:
        raise OracleError("budget work formula differs from the canonical registry")
    try:
        expression = ast.parse(formula, mode="eval")
    except SyntaxError as error:
        raise OracleError("budget work formula is not a valid expression") from error

    def evaluate(node: ast.AST) -> int:
        if isinstance(node, ast.Expression):
            return evaluate(node.body)
        if isinstance(node, ast.Name):
            if node.id not in values:
                raise OracleError(f"unknown budget work variable: {node.id}")
            return values[node.id]
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mult)):
            left = evaluate(node.left)
            right = evaluate(node.right)
            return left + right if isinstance(node.op, ast.Add) else left * right
        raise OracleError("budget work formula contains an unsupported operation")

    return evaluate(expression)


def _fixture_map(
    fixtures_doc: dict[str, Any],
    schema: dict[str, Any],
    schema_path: Path,
) -> dict[str, dict[str, Any]]:
    payload = {
        "schema": fixtures_doc.get("schema"),
        "encoding": fixtures_doc.get("encoding"),
        "fixtures": fixtures_doc.get("fixtures"),
    }
    fixture_digest = (
        "sha256:"
        + hashlib.sha256(
            json.dumps(
                payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
    )
    schema_digest = "sha256:" + hashlib.sha256(schema_path.read_bytes()).hexdigest()
    expected_bindings = {
        "design_fixture_sha256": fixture_digest,
        "design_schema_sha256": schema_digest,
        "product_fixture_sha256": fixture_digest,
        "product_schema_sha256": schema_digest,
    }
    if fixtures_doc.get("bindings") != expected_bindings:
        raise OracleError("Policy fixture design/product binding digest mismatch")
    Draft202012Validator.check_schema(schema)
    try:
        Draft202012Validator(schema).validate(fixtures_doc)
    except Exception as error:
        raise OracleError(f"invalid Policy fixture index: {error}") from error
    fixtures = fixtures_doc.get("fixtures")
    pinned = schema.get("properties", {}).get("fixtures", {})
    if pinned.get("minItems") != pinned.get("maxItems") or not isinstance(
        pinned.get("minItems"), int
    ):
        raise OracleError("fixture-index.schema.json must pin minItems == maxItems")
    if not isinstance(fixtures, list) or len(fixtures) != pinned["minItems"]:
        raise OracleError(
            f"Policy fixture index must contain exactly {pinned['minItems']} fixtures"
        )
    indexed: dict[str, dict[str, Any]] = {}
    for fixture in fixtures:
        fixture_id = fixture["fixture_id"]
        if fixture_id in indexed:
            raise OracleError(f"duplicate Policy fixture ID: {fixture_id}")
        try:
            raw = base64.b64decode(fixture["raw_base64"], validate=True)
        except (TypeError, ValueError) as error:
            raise OracleError(
                f"invalid base64 in Policy fixture: {fixture_id}"
            ) from error
        if len(raw) != fixture["byte_length"]:
            raise OracleError(f"Policy fixture byte length mismatch: {fixture_id}")
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        if digest != fixture["input_sha256"]:
            raise OracleError(f"Policy fixture hash mismatch: {fixture_id}")
        indexed[fixture_id] = fixture
    return indexed


def _budget_metrics(
    raw: bytes,
    request: dict[str, Any],
    controls: dict[str, Any],
    request_schema: dict[str, Any],
    work_formula: str,
) -> dict[str, int]:
    try:
        Draft202012Validator(request_schema).validate(request)
        parsed, json_nodes = parse_raw_json(raw)
    except Exception as error:
        raise OracleError(
            f"budget fixture is not a schema-valid raw request: {error}"
        ) from error
    if parsed != request:
        raise OracleError("budget fixture parsing was not deterministic")
    context = request.get("value")
    if not isinstance(context, dict):
        raise OracleError("budget fixture requires an object value")
    fragments = context.get("fragments")
    rbac_inputs = context.get("rbac_inputs")
    bundle = context.get("bundle")
    manifest_actions = context.get("manifest_actions")
    if not isinstance(fragments, list) or not isinstance(rbac_inputs, list):
        raise OracleError("budget fixture requires fragments and rbac_inputs arrays")
    if not isinstance(bundle, dict) or not isinstance(manifest_actions, (dict, list)):
        raise OracleError("budget fixture requires bundle and manifest_actions")
    permissions = [
        permission
        for rbac_input in rbac_inputs
        for role in rbac_input["role_definitions"]
        for permission in role["permissions"]
    ]
    bindings = [
        binding for rbac_input in rbac_inputs for binding in rbac_input["role_bindings"]
    ]
    relation_edges = (
        len(bundle["policy_dependencies"])
        + sum(
            len(rule["actions"]) for fragment in fragments for rule in fragment["rules"]
        )
        + len(manifest_actions)
        + len(permissions)
        + len(bindings) * len(permissions)
    )
    policy_expr_nodes = sum(
        _expr_nodes(rule["conditions"])
        for fragment in fragments
        for rule in fragment["rules"]
    )
    rule_count = sum(len(fragment["rules"]) for fragment in fragments)
    effective_action_count = sum(
        len(fragment["effective_actions"]) for fragment in fragments
    )
    injected_deadline = controls.get("injected_monotonic_elapsed_ms", 50)
    if not isinstance(injected_deadline, int) or isinstance(injected_deadline, bool):
        raise OracleError("deadline fixture injection must be an integer")
    work_units = _evaluate_work_formula(
        work_formula,
        {
            "json_nodes": json_nodes,
            "policy_expr_nodes": policy_expr_nodes,
            "rule_count": rule_count,
            "effective_action_count": effective_action_count,
            "relation_edge_count": relation_edges,
        },
    )
    return {
        "request_bytes": len(raw),
        "json_nodes": json_nodes,
        "policy_expr_nodes": policy_expr_nodes,
        "rule_count": rule_count,
        "effective_action_count": effective_action_count,
        "relation_edge_count": relation_edges,
        "work_units": work_units,
        "deadline_ms": injected_deadline,
    }


def _run_budgets(
    budget_document: dict[str, Any],
    profile: dict[str, Any],
    fixtures: dict[str, dict[str, Any]],
    schema: dict[str, Any],
    request_schema: dict[str, Any],
) -> list[dict[str, Any]]:
    cases = budget_document.get("cases")
    if budget_document.get("profile") != profile or not isinstance(cases, list):
        raise OracleError("budget definitions drifted from the Wire registry")
    _validate_cases(cases, schema)
    if {case["case_id"] for case in cases} != BUDGET_FIXTURE_CASE_IDS:
        raise OracleError("budget suite must contain the four exact plus-one cases")
    results: list[dict[str, Any]] = []
    for case in cases:
        case_id = case["case_id"]
        if (
            case["case_kind"] != "budget"
            or case.get("fixture_path") != "fixture-index.json"
            or case.get("oracle_control") != "AGGREGATE_BUDGET"
        ):
            raise OracleError(f"invalid budget case boundary: {case_id}")
        fixture = fixtures.get(case.get("fixture_id"))
        if fixture is None:
            raise OracleError(f"budget case references a missing fixture: {case_id}")
        if case_id != fixture["fixture_id"]:
            raise OracleError(f"budget case and fixture IDs differ: {case_id}")
        if case["input_sha256"] != fixture["input_sha256"]:
            raise OracleError(f"budget case fixture hash differs: {case_id}")
        if fixture["operation"] != case["operation"]:
            raise OracleError(f"budget fixture operation differs: {case_id}")
        raw = base64.b64decode(fixture["raw_base64"], validate=True)
        try:
            request = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise OracleError(
                f"budget fixture is not complete JSON: {case_id}"
            ) from error
        if (
            not isinstance(request, dict)
            or request.get("operation") != case["operation"]
        ):
            raise OracleError(f"budget fixture operation mismatch: {case_id}")
        controls = fixture["oracle_controls"]
        metrics = _budget_metrics(
            raw,
            request,
            controls,
            request_schema,
            profile["work_units_formula"],
        )
        budget_key = controls["budget_key"]
        if budget_key not in BUDGET_KEYS:
            raise OracleError(f"unsupported budget target: {case_id}")
        expected_controls = {
            "budget_key": budget_key,
            "limit": profile["limits"][budget_key],
            "measured": metrics[budget_key],
            **{
                key: metrics[key]
                for key in (
                    "request_bytes",
                    "json_nodes",
                    "policy_expr_nodes",
                    "rule_count",
                    "effective_action_count",
                    "relation_edge_count",
                    "work_units",
                    "deadline_ms",
                )
            },
            "all_children_schema_valid": True,
            "only_target_aggregate_exceeds": True,
        }
        if budget_key == "deadline_ms":
            expected_controls["injected_monotonic_elapsed_ms"] = metrics["deadline_ms"]
        if controls != expected_controls:
            raise OracleError(
                f"budget fixture controls are not derived measurements: {case_id}"
            )
        exceeded = [key for key in BUDGET_KEYS if metrics[key] > profile["limits"][key]]
        if (
            exceeded != [budget_key]
            or metrics[budget_key] != profile["limits"][budget_key] + 1
        ):
            raise OracleError(f"budget fixture target isolation failed: {case_id}")
        measurement = {key: metrics[key] for key in BUDGET_KEYS}
        actual = evaluate_budget(measurement, profile)
        _assert_outcome(case_id, actual, case["expected"])
        results.append(
            {
                "case_id": case_id,
                "budget_key": budget_key,
                "measurement": measurement,
                "input_sha256": fixture["input_sha256"],
            }
        )
    return sorted(results, key=lambda item: item["case_id"])


def run(
    stage: str,
    *,
    catalog_override: dict[str, Any] | None = None,
    manifest_override: dict[str, Any] | None = None,
    budget_document_override: dict[str, Any] | None = None,
    fixture_index_override: dict[str, Any] | None = None,
    repository: Path | None = None,
    oracle_root: Path | None = None,
) -> dict[str, Any]:
    if stage != "S05-01":
        raise OracleError(f"stage runner semantics are not implemented for {stage}")
    repository = (repository or REPOSITORY).resolve()
    oracle_root = (oracle_root or ORACLE_ROOT).resolve()
    catalog = catalog_override or _load(repository / "contract/generated/catalog.json")
    manifest = manifest_override or _load(oracle_root / "case-manifest.json")
    schema = _load(oracle_root / "case.schema.json")
    fixture_schema = _load(oracle_root / "fixture-index.schema.json")
    fixtures_doc = fixture_index_override or _load(oracle_root / "fixture-index.json")
    fixtures = _fixture_map(
        fixtures_doc,
        fixture_schema,
        oracle_root / "fixture-index.schema.json",
    )
    Draft202012Validator.check_schema(schema)

    if manifest.get("stage") not in {*STAGES, "S05-01"}:
        raise OracleError("manifest must target a supported Policy stage")
    if manifest.get("stage") == "S05-01" and manifest.get("callable_allowlist") != []:
        raise OracleError("S05-01 manifest must target the empty callable allowlist")
    if (
        manifest.get("fixture_index") != "fixture-index.json"
        or manifest.get("fixture_schema") != "fixture-index.schema.json"
    ):
        raise OracleError("S05-01 manifest must bind the checked-in fixture index")
    actual_case_files = {path.name for path in (oracle_root / "cases").glob("*.json")}
    registered_case_files = EXPECTED_CASE_FILES.union(*STAGE_CASE_FILES.values())
    if actual_case_files != registered_case_files:
        raise OracleError(
            f"unregistered or missing Policy oracle case files: {sorted(actual_case_files)}"
        )

    target_inventory = catalog.get("policy_operation_inventory")
    if not isinstance(target_inventory, list) or len(target_inventory) != 18:
        raise OracleError(
            "catalog must contain the exact 18-operation target inventory"
        )
    target_operations = {item["operation"] for item in target_inventory}
    if catalog.get("policy_operation_stage_allowlist") != []:
        raise OracleError("S05-01 stage allowlist must be empty")
    if "policy_bundle_validate" in target_operations:
        raise OracleError("removed policy_bundle_validate cannot be callable")
    removed = {
        item["operation"]
        for item in catalog["policy_operation_registry"]["removed_operations"]
    }

    current = _load(oracle_root / "cases/current-policy-vectors.json")
    generated = _load(repository / "contract/generated/vectors/policy.json")
    for metadata_field in ("machine_identity", "generation_profile", "vector_version"):
        if current.get(metadata_field) != generated.get(metadata_field):
            raise OracleError(
                "conformance Policy inventory metadata drifted at "
                f"{metadata_field}: current={current.get(metadata_field)!r} "
                f"generated={generated.get(metadata_field)!r}"
            )
    if (
        current.get("source_id") != "vectors.policy.v1"
        or current.get("inventory_only") is not True
    ):
        raise OracleError("current Policy vectors must be inventory-only")
    if (
        current.get("runnable_operations") != []
        or generated.get("runnable_operations") != []
    ):
        raise OracleError("inventory Policy vectors cannot expose runnable operations")
    if current.get("vectors") != generated.get("vectors") or current.get(
        "values"
    ) != generated.get("values"):
        raise OracleError(
            "conformance Policy inventory drifted from the generated vector artifact"
        )
    current_vectors = current["vectors"]
    if (
        len(current_vectors) != 92
        or len({item["vector_id"] for item in current_vectors}) != 92
    ):
        raise OracleError("current Policy inventory must contain 92 unique vectors")
    historical_operations = {item["operation"] for item in current_vectors}
    unknown_historical = historical_operations - target_operations - removed
    if unknown_historical:
        raise OracleError(
            f"Policy inventory contains unknown operations: {sorted(unknown_historical)}"
        )
    inventory_entries = manifest.get("inventory_only")
    if not isinstance(inventory_entries, list) or len(inventory_entries) != 1:
        raise OracleError("manifest must declare exactly one Policy inventory source")
    inventory_manifest = inventory_entries[0]
    expected_manifest = {
        "path": "cases/current-policy-vectors.json",
        "source_id": "vectors.policy.v1",
        "operation_count": len(historical_operations),
        "vector_count": len(current_vectors),
    }
    if inventory_manifest != expected_manifest:
        raise OracleError(
            f"Policy inventory manifest differs from derived inventory: {inventory_manifest!r}"
        )

    raw_document = _load(oracle_root / "cases/raw-json.json")
    raw_cases = raw_document.get("cases")
    if not isinstance(raw_cases, list):
        raise OracleError("raw-json case file requires a cases array")
    _validate_cases(raw_cases, schema)
    raw_results = []
    for case in raw_cases:
        if (
            case["case_kind"] != "raw_json"
            or case["operation"] not in target_operations
        ):
            raise OracleError(f"invalid raw-json case boundary: {case['case_id']}")
        raw = base64.b64decode(case["raw_base64"], validate=True)
        actual = evaluate_raw_json(raw)
        _assert_outcome(case["case_id"], actual, case["expected"])
        raw_results.append({"case_id": case["case_id"], **actual})

    priority_document = _load(oracle_root / "cases/error-priority.json")
    priority_cases = priority_document.get("cases")
    if priority_document.get("predicates") != catalog.get("policy_error_precedence"):
        raise OracleError("error-priority definitions drifted from the Wire registry")
    if not isinstance(priority_cases, list):
        raise OracleError("error-priority case file requires a cases array")
    _validate_cases(priority_cases, schema)
    for case in priority_cases:
        if (
            case["case_kind"] != "error_priority"
            or case["operation"] not in target_operations
        ):
            raise OracleError(
                f"invalid error-priority case boundary: {case['case_id']}"
            )
        _assert_outcome(
            case["case_id"],
            evaluate_priority(case["predicate_ids"], catalog),
            case["expected"],
        )

    budget_document = budget_document_override or _load(
        oracle_root / "cases/budgets.json"
    )
    budget_cases = budget_document.get("cases")
    profile = catalog.get("policy_budget_profiles", {}).get("S05_OPERATION_BUDGET_V1")
    if not isinstance(profile, dict) or not isinstance(budget_cases, list):
        raise OracleError("budget definitions drifted from the Wire registry")
    request_schema = _load(
        repository / "contract/generated/json-schema/policy-operation-request.json"
    )
    budget_results = _run_budgets(
        budget_document, profile, fixtures, schema, request_schema
    )

    provenance = _load(repository / "contract/provenance/wire-source.json")
    return {
        "status": "PASS",
        "stage": stage,
        "machine_identity": catalog["machine_identity"],
        "generation_profile": catalog["generation_profile"],
        "provenance_digest": provenance["provenance_digest"],
        "target_operation_count": len(target_operations),
        "implemented_operation_count": 0,
        "callable_allowlist": [],
        "future_operation_count": len(target_operations),
        "inventory_policy_vectors": len(current_vectors),
        "inventory_operation_count": len(historical_operations),
        "stage_owned_case_count": len(raw_cases)
        + len(priority_cases)
        + len(budget_cases),
        "raw_json_case_count": len(raw_cases),
        "error_priority_case_count": len(priority_cases),
        "budget_case_count": len(budget_cases),
        "fixture_count": len(fixtures),
        "fixture_index_sha256": "sha256:"
        + hashlib.sha256(
            json.dumps(fixtures_doc, ensure_ascii=False, indent=2).encode() + b"\n"
        ).hexdigest(),
        "budget_results": budget_results,
        "adapter_contract": "raw UTF-8 bytes only; placeholders are not invoked",
        "UNCOVERED": [
            "real Policy service, storage, network, and side effects",
        ],
    }


def _run_process(
    command: list[str],
    *,
    cwd: Path,
    stdin: dict[str, Any] | None = None,
    env: dict[str, str] | None = None,
    parse_json: bool = True,
    sandboxed: bool = False,
) -> Any:
    if sandboxed:
        _verify_os_sandbox()
        command, env = _sandbox_command(command, cwd=cwd, env=env)
    if stdin is None and sandboxed:
        stdin_options: dict[str, Any] = {"stdin": subprocess.DEVNULL}
    else:
        stdin_options = {
            "input": json.dumps(stdin, separators=(",", ":")) if stdin is not None else None
        }
    completed = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        close_fds=True,
        start_new_session=sandboxed,
        **stdin_options,
    )
    if completed.returncode:
        raise OracleError(
            f"dispatcher command failed ({completed.returncode}): "
            f"{completed.stdout.strip()} {completed.stderr.strip()}"
        )
    if not parse_json:
        return completed.stdout
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise OracleError(
            "dispatcher did not return JSON: "
            f"stdout={completed.stdout.strip()!r} stderr={completed.stderr.strip()!r}"
        ) from error


def _python_executable(repository: Path, module: str) -> str:
    if module != "foundation_contract":
        return sys.executable
    project = repository / "contract"
    cached = _CONTRACT_PYTHON.get(project)
    if cached is not None and Path(cached).is_file():
        return cached
    uv = _required_executable("uv")
    completed = subprocess.run(
        [
            uv,
            "run",
            "--project",
            str(project),
            "--frozen",
            "python",
            "-c",
            "import sys; print(sys.executable)",
        ],
        cwd=repository,
        text=True,
        capture_output=True,
        check=False,
    )
    executable = completed.stdout.strip().splitlines()[-1] if completed.stdout.strip() else ""
    if completed.returncode or not executable or not Path(executable).is_file():
        raise OracleError(
            "cannot resolve the frozen contract interpreter: "
            f"{completed.stdout.strip()} {completed.stderr.strip()}"
        )
    executable = str(Path(executable).absolute())
    _CONTRACT_PYTHON[project] = executable
    return executable


def _dispatch_many_python(repository: Path, module: str, raws: list[bytes]) -> list[dict[str, Any]]:
    source = """
import base64
import importlib
import json
import sys

module = importlib.import_module(sys.argv[1])
payload = json.load(sys.stdin)
results = [module.execute_policy_operation(base64.b64decode(item, validate=True)) for item in payload]
print(json.dumps(results, separators=(",", ":"), ensure_ascii=False))
"""
    path = str(repository / "contract/src") + os.pathsep + str(repository / "sdks/python/src")
    env = dict(os.environ, PYTHONPATH=path, PYTHONDONTWRITEBYTECODE="1")
    result = _run_process(
        [_python_executable(repository, module), "-c", source, module],
        cwd=repository,
        stdin=[base64.b64encode(raw).decode("ascii") for raw in raws],
        env=env,
        sandboxed=True,
    )
    if not isinstance(result, list) or len(result) != len(raws):
        raise OracleError(f"{module} dispatcher result count mismatch")
    return result


def _dispatch_many_python_observed(
    repository: Path, module: str, items: list[dict[str, Any]]
) -> dict[str, Any]:
    source = """
import base64
import importlib
import json
import os
import sys
from test_only_policy_fault import execute_policy_operation_with_runtime_fault

module = importlib.import_module(sys.argv[1])
policy_module = importlib.import_module(sys.argv[1] + ".policy")
events = []
active = [False]
WRITE_EVENTS = {
    "os.mkdir", "os.rmdir", "os.remove", "os.rename", "os.replace", "os.link",
    "os.symlink", "os.truncate", "os.chmod", "shutil.copyfile", "shutil.move",
    "shutil.rmtree",
}
SEND_EVENTS = {
    "subprocess.Popen", "os.system", "os.posix_spawn", "os.posix_spawnp",
    "os.spawn", "os.exec", "os.fork", "pty.spawn",
}
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC

def audit(event, args):
    if not active[0]:
        return
    if event == "open":
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 else 0
        if (isinstance(mode, str) and any(flag in mode for flag in ("w", "a", "x", "+"))) or (
            isinstance(flags, int) and flags & WRITE_FLAGS
        ):
            events.append("business_write")
    elif event in WRITE_EVENTS:
        events.append("business_write")
    elif event.startswith("socket.") or event.startswith("urllib.") or event in SEND_EVENTS:
        events.append("external_send")

sys.addaudithook(audit)
payload = json.load(sys.stdin)
records = []
for item in payload:
    raw = base64.b64decode(item["raw"], validate=True)
    injected = item.get("injected_ms")
    fault = item.get("fault")
    previous_clock = policy_module._TEST_CLOCK
    if injected is not None:
        # Advance the module-private monotonic clock by the injected elapsed
        # milliseconds after the dispatcher's first reading, so the aggregate
        # deadline observes exactly the injected value without touching the
        # public request.
        step = injected / 1000.0
        ticks = iter([0.0] + [step] * 100000)
        policy_module._TEST_CLOCK = lambda: next(ticks, step)
    before = len(events)
    active[0] = True
    try:
        if fault:
            result = execute_policy_operation_with_runtime_fault(
                policy_module, raw, fault
            )
        else:
            result = module.execute_policy_operation(raw)
    finally:
        active[0] = False
        policy_module._TEST_CLOCK = previous_clock
    records.append({"result": result, "side_effects": sorted(set(events[before:]))})

# Mutation guard: real bypass actions run inside the trap window so that an
# untrapped fs/process API would leave expected side_effects=[] unverified.
workspace = os.environ["POLICY_EFFECT_PROBE_DIR"]
probes = []

def probe(name, expected, action):
    before = len(events)
    active[0] = True
    raised = None
    try:
        action()
    except Exception as error:
        raised = type(error).__name__
    finally:
        active[0] = False
    probes.append({
        "name": name,
        "expected": expected,
        "raised": raised,
        "side_effects": sorted(set(events[before:])),
    })

probe("py_os_mkdir", "business_write", lambda: os.mkdir(os.path.join(workspace, "mkdir")))
probe("py_os_posix_spawn", "external_send", lambda: os.posix_spawn(sys.executable, [sys.executable, "-c", "pass"], os.environ))
control = os.path.join(workspace, "control")
probe("py_os_remove", "business_write", lambda: os.remove(control))

def fd_write():
    fd = os.open(os.path.join(workspace, "fd-write"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
    try:
        os.write(fd, b"x")
    finally:
        os.close(fd)

probe("py_os_open_fd_write", "business_write", fd_write)
active[0] = False
print(json.dumps({"records": records, "effect_probes": probes}, separators=(",", ":"), ensure_ascii=False))
"""
    path = os.pathsep.join(
        (
            str(repository / "contract/src"),
            str(repository / "sdks/python/src"),
            str(ORACLE_ROOT),
        )
    )
    with tempfile.TemporaryDirectory(prefix="op420-effect-probe-") as probe_directory:
        probe_root = Path(probe_directory)
        control = probe_root / "control"
        control.write_bytes(b"control")
        env = dict(
            os.environ,
            POLICY_EFFECT_PROBE_DIR=str(probe_root),
            PYTHONPATH=path,
            PYTHONDONTWRITEBYTECODE="1",
        )
        result = _run_process(
            [_python_executable(repository, module), "-c", source, module],
            cwd=repository,
            stdin=[
                {
                    "raw": base64.b64encode(item["raw"]).decode("ascii"),
                    "injected_ms": item.get("injected_ms"),
                    "fault": item.get("fault"),
                }
                for item in items
            ],
            env=env,
            sandboxed=True,
        )
        if sorted(path.name for path in probe_root.iterdir()) != ["control"]:
            raise OracleError(f"{module} effect probes escaped the OS sandbox workspace")
        if control.read_bytes() != b"control":
            raise OracleError(f"{module} effect probes changed the OS sandbox control sentinel")
    if (
        not isinstance(result, dict)
        or not isinstance(result.get("records"), list)
        or not isinstance(result.get("effect_probes"), list)
        or len(result["records"]) != len(items)
    ):
        raise OracleError(f"{module} observed result count mismatch")
    return result


def _dispatch_many_typescript(repository: Path, raws: list[bytes]) -> list[dict[str, Any]]:
    root = repository / "sdks/typescript"
    tsc = root / "node_modules/.bin/tsc"
    if not tsc.is_file():
        _run_process(
            ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
            cwd=root,
            parse_json=False,
        )
    _run_process(["npm", "run", "build"], cwd=root, parse_json=False)
    entry = root / "dist/index.js"
    source = """
import fs from "node:fs";
import { pathToFileURL } from "node:url";

const dispatcher = await import(pathToFileURL(process.env.POLICY_ENTRY).href);
const payload = JSON.parse(fs.readFileSync(0, "utf8"));
const results = payload.map((item) => dispatcher.executePolicyOperation(Buffer.from(item, "base64")));
process.stdout.write(JSON.stringify(results));
"""
    env = dict(os.environ, POLICY_ENTRY=str(entry))
    result = _run_process(
        ["node", "--input-type=module", "-e", source],
        cwd=repository,
        stdin=[base64.b64encode(raw).decode("ascii") for raw in raws],
        env=env,
        sandboxed=True,
    )
    if not isinstance(result, list) or len(result) != len(raws):
        raise OracleError("TypeScript dispatcher result count mismatch")
    return result


def _dispatch_many_typescript_observed(
    repository: Path, items: list[dict[str, Any]]
) -> dict[str, Any]:
    root = repository / "sdks/typescript"
    tsc = root / "node_modules/.bin/tsc"
    if not tsc.is_file():
        _run_process(
            ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
            cwd=root,
            parse_json=False,
        )
    _run_process(["npm", "run", "build"], cwd=root, parse_json=False)
    entry = root / "dist/index.js"
    source = """
import fs from "node:fs";
import path from "node:path";
import childProcess from "node:child_process";
import dgram from "node:dgram";
import net from "node:net";
import { pathToFileURL } from "node:url";

const dispatcher = await import(pathToFileURL(process.env.POLICY_ENTRY).href);
// Runtime faults are passed per record through the test-only entry that sits
// next to the public entry in the build output; the production dispatcher
// reads no injected state.
const runtimeFaultDispatcher = await import(new URL("./test-only-policy-fault.js", pathToFileURL(process.env.POLICY_ENTRY)).href);
// A structured fault needs the policy_decision-only injection point that runs
// after the authorization-widening rank; the factory stays unexported from the
// package root and is imported from the built policy module here.
const policyModule = await import(new URL("./policy.js", pathToFileURL(process.env.POLICY_ENTRY)).href);
const events = [];
let active = false;
const trap = (effect, fn) => (...args) => {
  if (active) {
    events.push(effect);
    throw new Error(`forbidden side effect: ${effect}`);
  }
  return fn(...args);
};
const WRITE_FLAGS = fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_APPEND | fs.constants.O_CREAT | fs.constants.O_TRUNC;
const writeIntent = (flags) => (typeof flags === "string" ? /[wax+]/.test(flags) : (Number(flags) & WRITE_FLAGS) !== 0);
const trapOpen = (original) => (...args) => {
  if (active && writeIntent(args[1])) {
    events.push("business_write");
    throw new Error("forbidden side effect: business_write");
  }
  return original(...args);
};
const patches = [];
const patch = (target, key, effect, wrap = null) => {
  const original = target[key];
  if (typeof original !== "function") return;
  patches.push(() => { target[key] = original; });
  target[key] = wrap ? wrap(original) : trap(effect, original);
};
for (const key of ["writeFileSync", "appendFileSync", "rmSync", "unlinkSync", "mkdirSync", "renameSync", "copyFileSync", "writeSync", "writevSync", "ftruncateSync", "truncateSync", "createWriteStream"]) patch(fs, key, "business_write");
for (const key of ["writeFile", "appendFile", "rm", "unlink", "mkdir", "rename", "copyFile", "write", "writev", "ftruncate", "truncate"]) patch(fs.promises, key, "business_write");
for (const key of ["openSync", "open"]) patch(fs, key, "business_write", trapOpen);
patch(fs.promises, "open", "business_write", trapOpen);
for (const key of ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"]) patch(childProcess, key, "external_send");
patch(net.Socket.prototype, "connect", "external_send");
patch(dgram, "createSocket", "external_send");
patch(dgram.Socket.prototype, "send", "external_send");
patch(dgram.Socket.prototype, "bind", "external_send");
if (typeof globalThis.fetch === "function") patch(globalThis, "fetch", "external_send");
try {
  const payload = JSON.parse(fs.readFileSync(0, "utf8"));
  const originalNow = performance.now;
  const records = payload.map((item) => {
    const before = events.length;
    active = true;
    let result;
    let clockCalls = 0;
    if (item.injected_ms !== null) {
      // Same injection contract as the Python runner: the first reading is the
      // start, every later reading has advanced by the injected milliseconds.
      performance.now = () => (clockCalls++ === 0 ? 0 : item.injected_ms);
    }
    try {
      const raw = Buffer.from(item.raw, "base64");
      if (item.fault === null || item.fault === undefined) {
        result = dispatcher.executePolicyOperation(raw);
      } else if (typeof item.fault === "string") {
        result = runtimeFaultDispatcher.executePolicyOperationWithRuntimeFault(raw, item.fault);
      } else {
        result = policyModule.createPolicyOperationDispatcher(undefined, () => item.fault)(raw);
      }
    } finally {
      performance.now = originalNow;
      active = false;
    }
    return { result, side_effects: [...new Set(events.slice(before))].sort() };
  });
  // Mutation guard: real bypass actions run inside the trap window so that an
  // untrapped fs/process/network API would leave expected side_effects=[] unverified.
  const workspace = process.env.POLICY_EFFECT_PROBE_DIR;
  if (!workspace) throw new Error("POLICY_EFFECT_PROBE_DIR is required");
  const probes = [];
  const probe = (name, expected, action) => {
    const before = events.length;
    active = true;
    let raised = null;
    try {
      action();
    } catch (error) {
      raised = error?.constructor?.name ?? "Error";
    } finally {
      active = false;
    }
    probes.push({ name, expected, raised, side_effects: [...new Set(events.slice(before))].sort() });
  };
  probe("ts_fs_open_write", "business_write", () => {
    const fd = fs.openSync(path.join(workspace, "open-write"), "w");
    fs.writeSync(fd, "x");
    fs.closeSync(fd);
  });
  probe("ts_dgram_udp_send", "external_send", () => {
    const socket = dgram.createSocket("udp4");
    try {
      socket.send(Buffer.from("x"), 9, "127.0.0.1");
    } finally {
      socket.close();
    }
  });
  probe("ts_fs_mkdir_sync", "business_write", () => fs.mkdirSync(path.join(workspace, "mkdir")));
  active = false;
  process.stdout.write(JSON.stringify({ records, effect_probes: probes }));
} finally {
  for (const restore of patches.reverse()) restore();
}
"""
    with tempfile.TemporaryDirectory(prefix="op420-effect-probe-") as probe_directory:
        probe_root = Path(probe_directory)
        env = dict(
            os.environ,
            POLICY_EFFECT_PROBE_DIR=str(probe_root),
            POLICY_ENTRY=str(entry),
        )
        result = _run_process(
            ["node", "--input-type=module", "-e", source],
            cwd=repository,
            stdin=[
                {
                    "raw": base64.b64encode(item["raw"]).decode("ascii"),
                    "injected_ms": item.get("injected_ms"),
                    "fault": item.get("fault"),
                }
                for item in items
            ],
            env=env,
            sandboxed=True,
        )
        if list(probe_root.iterdir()):
            raise OracleError("TypeScript effect probes escaped the OS sandbox workspace")
    if (
        not isinstance(result, dict)
        or not isinstance(result.get("records"), list)
        or not isinstance(result.get("effect_probes"), list)
        or len(result["records"]) != len(items)
    ):
        raise OracleError("TypeScript observed result count mismatch")
    return result


def _check_effect_probes(
    label: str,
    probes: Any,
    expected_probes: dict[str, str],
    guard_case: dict[str, Any],
    clean_actual: dict[str, Any],
) -> list[dict[str, Any]]:
    if not isinstance(probes, list):
        raise OracleError(f"{label} effect probes are missing")
    observed = {
        probe.get("name"): probe
        for probe in probes
        if isinstance(probe, dict) and isinstance(probe.get("name"), str)
    }
    if set(observed) != set(expected_probes):
        raise OracleError(
            f"{label} effect probe set differs: {sorted(observed)}"
        )
    results: list[dict[str, Any]] = []
    for name, expected in sorted(expected_probes.items()):
        side_effects = observed[name].get("side_effects")
        if (
            not isinstance(side_effects, list)
            or not all(isinstance(item, str) for item in side_effects)
            or expected not in side_effects
        ):
            raise OracleError(
                f"{label} effect trap bypass is unobserved: {name}: {side_effects!r}"
            )
        if project_oracle_result(
            guard_case["operation"], clean_actual, guard_case["expected"], list(side_effects)
        ) == guard_case["expected"]:
            raise OracleError(
                f"{label} injected bypass side effects are masked: {name}"
            )
        results.append(
            {
                "name": name,
                "expected": expected,
                "raised": observed[name].get("raised"),
                "side_effects": sorted(set(side_effects)),
            }
        )
    return results


def _digest_subject(operation: str) -> str | None:
    if operation in S05_05_OPERATIONS:
        # The four S05-05 operations project their digest without a named
        # subject field, so every product case of this stage expects null.
        return None
    if operation == "data_scope_compile":
        return "DataScopePlan"
    if operation in {"data_scope_digest", "data_scope_validate"}:
        return "DataScope.scope_digest"
    return STAGE_DIGEST_SUBJECTS.get(operation)


def project_oracle_result(
    operation: str,
    actual: dict[str, Any],
    expected: dict[str, Any],
    side_effects: list[str] | None = None,
) -> dict[str, Any]:
    """The twelve-field oracle projection of one public dispatcher result.

    The source-tree oracle and the artifact-level oracle
    (``conformance/isolation.py``) compare against the same projection, so a
    published archive and the checkout cannot drift apart unnoticed.
    """
    canonical_hex = actual.get("canonical_hex")
    if actual.get("accepted"):
        if not isinstance(canonical_hex, str) or not canonical_hex:
            raise OracleError(f"accepted result lacks canonical bytes: {operation}")
        try:
            canonical = bytes.fromhex(canonical_hex)
        except ValueError as error:
            raise OracleError(f"accepted result canonical_hex is invalid: {operation}") from error
        canonical_sha256 = hashlib.sha256(canonical).hexdigest()
    else:
        if canonical_hex is not None:
            raise OracleError(f"rejected result exposes canonical bytes: {operation}")
        canonical_sha256 = None
    suppressed_effects = list(actual.get("suppressed_effects", []))
    return {
        "accepted": actual.get("accepted"),
        "error_code": actual.get("error_code"),
        "canonical_subject": expected.get("canonical_subject") if actual.get("accepted") else None,
        "canonical_sha256": canonical_sha256,
        "digest_subject": _digest_subject(operation) if actual.get("accepted") else None,
        "digest": actual.get("digest"),
        "proof_kind": actual.get("proof_kind"),
        "provenance_proof": actual.get("provenance_proof"),
        "decision": actual.get("decision"),
        "matched_rule_ids": actual.get("matched_rule_ids"),
        "suppressed_effects": suppressed_effects,
        "side_effects": list(side_effects or []),
    }


def _schema_result(operation: str, expected: dict[str, Any]) -> dict[str, Any]:
    accepted = expected["accepted"]
    decision = expected.get("decision")
    typed_decision = operation == "policy_decision" and accepted
    return {
        "operation": operation,
        "accepted": accepted,
        "error_code": expected["error_code"],
        "canonical_hex": "00" if accepted else None,
        "digest": expected["digest"],
        # The generated accepted PolicyDecisionResult carries the decision in
        # both value and decision; every other operation keeps value null.
        "value": decision if typed_decision else None,
        "proof_kind": expected.get("proof_kind"),
        "provenance_proof": expected.get("provenance_proof"),
        "decision": decision if typed_decision else None,
        "matched_rule_ids": expected["matched_rule_ids"],
        "suppressed_effects": expected["suppressed_effects"],
    }


def _validate_stage_expected(
    case: dict[str, Any],
    result_validator: Draft202012Validator,
) -> None:
    result_validator.validate(_schema_result(case["operation"], case["expected"]))
    expected = case["expected"]
    if case["operation"] == UNKNOWN_OPERATION and (
        expected["accepted"] is not False
        or expected["error_code"] != "invalid_request"
        or expected.get("digest") is not None
        or expected.get("matched_rule_ids") != []
        or expected.get("canonical_subject") is not None
        or expected.get("canonical_sha256") is not None
        or expected.get("digest_subject") is not None
    ):
        raise OracleError(
            f"unknown sentinel case must be the exact rejected sentinel: {case['case_id']}"
        )
    if expected["accepted"] and expected["suppressed_effects"] != []:
        raise OracleError(f"accepted case must suppress no effects: {case['case_id']}")
    if case["operation"] == "policy_bundle_self_validate":
        if expected["accepted"] != (expected["proof_kind"] == "SELF_ONLY"):
            raise OracleError(f"self proof kind must be SELF_ONLY exactly when accepted: {case['case_id']}")
        if expected["provenance_proof"] is not None:
            raise OracleError(f"self validation must never carry a provenance proof: {case['case_id']}")
        if expected["accepted"] and expected["digest_subject"] != "PolicyBundle.content_digest":
            raise OracleError(f"self validation digest subject mismatch: {case['case_id']}")
    if case["operation"] == "policy_bundle_provenance_validate":
        proof = expected["provenance_proof"]
        if expected["accepted"]:
            if expected["proof_kind"] != "PROVENANCE" or not isinstance(proof, dict):
                raise OracleError(f"provenance validation must carry a typed proof: {case['case_id']}")
            if (
                proof.get("schema") != S05_04_PROOF_DOMAIN
                or proof.get("proof_digest") != expected["digest"]
                or expected["digest_subject"] != "PolicyProvenanceProof.proof_digest"
                or expected["canonical_subject"] != "PolicyProvenanceProof minus proof_digest"
                or not isinstance(proof.get("source_digests"), list)
                or not 1 <= len(proof["source_digests"]) <= 3
            ):
                raise OracleError(f"provenance proof projection mismatch: {case['case_id']}")
            body = {key: item for key, item in proof.items() if key != "proof_digest"}
            recomputed = "sha256:" + hashlib.sha256(
                S05_04_PROOF_DOMAIN.encode("ascii") + b"\x00" + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
            ).hexdigest()
            if recomputed != proof["proof_digest"]:
                raise OracleError(f"provenance proof_digest does not cover its own body: {case['case_id']}")
        elif expected["proof_kind"] is not None or proof is not None:
            raise OracleError(f"rejected provenance validation must not carry a proof: {case['case_id']}")
    if not expected["accepted"] and expected["suppressed_effects"] != [
        "business_write",
        "grant_consumption",
        "permit_issuance",
        "success_audit",
        "external_send",
    ]:
        raise OracleError(f"rejected case has non-canonical suppressed effects: {case['case_id']}")
    if case["operation"] in S05_05_OPERATIONS:
        if case["operation"] == "policy_decision":
            if expected["accepted"]:
                if expected.get("decision") not in {"ALLOW", "DENY", "APPROVAL_REQUIRED"}:
                    raise OracleError(f"accepted decision case must carry a typed decision: {case['case_id']}")
            elif expected.get("decision") is not None or expected.get("matched_rule_ids") != []:
                raise OracleError(f"rejected decision case must not carry a decision: {case['case_id']}")
        elif expected.get("decision") is not None or expected.get("matched_rule_ids") != []:
            raise OracleError(f"{case['operation']} case must not carry a decision: {case['case_id']}")
        if expected.get("proof_kind") is not None or expected.get("provenance_proof") is not None:
            raise OracleError(f"{case['operation']} case must not carry a proof: {case['case_id']}")
    if expected["side_effects"] != []:
        raise OracleError(f"case must prohibit side effects: {case['case_id']}")


def _request_is_schema_valid(raw: bytes, operation: str, validator: Draft202012Validator) -> bool:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return isinstance(value, dict) and value.get("operation") == operation and validator.is_valid(value)


def _expr_nodes_any(value: Any) -> int:
    if isinstance(value, dict):
        return (1 if "op" in value else 0) + sum(
            _expr_nodes_any(item) for item in value.values()
        )
    if isinstance(value, list):
        return sum(_expr_nodes_any(item) for item in value)
    return 0


def _stage_cases(
    oracle_root: Path,
    schema: dict[str, Any],
    fixtures: dict[str, dict[str, Any]],
    callable_operations: set[str],
    stage: str,
) -> tuple[list[dict[str, Any]], list[bytes]]:
    cases: list[dict[str, Any]] = []
    raws: list[bytes] = []
    for filename in STAGE_CASE_FILES[stage]:
        document = _load(oracle_root / "cases" / filename)
        document_stage = document.get("stage")
        if document_stage not in STAGES or STAGES.index(document_stage) > STAGES.index(stage):
            raise OracleError(f"invalid stage-owned case document: {filename}")
        if not isinstance(document.get("cases"), list):
            raise OracleError(f"invalid stage-owned case document: {filename}")
        for case in document["cases"]:
            if case.get("stage") != document_stage or case.get("case_kind") != "raw_bytes":
                raise OracleError(f"invalid stage-owned case boundary: {case.get('case_id')}")
            if case.get("fixture_path") != "fixture-index.json":
                raise OracleError(f"invalid stage-owned fixture path: {case.get('case_id')}")
            if (
                case.get("operation") != UNKNOWN_OPERATION
                and case.get("operation") not in callable_operations
            ):
                raise OracleError(
                    f"{document_stage} case uses a non-callable operation: {case.get('case_id')}"
                )
            fixture = fixtures.get(case.get("fixture_id"))
            if fixture is None or fixture.get("input_sha256") != case.get("input_sha256"):
                raise OracleError(
                    f"{document_stage} case fixture binding mismatch: {case.get('case_id')}"
                )
            if fixture.get("operation") != case.get("operation"):
                raise OracleError(
                    f"{document_stage} fixture operation mismatch: {case.get('case_id')}"
                )
            raw = base64.b64decode(fixture["raw_base64"], validate=True)
            cases.append(case)
            raws.append(raw)
    _validate_cases(cases, schema)
    ids = [case["case_id"] for case in cases]
    if len(ids) != len(set(ids)):
        raise OracleError(f"{stage} cases must contain unique entries")
    if stage == STAGE_02 and len(ids) != STAGE_02_CASE_COUNT:
        raise OracleError(
            f"S05-02 cases must contain exactly {STAGE_02_CASE_COUNT} unique entries: {len(ids)}"
        )
    if {case["operation"] for case in cases} - {UNKNOWN_OPERATION} != callable_operations:
        raise OracleError(
            f"{stage} runnable case operations differ from the catalog allowlist"
        )
    return cases, raws


STAGE_BUDGET_CONTROL_KEYS = {
    "budget_key",
    "limit",
    "measured",
    "request_bytes",
    "json_nodes",
    "policy_expr_nodes",
    "rule_count",
    "effective_action_count",
    "relation_edge_count",
    "work_units",
    "deadline_ms",
    "injected_monotonic_elapsed_ms",
    "all_children_schema_valid",
    "only_target_aggregate_exceeds",
}


def _stage_budget_metrics(
    raw: bytes,
    request: dict[str, Any],
    controls: dict[str, Any],
    request_schema: dict[str, Any],
    work_formula: str,
) -> dict[str, int]:
    """Independently measure one stage-owned budget fixture from its raw bytes.

    The work-unit variables follow the frozen registry formula. rule_count,
    effective_action_count and relation_edge_count are structural counts of
    the request shape (rules carried or compiled, effective actions, and the
    scope/reference edges the operation has to verify).
    """

    try:
        Draft202012Validator(request_schema).validate(request)
    except Exception as error:
        raise OracleError(
            f"stage budget fixture is not a schema-valid raw request: {error}"
        ) from error
    parsed, json_nodes = parse_raw_json(raw)
    if parsed != request or json_nodes != _node_count(request):
        raise OracleError("stage budget fixture parsing was not deterministic")
    operation = request["operation"]
    expr_nodes = _expr_nodes_any(request)
    rule_count = 0
    effective_action_count = 0
    relation_edges = 0
    if operation == "policy_source_digest":
        rule_count = 1 if request.get("direct_rule") is not None else 0
        relation_edges = sum(
            request.get(key) is not None
            for key in ("role_definition", "role_binding", "permission", "direct_rule")
        ) + (1 if request.get("role_binding") is not None else 0)
    elif operation == "policy_rbac_inputs_digest":
        inputs = request["inputs"]
        relation_edges = sum(
            len(item["role_definitions"]) + len(item["role_bindings"]) for item in inputs
        ) + sum(len(item["role_bindings"]) for item in inputs)
    elif operation == "policy_rbac_compile":
        roles = {role["role_id"]: role for role in request["role_definitions"]}
        rule_count = sum(
            len(roles[binding["role_id"]]["permissions"])
            if binding["role_id"] in roles
            else 0
            for binding in request["role_bindings"]
        )
        effective_action_count = len(request["effective_actions"])
        relation_edges = len(request["role_definitions"]) + 2 * len(
            request["role_bindings"]
        )
    elif operation == "policy_composition_digest":
        relation_edges = len(request["policy_dependencies"])
    elif operation == "policy_head_validate":
        bundle = request.get("bundle")
        if bundle is not None:
            rule_count = len(bundle["rules"])
            effective_action_count = len(bundle["effective_actions"])
        # bundle.policy_dependencies must equal value.policy_dependencies and
        # is therefore never counted as a second set of relation edges.
        relation_edges = len(request["value"]["policy_dependencies"]) + sum(
            len(request[member]["policy_dependencies"])
            for member in ("previous", "checkpoint")
            if request.get(member) is not None
        )
    elif operation in {
        "authorization_data_scope_validate",
        "delegation_constraints_validate",
    }:
        # Neither operation carries rules, effective actions or relation edges.
        rule_count = 0
        effective_action_count = 0
        relation_edges = 0
    elif operation in S05_04_OPERATIONS:
        value = request["value"]
        if operation == "policy_fragment_digest":
            fragment_rules = value["rules"]
            effective_actions = value["effective_actions"]
            dependencies, manifest_actions, rbac_inputs = [], {}, []
        elif operation == "policy_bundle_self_validate":
            fragment_rules = value["rules"]
            effective_actions = value["effective_actions"]
            dependencies, manifest_actions, rbac_inputs = value["policy_dependencies"], {}, []
        else:
            fragment_rules = [rule for fragment in value["fragments"] for rule in fragment["rules"]]
            effective_actions = [action for fragment in value["fragments"] for action in fragment["effective_actions"]]
            if operation == "policy_bundle_provenance_validate":
                dependencies, manifest_actions, rbac_inputs = value["bundle"]["policy_dependencies"], value["manifest_actions"], value["rbac_inputs"]
            else:
                dependencies, manifest_actions, rbac_inputs = value["policy_dependencies"], value["manifest_actions"], value["rbac_inputs"]
        # The frozen budget fixtures count policy expression nodes in fragment
        # rule conditions only; permission conditions are relation edges instead.
        expr_nodes = sum(_expr_nodes(rule["conditions"]) for rule in fragment_rules)
        rule_count = len(fragment_rules)
        effective_action_count = len(effective_actions)
        permissions = [permission for item in rbac_inputs for role in item["role_definitions"] for permission in role["permissions"]]
        bindings = [binding for item in rbac_inputs for binding in item["role_bindings"]]
        relation_edges = (
            len(dependencies)
            + sum(len(rule["actions"]) for rule in fragment_rules)
            + len(manifest_actions)
            + len(permissions)
            + len(bindings) * len(permissions)
        )
    injected_deadline = controls.get("injected_monotonic_elapsed_ms", 50)
    if not isinstance(injected_deadline, int) or isinstance(injected_deadline, bool):
        raise OracleError("deadline fixture injection must be an integer")
    work_units = _evaluate_work_formula(
        work_formula,
        {
            "json_nodes": json_nodes,
            "policy_expr_nodes": expr_nodes,
            "rule_count": rule_count,
            "effective_action_count": effective_action_count,
            "relation_edge_count": relation_edges,
        },
    )
    return {
        "request_bytes": len(raw),
        "json_nodes": json_nodes,
        "policy_expr_nodes": expr_nodes,
        "rule_count": rule_count,
        "effective_action_count": effective_action_count,
        "relation_edge_count": relation_edges,
        "work_units": work_units,
        "deadline_ms": injected_deadline,
    }


def _check_stage_budget_controls(
    case: dict[str, Any],
    fixture: dict[str, Any],
    raw: bytes,
    profile: dict[str, Any],
    request_schema: dict[str, Any],
) -> dict[str, Any] | None:
    controls = fixture.get("oracle_controls")
    if controls == {}:
        return None
    if isinstance(controls, dict) and set(controls) == {"injected_runtime_fault"}:
        # Runtime fault controls are dispatched through each runtime's
        # test-only injection path; they are not budget measurements.
        return None
    if not isinstance(controls, dict) or set(controls) - STAGE_BUDGET_CONTROL_KEYS:
        raise OracleError(
            f"stage-owned fixture controls are not budget measurements: {case['case_id']}"
        )
    budget_key = controls.get("budget_key")
    if budget_key not in BUDGET_KEYS:
        raise OracleError(f"unsupported stage budget target: {case['case_id']}")
    try:
        request = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise OracleError(f"stage budget fixture is not complete JSON: {case['case_id']}") from error
    if not isinstance(request, dict) or request.get("operation") != case["operation"]:
        raise OracleError(f"stage budget fixture operation mismatch: {case['case_id']}")
    metrics = _stage_budget_metrics(
        raw, request, controls, request_schema, profile["work_units_formula"]
    )
    expected_controls = {
        "budget_key": budget_key,
        "limit": profile["limits"][budget_key],
        "measured": metrics[budget_key],
        **{key: metrics[key] for key in (
            "request_bytes",
            "json_nodes",
            "policy_expr_nodes",
            "rule_count",
            "effective_action_count",
            "relation_edge_count",
            "work_units",
            "deadline_ms",
        )},
        "all_children_schema_valid": True,
        "only_target_aggregate_exceeds": True,
    }
    if budget_key == "deadline_ms":
        expected_controls["injected_monotonic_elapsed_ms"] = metrics["deadline_ms"]
    elif "injected_monotonic_elapsed_ms" in controls:
        # A still injected clock (0 ms) isolates a request_bytes rejection from
        # the aggregate deadline on slow hosts.
        expected_controls["injected_monotonic_elapsed_ms"] = metrics["deadline_ms"]
    if controls != expected_controls:
        raise OracleError(
            f"stage budget fixture controls are not derived measurements: {case['case_id']}"
        )
    exceeded = [key for key in BUDGET_KEYS if metrics[key] > profile["limits"][key]]
    if (
        exceeded != [budget_key]
        or metrics[budget_key] != profile["limits"][budget_key] + 1
    ):
        raise OracleError(f"stage budget fixture target isolation failed: {case['case_id']}")
    measurement = {key: metrics[key] for key in BUDGET_KEYS}
    actual = evaluate_budget(measurement, profile)
    _assert_outcome(case["case_id"], actual, case["expected"])
    return {
        "case_id": case["case_id"],
        "budget_key": budget_key,
        "measurement": measurement,
        "input_sha256": fixture["input_sha256"],
    }


def _cumulative_operations(catalog: dict[str, Any], stage: str) -> set[str]:
    """Derive the stage allowlist from the inventory instead of a hardcoded list."""

    order = ("S05-02", "S05-03", "S05-04", "S05-05", "S05-06")
    return {
        item["operation"]
        for item in catalog["policy_operation_inventory"]
        if item["implemented_in_stage"] in order
        and order.index(item["implemented_in_stage"]) <= order.index(stage)
    }


def stage_oracle_cases(
    stage: str,
    *,
    repository: Path | None = None,
    oracle_root: Path | None = None,
) -> list[dict[str, Any]]:
    """The stage-owned oracle cases with their raw public request bytes.

    The artifact-level oracle in ``conformance/isolation.py`` drives the
    published wheel, sdist and npm tarball over exactly these cases, so every
    installed archive executes the same oracle as the source tree.
    """

    if stage not in STAGES:
        raise OracleError(f"stage runner semantics are not implemented for {stage}")
    repository = (repository or REPOSITORY).resolve()
    oracle_root = (oracle_root or ORACLE_ROOT).resolve()
    catalog = _load(repository / "contract/generated/catalog.json")
    schema = _load(oracle_root / "case.schema.json")
    Draft202012Validator.check_schema(schema)
    fixture_schema = _load(oracle_root / "fixture-index.schema.json")
    fixtures_doc = _load(oracle_root / "fixture-index.json")
    fixtures = _fixture_map(
        fixtures_doc,
        fixture_schema,
        oracle_root / "fixture-index.schema.json",
    )
    allowlist = catalog.get("policy_operation_registry", {}).get("stage_allowlists", {}).get(stage)
    if not isinstance(allowlist, list) or set(allowlist) != _cumulative_operations(catalog, stage):
        raise OracleError(
            f"catalog {stage} allowlist must equal the inventory operations implemented through {stage}"
        )
    cases, raws = _stage_cases(oracle_root, schema, fixtures, set(allowlist), stage)
    return [
        {
            "case": case,
            "raw": raw,
            # The oracle controls are harness injections (deadline clock,
            # runtime fault, budget measurement).  They never enter the
            # public request, so a published archive cannot reproduce them.
            "oracle_controls": dict(fixtures[case["fixture_id"]].get("oracle_controls") or {}),
        }
        for case, raw in zip(cases, raws, strict=True)
    ]


def _with_deterministic_policy_clock(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Freeze unspecified Policy clocks at 0 ms without overriding fixture controls.

    Missing ``injected_ms`` means the fixture did not inject a clock. Both the
    standalone runner and the L0 wrapper use this policy so neither falls back
    to real wall time; explicit fixture values such as 51 are preserved for
    deterministic deadline rejection.
    """
    return [
        item if item.get("injected_ms") is not None else {**item, "injected_ms": 0}
        for item in items
    ]


def _policy_dispatch_items(
    cases: list[dict[str, Any]],
    raws: list[bytes],
    fixtures: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build observed-runner items with the shared deterministic clock default."""
    dispatch_items: list[dict[str, Any]] = []
    for case, raw in zip(cases, raws, strict=True):
        controls = fixtures[case["fixture_id"]]["oracle_controls"] or {}
        dispatch_items.append(
            {
                "raw": raw,
                "injected_ms": controls.get("injected_monotonic_elapsed_ms"),
                "fault": controls.get("injected_runtime_fault"),
            }
        )
    return _with_deterministic_policy_clock(dispatch_items)


def run_stage(stage: str, *, repository: Path | None = None, oracle_root: Path | None = None) -> dict[str, Any]:
    if stage not in STAGES:
        raise OracleError(f"stage runner semantics are not implemented for {stage}")
    execution_isolation = _verify_os_sandbox()
    repository = (repository or REPOSITORY).resolve()
    oracle_root = (oracle_root or ORACLE_ROOT).resolve()
    catalog = _load(repository / "contract/generated/catalog.json")
    manifest = _load(oracle_root / "case-manifest.json")
    manifest_stage = manifest.get("stage")
    # The requested stage selects the case set; the checked-in manifest may
    # target the same or a later stage (the dispatchers then route more
    # operations), so an earlier stage keeps running with unchanged results.
    if manifest_stage not in STAGES or STAGES.index(manifest_stage) < STAGES.index(stage):
        raise OracleError(
            f"{stage} requires a manifest at or after {stage} (manifest stage: {manifest_stage})"
        )
    registry = catalog.get("policy_operation_registry", {})
    allowlist = registry.get("stage_allowlists", {}).get(stage)
    if not isinstance(allowlist, list) or set(allowlist) != _cumulative_operations(catalog, stage):
        raise OracleError(
            f"catalog {stage} allowlist must equal the inventory operations implemented through {stage}"
        )
    callable_operations = set(allowlist)
    dispatcher_allowlist = manifest.get("callable_allowlist")
    if dispatcher_allowlist != registry.get("stage_allowlists", {}).get(manifest_stage):
        # List equality: order and uniqueness are part of the manifest contract.
        raise OracleError(
            f"manifest callable allowlist differs from catalog {manifest_stage}"
        )
    if not callable_operations <= set(dispatcher_allowlist):
        raise OracleError(
            f"manifest callable allowlist must contain every {stage} operation"
        )
    expected_case_files = [f"cases/{name}" for name in sorted(STAGE_CASE_FILES[stage])]
    if not set(expected_case_files) <= set(manifest.get("case_files", [])):
        raise OracleError("manifest stage-owned case files are not a superset of the requested stage")
    if manifest.get("fixture_index") != "fixture-index.json":
        raise OracleError("manifest must bind fixture-index.json")

    schema = _load(oracle_root / "case.schema.json")
    Draft202012Validator.check_schema(schema)
    fixtures_doc = _load(oracle_root / "fixture-index.json")
    fixture_schema = _load(oracle_root / "fixture-index.schema.json")
    fixtures = _fixture_map(fixtures_doc, fixture_schema, oracle_root / "fixture-index.schema.json")
    request_schema = _load(
        repository / "contract/generated/json-schema/policy-operation-request.json"
    )
    result_schema = _load(repository / "contract/generated/json-schema/policy-operation-result.json")
    request_validator = Draft202012Validator(request_schema)
    result_validator = Draft202012Validator(result_schema)
    profile = catalog.get("policy_budget_profiles", {}).get("S05_OPERATION_BUDGET_V1")
    if not isinstance(profile, dict):
        raise OracleError("budget definitions drifted from the Wire registry")
    cases, raws = _stage_cases(oracle_root, schema, fixtures, callable_operations, stage)
    budget_results: list[dict[str, Any]] = []
    for case, raw in zip(cases, raws, strict=True):
        _validate_stage_expected(case, result_validator)
        schema_valid = _request_is_schema_valid(raw, case["operation"], request_validator)
        if case["expected"]["accepted"] and not schema_valid:
            raise OracleError(f"accepted public request fails generated schema: {case['case_id']}")
        budget = _check_stage_budget_controls(
            case, fixtures[case["fixture_id"]], raw, profile, request_schema
        )
        if budget is not None:
            budget_results.append(budget)
    supported_features = set(catalog.get("features", []))
    reference_results: list[dict[str, Any]] = []
    for case, raw in zip(cases, raws, strict=True):
        # Budget and runtime-fault controls are dispatcher-only injections; the
        # reference model evaluates semantics of the plain raw request.
        if (
            case["operation"] not in S05_04_OPERATIONS
            and case["operation"] not in S05_05_OPERATIONS
        ) or fixtures[case["fixture_id"]]["oracle_controls"]:
            reference_results.append(None)
            continue
        if case["operation"] in S05_05_OPERATIONS:
            reference = evaluate_s05_05_outcome(raw, supported_features, request_validator)
        else:
            reference = evaluate_s05_04_outcome(raw, supported_features, request_validator)
        if reference["accepted"] != case["expected"]["accepted"] or (
            reference["error_code"] or None
        ) != case["expected"]["error_code"]:
            raise OracleError(
                f"reference evaluator outcome mismatch: {case['case_id']}: "
                f"expected={case['expected']['accepted']}/{case['expected']['error_code']} "
                f"reference={reference['accepted']}/{reference['error_code']}"
            )
        if reference["accepted"]:
            reference_sha256 = hashlib.sha256(bytes.fromhex(reference["canonical_hex"])).hexdigest()
            if (
                reference_sha256 != case["expected"]["canonical_sha256"]
                or reference["digest"] != case["expected"]["digest"]
                or reference["proof_kind"] != case["expected"]["proof_kind"]
                or reference["provenance_proof"] != case["expected"]["provenance_proof"]
            ):
                raise OracleError(f"reference evaluator projection mismatch: {case['case_id']}")
        reference_results.append(reference)
    dispatch_items = _policy_dispatch_items(cases, raws, fixtures)

    foundation = run("S05-01", repository=repository, oracle_root=oracle_root)
    observed_results = (
        _dispatch_many_python_observed(repository, "foundation_contract", dispatch_items),
        _dispatch_many_python_observed(repository, "foundation_sdk", dispatch_items),
        _dispatch_many_typescript_observed(repository, dispatch_items),
    )
    case_results: list[dict[str, Any]] = []
    for case_index, case in enumerate(cases):
        observed = [side["records"][case_index] for side in observed_results]
        for label, record in zip(("contract", "python", "typescript"), observed, strict=True):
            if not isinstance(record, dict):
                raise OracleError(f"{label} returned a non-object observation: {case['case_id']}")
            actual = record.get("result")
            side_effects = record.get("side_effects")
            if not isinstance(actual, dict):
                raise OracleError(f"{label} returned a non-object: {case['case_id']}")
            if not isinstance(side_effects, list) or not all(isinstance(item, str) for item in side_effects):
                raise OracleError(f"{label} returned invalid side effects: {case['case_id']}")
            if actual.get("operation") != case["operation"]:
                raise OracleError(
                    f"{label} operation identity mismatch: {case['case_id']}: "
                    f"expected={case['operation']!r} actual={actual.get('operation')!r}"
                )
            try:
                result_validator.validate(actual)
            except Exception as error:
                raise OracleError(
                    f"{label} result schema failure: {case['case_id']}: {actual!r}"
                ) from error
            projected = project_oracle_result(case["operation"], actual, case["expected"], side_effects)
            if projected != case["expected"]:
                raise OracleError(
                    f"{label} expected mismatch: {case['case_id']}: "
                    f"expected={case['expected']!r} actual={projected!r}"
                )
        actual_results = [record["result"] for record in observed]
        if actual_results[0] != actual_results[1] or actual_results[0] != actual_results[2]:
            raise OracleError(f"cross-language result mismatch: {case['case_id']}")
        contract = actual_results[0]
        contract_side_effects = observed[0]["side_effects"]
        case_results.append(
            {
                "case_id": case["case_id"],
                "operation": case["operation"],
                "accepted": contract["accepted"],
                "error_code": contract["error_code"],
                "canonical_sha256": hashlib.sha256(bytes.fromhex(contract["canonical_hex"])).hexdigest()
                if contract["accepted"]
                else None,
                "digest": contract["digest"],
                "suppressed_effects": contract["suppressed_effects"],
                "side_effects": contract_side_effects,
            }
        )

    accepted_index = next(
        (index for index, case in enumerate(cases) if case["expected"]["accepted"]), None
    )
    if accepted_index is None:
        raise OracleError("effect oracle guard requires an accepted case")
    guard_actual = dict(observed_results[0]["records"][accepted_index]["result"])
    guard_case = cases[accepted_index]
    clean_actual = observed_results[0]["records"][accepted_index]["result"]
    guard_actual["suppressed_effects"] = list(REJECTED_EFFECTS)
    if project_oracle_result(
        guard_case["operation"], guard_actual, guard_case["expected"], []
    ) == guard_case["expected"]:
        raise OracleError("accepted suppressed_effects regression is masked")
    if project_oracle_result(
        guard_case["operation"],
        clean_actual,
        guard_case["expected"],
        ["business_write"],
    ) == guard_case["expected"]:
        raise OracleError("side_effect regression is masked")
    bypass_probes = {
        label: _check_effect_probes(
            label,
            side["effect_probes"],
            TYPESCRIPT_EFFECT_PROBES if label == "typescript" else PYTHON_EFFECT_PROBES,
            guard_case,
            clean_actual,
        )
        for label, side in zip(
            ("contract", "python", "typescript"), observed_results, strict=True
        )
    }
    effect_guard = {
        "status": "PASS",
        "accepted_suppressed_effects_regression_detected": True,
        "side_effect_regression_detected": True,
        "trap_bypass_probes": bypass_probes,
        "coverage_note": (
            "Observed inside the per-dispatch trap window: Python audit events for open "
            "with write flags, os.mkdir/rmdir/remove/rename/replace/link/symlink/truncate/chmod, "
            "shutil.copyfile/move/rmtree, socket.*, urllib.*, subprocess.Popen, os.system, "
            "os.posix_spawn/posix_spawnp/spawn/exec/fork and pty.spawn; TypeScript patches for "
            "path-based and fd-based fs write APIs (sync, callbacks via the patched promise and "
            "sync surface, createWriteStream), child_process spawn/exec/fork, net Socket connect, "
            "dgram sockets and fetch. These are runtime traps, not OS-level isolation."
        ),
        "known_bypass_categories": [
            "python: ctypes / libc direct calls (ctypes.CDLL(None).open/write, libc.system)",
            "python: os.utime / os.chown metadata changes",
            "typescript: process.binding('fs')",
            "typescript: callback-form fs.mkdir/rename/chmod/utimes/chown",
            "typescript: worker_threads.Worker side effects outside the main thread",
        ],
        "os_sandbox_containment": (
            "The trap bypass categories above are attempted without process traps by "
            "conformance/tests/test_policy_os_isolation.py and denied by "
            "execution_isolation before a dispatch can report PASS."
        ),
        "static_import_guard": (
            "conformance/tests/test_policy_import_guard.py; imports only; "
            "computed/importlib and native paths are contained by execution_isolation"
        ),
        "execution_isolation": execution_isolation,
    }

    target_operations = {item["operation"] for item in catalog["policy_operation_inventory"]}
    # Future means "not routed by the dispatchers under test", which follows
    # the manifest stage rather than the requested case-selection stage.
    future_operations = sorted(target_operations - set(dispatcher_allowlist))
    future_raws = [
        json.dumps({"operation": operation, "value": None}, separators=(",", ":")).encode()
        for operation in future_operations
    ]
    future_results = {
        "contract": _dispatch_many_python(repository, "foundation_contract", future_raws),
        "python": _dispatch_many_python(repository, "foundation_sdk", future_raws),
        "typescript": _dispatch_many_typescript(repository, future_raws),
    }
    for label, values in future_results.items():
        for operation, actual in zip(future_operations, values, strict=True):
            if actual.get("operation") != operation or actual.get("accepted") is not False:
                raise OracleError(f"{label} routed future operation: {operation}")
            if actual.get("error_code") != "invalid_request":
                raise OracleError(f"{label} future operation error mismatch: {operation}")

    observed_side_effects = sorted(
        {effect for item in case_results for effect in item["side_effects"]}
    )
    provenance = _load(repository / "contract/provenance/wire-source.json")
    return {
        "status": "PASS",
        "stage": stage,
        "dispatcher_stage": manifest_stage,
        "machine_identity": catalog["machine_identity"],
        "generation_profile": catalog["generation_profile"],
        "provenance_digest": provenance["provenance_digest"],
        "target_operation_count": len(target_operations),
        "implemented_operation_count": len(callable_operations),
        "dispatcher_callable_count": len(dispatcher_allowlist),
        "callable_allowlist": dispatcher_allowlist,
        "runnable_operations": allowlist,
        "future_operation_count": len(future_operations),
        "future_operations": future_operations,
        "stage_owned_case_count": len(cases),
        "operation_case_counts": {
            operation: sum(case["operation"] == operation for case in cases)
            for operation in allowlist
        },
        "stage_owned_case_files": list(STAGE_CASE_FILES[stage]),
        "reference_evaluated_case_count": sum(item is not None for item in reference_results),
        "budget_case_count": len(budget_results),
        "budget_results": sorted(budget_results, key=lambda item: item["case_id"]),
        "fixture_count": len(fixtures),
        "foundation": foundation,
        "cases": case_results,
        "future_results": future_results,
        "effects": {
            "side_effects": observed_side_effects,
            "side_effect_count": len(observed_side_effects),
        },
        "effect_oracle_guard": effect_guard,
        "execution_isolation": execution_isolation,
        "adapter_contract": "public raw UTF-8 bytes through Contract, Python, and TypeScript package roots",
        "UNCOVERED": [
            "real Policy service, storage, network, PEP and business query executor",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="S05 test-only Policy oracle")
    parser.add_argument("--stage", required=True)
    args = parser.parse_args()
    try:
        if args.stage in STAGES:
            report = run_stage(args.stage)
        else:
            report = run(args.stage)
    except (OracleError, OSError, ValueError, TypeError) as error:
        print(f"Policy oracle FAIL: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
