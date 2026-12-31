from __future__ import annotations

import hmac
import os
import stat
from pathlib import Path
from typing import Protocol

from foundation_core.identity_saga.models import CONTROL, SagaError


class ClientSecretSink(Protocol):
    def deliver(self, *, tenant_id: str, mapping_id: str, client_id: str, secret: str) -> None: ...


def _validate_secret(secret: object) -> bytes:
    if not isinstance(secret, str) or not secret or len(secret) > 4096:
        raise SagaError("secret_delivery_failed", "client secret is invalid")
    if any(ord(char) < 32 or ord(char) == 127 for char in secret) or secret != secret.strip():
        raise SagaError("secret_delivery_failed", "client secret contains invalid characters")
    return secret.encode("utf-8")


class ProtectedFileSecretSink:
    """Deliver a client secret to one explicit 0600 regular file."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        raw = os.fspath(path)
        if not isinstance(raw, str) or not raw or len(raw) > 4096:
            raise SagaError("validation_error", "secret output path is invalid")
        if CONTROL.search(raw) or "\x00" in raw or not os.path.isabs(raw):
            raise SagaError("validation_error", "secret output path must be absolute")
        self._path = Path(raw)

    def __repr__(self) -> str:
        return "ProtectedFileSecretSink(path=[REDACTED])"

    @property
    def path(self) -> Path:
        return self._path

    def _check_parent(self) -> None:
        parent = self._path.parent
        try:
            metadata = parent.lstat()
        except OSError:
            raise SagaError("secret_delivery_failed", "secret output directory is unavailable") from None
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise SagaError("secret_delivery_failed", "secret output directory must be a real directory")

    def _existing_matches(self, expected: bytes) -> None:
        try:
            metadata = self._path.lstat()
        except OSError:
            raise SagaError("secret_delivery_failed", "secret output path cannot be inspected") from None
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise SagaError("secret_delivery_conflict", "secret output path exists and is not a regular file")
        if metadata.st_mode & 0o777 != 0o600:
            raise SagaError("secret_delivery_conflict", "existing secret output permissions are not 0600")
        if metadata.st_size > 4096:
            raise SagaError("secret_delivery_conflict", "existing secret output is too large")
        try:
            flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(self._path, flags)
        except OSError:
            raise SagaError("secret_delivery_failed", "secret output path cannot be read") from None
        try:
            current = os.read(descriptor, 4097)
        except OSError:
            raise SagaError("secret_delivery_failed", "secret output path cannot be read") from None
        finally:
            os.close(descriptor)
        if len(current) > 4096 or not hmac.compare_digest(current, expected):
            raise SagaError("secret_delivery_conflict", "existing secret output differs from delivered secret")

    def deliver(self, *, tenant_id: str, mapping_id: str, client_id: str, secret: str) -> None:
        payload = _validate_secret(secret)
        self._check_parent()
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            descriptor = os.open(self._path, flags, 0o600)
        except FileExistsError:
            self._existing_matches(payload)
            return
        except OSError:
            raise SagaError("secret_delivery_failed", "secret output cannot be created") from None
        try:
            os.fchmod(descriptor, 0o600)
            view = memoryview(payload)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise OSError("short write")
                view = view[written:]
            os.fsync(descriptor)
        except OSError:
            try:
                os.close(descriptor)
            except OSError:
                pass
            try:
                self._path.unlink()
            except OSError:
                pass
            raise SagaError("secret_delivery_failed", "secret output cannot be written") from None
        finally:
            try:
                os.close(descriptor)
            except OSError:
                pass
