"""Minimal real HTTP control plane for the Foundation API identity slice.

Routes:
- ``POST /v1/foundation/sessions/{session_id}:revoke`` (frozen Wire path);
- non-Wire operational ``GET /healthz`` and ``GET /readyz``;
- every other path/method returns a uniform RFC 9457 ``404 not_found``.

The server never exposes ``/capabilities`` or any other ``/v1/foundation/**``
endpoint (decision D1); bootstrap, sync, fence, manifests, approvals, grants,
permits, audit and usage remain UNCOVERED.
"""

from __future__ import annotations

import json
import re
import sys
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

import psycopg

from foundation_contract.errors import ContractError
from foundation_contract.http_events import validate_idempotency_key
from foundation_core.identity.oidc import OidcTokenVerifier
from foundation_core.identity.service import IdentityService

from .auth import AdminAuthenticator, AuthFailure
from .config import ApiConfig, ApiConfigurationError, load_api_config
from .db import ping
from .problems import (
    CONTRACT_VERSION,
    RequestIdError,
    RenderedResponse,
    generate_request_id,
    json_response,
    lenient_request_id,
    problem_response,
    request_id_values,
    resolve_request_id,
)
from .sessions import (
    MAX_BODY_BYTES,
    RequestValidationError,
    RevokeRequest,
    SessionRevoker,
    UnavailableError,
    normalize_content_type,
)
from .trust import TrustUnavailable, load_trust_state


REVOKE_ROUTE = re.compile(r"^/v1/foundation/sessions/([^/]+):revoke$", re.ASCII)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class RouteResult:
    response: RenderedResponse
    request_id: str
    caller_id: str | None
    error_code: str | None


class ApiApp:
    """Request routing and dependencies for one Foundation API process."""

    def __init__(
        self,
        *,
        config: ApiConfig,
        authenticator: AdminAuthenticator,
        revoker: SessionRevoker,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.config = config
        self.authenticator = authenticator
        self.revoker = revoker
        self.clock = clock or _utc_now

    def readiness(self, request_id: str) -> RenderedResponse:
        try:
            ping(self.config.db)
            trust = load_trust_state(self.config, effective_now=self.clock().astimezone(timezone.utc))
        except (TrustUnavailable, psycopg.Error, OSError):
            return problem_response("unavailable", request_id=request_id)
        del trust
        return json_response(200, {"status": "ready"}, request_id=request_id)

    def handle(
        self,
        *,
        method: str,
        raw_target: str,
        headers: Sequence[tuple[str, str]],
        body: bytes,
        body_truncated: bool,
    ) -> RouteResult:
        values = _header_values(headers)
        method = method.upper()
        split = urlsplit(raw_target)
        path = split.path
        query = split.query

        if method == "GET" and path == "/healthz":
            request_id = lenient_request_id(values.get("x-request-id", []))
            return RouteResult(
                json_response(200, {"status": "ok"}, request_id=request_id),
                request_id,
                None,
                None,
            )
        if method == "GET" and path == "/readyz":
            request_id = lenient_request_id(values.get("x-request-id", []))
            response = self.readiness(request_id)
            error_code = None if response.status == 200 else "unavailable"
            return RouteResult(response, request_id, None, error_code)

        if method != "POST":
            request_id = lenient_request_id(values.get("x-request-id", []))
            return RouteResult(
                problem_response("not_found", request_id=request_id, object_level=True),
                request_id,
                None,
                "not_found",
            )
        match = REVOKE_ROUTE.fullmatch(path)
        if match is None:
            request_id = lenient_request_id(values.get("x-request-id", []))
            return RouteResult(
                problem_response("not_found", request_id=request_id, object_level=True),
                request_id,
                None,
                "not_found",
            )

        try:
            request_id = resolve_request_id(values.get("x-request-id", []))
        except RequestIdError:
            generated = generate_request_id()
            return RouteResult(
                problem_response("invalid_request", request_id=generated),
                generated,
                None,
                "invalid_request",
            )

        try:
            caller = self.authenticator.authenticate(values.get("authorization", []))
        except AuthFailure as failure:
            if failure.code == "unavailable":
                return RouteResult(
                    problem_response("unavailable", request_id=request_id),
                    request_id,
                    None,
                    "unavailable",
                )
            code = failure.code
            return RouteResult(
                problem_response(code, request_id=request_id),
                request_id,
                None,
                code,
            )

        idempotency_values = values.get("idempotency-key", [])
        try:
            if len(idempotency_values) != 1:
                raise ContractError("invalid_request", "Idempotency-Key must appear exactly once")
            idempotency_key = validate_idempotency_key(idempotency_values[0])
        except ContractError:
            return RouteResult(
                problem_response("invalid_request", request_id=request_id),
                request_id,
                caller.caller_id,
                "invalid_request",
            )

        content_type, content_type_valid = normalize_content_type(values.get("content-type", []))
        revoke_request = RevokeRequest(
            session_id=match.group(1),
            path=path,
            content_type=content_type,
            content_type_valid=content_type_valid,
            query_ok=(query == "" and not raw_target.endswith("?")),
            raw_body=body,
            body_truncated=body_truncated,
            request_id=request_id,
            idempotency_key=idempotency_key,
            caller_id=caller.caller_id,
            now=self.clock().astimezone(timezone.utc),
        )
        try:
            response = self.revoker.revoke(revoke_request)
        except UnavailableError:
            return RouteResult(
                problem_response("unavailable", request_id=request_id),
                request_id,
                caller.caller_id,
                "unavailable",
            )
        error_code = None
        if response.status >= 400:
            try:
                payload = json.loads(response.body.decode("utf-8"))
                if isinstance(payload, dict) and isinstance(payload.get("error_code"), str):
                    error_code = payload["error_code"]
            except (UnicodeDecodeError, json.JSONDecodeError):
                error_code = "internal"
        return RouteResult(response, request_id, caller.caller_id, error_code)


def _header_values(headers: Sequence[tuple[str, str]]) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    for name, value in headers:
        key = name.lower()
        values.setdefault(key, []).append(value)
    return values


def _header_values_of(headers: Sequence[tuple[str, str]], name: str) -> list[str]:
    lowered = name.lower()
    return [value for key, value in headers if key.lower() == lowered]


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], app: ApiApp) -> None:
        super().__init__(address, _Handler)
        self.app = app


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _Server  # type: ignore[assignment]
    server_version = "foundation-api"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def __getattr__(self, name: str) -> Any:
        if name.startswith("do_"):
            return self._dispatch
        raise AttributeError(name)

    def _dispatch(self) -> None:
        started = time.monotonic()
        try:
            self.connection.settimeout(self.server.app.config.request_timeout_ms / 1000.0)
        except OSError:
            self.close_connection = True
            return
        method = (self.command or "").upper()
        raw_target = self.path or "/"
        headers = list(self.headers.items())
        body = b""
        body_truncated = False
        self.close_connection = self.close_connection or False
        try:
            if _header_values_of(headers, "transfer-encoding"):
                self.close_connection = True
                result = _early_problem(method, raw_target, headers, "invalid_request")
                self._send(result.response, method)
                self._log(started, result, method=method, raw_target=raw_target)
                return
            lengths = _header_values_of(headers, "content-length")
            if len(lengths) > 1:
                self.close_connection = True
                result = _early_problem(method, raw_target, headers, "invalid_request")
                self._send(result.response, method)
                self._log(started, result, method=method, raw_target=raw_target)
                return
            if lengths:
                raw_length = lengths[0].strip()
                if not re.fullmatch(r"[0-9]{1,12}", raw_length):
                    self.close_connection = True
                    result = _early_problem(method, raw_target, headers, "invalid_request")
                    self._send(result.response, method)
                    self._log(started, result, method=method, raw_target=raw_target)
                    return
                length = int(raw_length)
                if length > MAX_BODY_BYTES:
                    body = self._read_at_most(MAX_BODY_BYTES + 1)
                    body_truncated = True
                    self.close_connection = True
                elif length > 0:
                    body = self._read_exact(length)
        except (OSError, TimeoutError):
            self.close_connection = True
            return
        result = self.server.app.handle(
            method=method,
            raw_target=raw_target,
            headers=headers,
            body=body,
            body_truncated=body_truncated,
        )
        self._send(result.response, method)
        self._log(started, result, method=method, raw_target=raw_target)

    def _read_exact(self, length: int) -> bytes:
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65_536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _read_at_most(self, limit: int) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while total < limit:
            chunk = self.rfile.read(min(limit - total, 65_536))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)

    def _send(self, response: RenderedResponse, method: str) -> None:
        try:
            self.send_response_only(response.status)
            for name, value in response.headers:
                self.send_header(name, value)
            if response.header("Content-Length") is None:
                self.send_header("Content-Length", str(len(response.body)))
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if method != "HEAD" and response.body:
                self.wfile.write(response.body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            self.close_connection = True

    def _log(self, started: float, result: RouteResult, *, method: str, raw_target: str) -> None:
        path = urlsplit(raw_target).path
        route = "/v1/foundation/sessions/{session_id}:revoke" if REVOKE_ROUTE.fullmatch(path) else path
        fields = {
            "event": "foundation_api.request",
            "request_id": result.request_id,
            "method": method,
            "path": route,
            "status": result.response.status,
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
        if result.caller_id is not None:
            fields["caller_id"] = result.caller_id
        if result.error_code is not None:
            fields["error_code"] = result.error_code
        print(json.dumps(fields, ensure_ascii=True, sort_keys=True), file=sys.stdout, flush=True)


def _early_problem(method: str, raw_target: str, headers: Sequence[tuple[str, str]], code: str) -> RouteResult:
    values = _header_values(headers)
    request_id = lenient_request_id(values.get("x-request-id", []))
    path = urlsplit(raw_target).path
    if method == "POST" and REVOKE_ROUTE.fullmatch(path):
        response = problem_response(code, request_id=request_id)
    else:
        response = problem_response("not_found", request_id=request_id, object_level=True)
    return RouteResult(response, request_id, None, code if response.status != 404 else "not_found")


def create_app(config: ApiConfig, *, clock: Callable[[], datetime] | None = None) -> ApiApp:
    verifier = OidcTokenVerifier(config.oidc)
    identity_service = IdentityService(config.db, expected_issuer=config.oidc.issuer, clock=clock)
    authenticator = AdminAuthenticator(
        config=config,
        verifier=verifier,
        identity_service=identity_service,
        clock=clock,
    )
    return ApiApp(
        config=config,
        authenticator=authenticator,
        revoker=SessionRevoker(config),
        clock=clock,
    )


def serve(app: ApiApp) -> int:
    server = _Server((app.config.bind_host, app.config.bind_port), app)
    actual_port = int(server.server_address[1])
    stop_event = threading.Event()

    def _shutdown(signum: int, frame: Any) -> None:
        del signum, frame
        if stop_event.is_set():
            return
        stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    import signal

    def _handler(signum: int, frame: Any) -> None:
        _shutdown(signum, frame)

    signal.signal(signal.SIGINT, _handler)
    signal.signal(signal.SIGTERM, _handler)
    print(
        json.dumps(
            {
                "status": "listening",
                "service": "foundation-api",
                "host": app.config.bind_host,
                "port": actual_port,
            },
            ensure_ascii=True,
            sort_keys=True,
        ),
        file=sys.stdout,
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.1)
    finally:
        server.server_close()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="foundation-api",
        description="Foundation API identity-slice HTTP control plane.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve", help="serve the Foundation API HTTP control plane")
    parser.parse_args(argv)
    try:
        config = load_api_config()
    except ApiConfigurationError:
        print(
            json.dumps({"status": "error", "error": "configuration_error"}, sort_keys=True),
            file=sys.stderr,
            flush=True,
        )
        return 2
    try:
        app = create_app(config)
    except Exception:  # noqa: BLE001 - startup errors never echo protected values
        print(
            json.dumps({"status": "error", "error": "startup_failed"}, sort_keys=True),
            file=sys.stderr,
            flush=True,
        )
        return 1
    try:
        return serve(app)
    except OSError:
        print(
            json.dumps({"status": "error", "error": "startup_failed"}, sort_keys=True),
            file=sys.stderr,
            flush=True,
        )
        return 1


__all__ = [
    "ApiApp",
    "CONTRACT_VERSION",
    "REVOKE_ROUTE",
    "RouteResult",
    "create_app",
    "main",
    "serve",
]
