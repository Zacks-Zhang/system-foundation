from __future__ import annotations

import threading
import time
from typing import Any, Callable, Mapping
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import canonicalize, parse_json

from foundation_core.identity_saga.config import TenantScopeConfig
from foundation_core.identity_saga.models import (
    AUDIENCE_MAPPER_NAME,
    CONTROL,
    DIGEST,
    ENTITY_ID,
    MANAGED_BY_ATTRIBUTE,
    MANAGED_BY_VALUE,
    MANAGED_MAPPER_PREFIX,
    MAPPING_ID_ATTRIBUTE,
    TENANT_ID_ATTRIBUTE,
    KeycloakClientConfig,
    Readback,
    SagaError,
    _require_audience,
    _require_identifier,
    _require_text,
    canonical_digest,
)


_NOT_FOUND = object()
_MAX_TOKEN_CACHE_ENTRIES = 32


class _HttpFailure(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(str(status))
        self.status = status
_TOKEN_PATH = "/protocol/openid-connect/token"
_AUDIENCE_MAPPER_CONFIG_KEYS = frozenset(
    {
        "included.client.audience",
        "id.token.claim",
        "access.token.claim",
        "introspection.token.claim",
    }
)
_CLIENT_BOOL_FIELDS = (
    "enabled",
    "publicClient",
    "standardFlowEnabled",
    "implicitFlowEnabled",
    "directAccessGrantsEnabled",
    "serviceAccountsEnabled",
    "fullScopeAllowed",
)


class _RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise SagaError("keycloak_protocol_error", "Keycloak admin redirect was rejected")


def _validate_same_origin(scope: TenantScopeConfig, url: str) -> None:
    if not isinstance(url, str) or not url or len(url) > 4096:
        raise SagaError("keycloak_protocol_error", "Keycloak admin URL is invalid")
    if any(char.isspace() for char in url) or "\\" in url or CONTROL.search(url):
        raise SagaError("keycloak_protocol_error", "Keycloak admin URL is invalid")
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
        username = parts.username
        password = parts.password
        base = urlsplit(scope.admin_base_url)
        base_host = (base.hostname or "").lower()
        base_port = base.port
    except (ValueError, UnicodeError):
        raise SagaError("keycloak_protocol_error", "Keycloak admin URL is invalid") from None
    if (
        parts.scheme.lower() != base.scheme.lower()
        or host != base_host
        or port != base_port
        or username is not None
        or password is not None
        or parts.fragment
        or not parts.path.startswith("/")
        or "//" in parts.path
    ):
        raise SagaError("keycloak_protocol_error", "Keycloak admin URL origin is not trusted")


def _endpoint(
    scope: TenantScopeConfig,
    path: str,
    query: Mapping[str, Any] | None = None,
) -> str:
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or "?" in path or "#" in path:
        raise SagaError("keycloak_protocol_error", "Keycloak admin endpoint path is invalid")
    if any(ord(char) < 32 or char in " \\" for char in path):
        raise SagaError("keycloak_protocol_error", "Keycloak admin endpoint path is invalid")
    base = scope.admin_base_url.rstrip("/")
    url = base + path
    _validate_same_origin(scope, url)
    if query:
        encoded = urlencode([(key, value) for key, value in query.items()], doseq=False)
        if encoded:
            url = f"{url}?{encoded}"
    return url


def _strict_json(raw: bytes) -> Any:
    try:
        return parse_json(raw)
    except ContractError:
        raise SagaError("keycloak_protocol_error", "Keycloak admin response is not valid JSON") from None


def _map_status(status: int) -> SagaError:
    if status in {401, 403}:
        return SagaError("keycloak_auth_failed", "Keycloak admin authentication or authorization failed")
    if status == 404:
        return SagaError("client_not_found", "Keycloak client was not found")
    if status == 409:
        return SagaError("keycloak_conflict", "Keycloak reported a conflicting resource state")
    if status == 429 or 500 <= status <= 599:
        return SagaError("keycloak_unavailable", "Keycloak admin endpoint is temporarily unavailable")
    return SagaError("keycloak_protocol_error", "Keycloak admin endpoint returned an unexpected status")


def _require_client_uuid(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 256
        or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise SagaError("keycloak_protocol_error", "Keycloak client identifier is invalid")
    return value


def _require_json_object(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SagaError("keycloak_protocol_error", "Keycloak response object is invalid")
    return value


def _require_json_list(value: Any) -> list[Any]:
    if not isinstance(value, list):
        raise SagaError("keycloak_protocol_error", "Keycloak response collection is invalid")
    return value


def _bool_field(record: Mapping[str, Any], name: str) -> bool:
    value = record.get(name)
    if not isinstance(value, bool):
        raise SagaError("keycloak_protocol_error", f"Keycloak client field {name} is invalid")
    return value


def _client_representation_to_payload(config: KeycloakClientConfig) -> dict[str, Any]:
    return {
        "clientId": config.client_id,
        "enabled": True,
        "protocol": "openid-connect",
        "publicClient": False,
        "standardFlowEnabled": False,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": True,
        "fullScopeAllowed": False,
        "attributes": dict(config.managed_attributes),
        "clientAuthenticatorType": "client-secret",
    }


def _audience_mapper_payload(config: KeycloakClientConfig) -> dict[str, Any]:
    mapper = config.descriptor()["audience_mapper"]
    return {
        "name": mapper["name"],
        "protocol": mapper["protocol"],
        "protocolMapper": mapper["protocol_mapper"],
        "consentRequired": mapper["consent_required"],
        "config": dict(mapper["config"]),
    }


def _normalized_mapper_config(config: Any) -> dict[str, str] | None:
    if not isinstance(config, dict):
        return None
    if not all(isinstance(key, str) and isinstance(value, str) for key, value in config.items()):
        return None
    normalized = dict(config)
    if normalized.get("userinfo.token.claim") == "false":
        normalized.pop("userinfo.token.claim")
    if set(normalized) != _AUDIENCE_MAPPER_CONFIG_KEYS:
        return None
    return normalized


def _validate_scope_client_config(scope: TenantScopeConfig, config: KeycloakClientConfig) -> None:
    if not isinstance(config, KeycloakClientConfig):
        raise SagaError("validation_error", "Keycloak client configuration is required")
    if (
        config.issuer != scope.issuer
        or config.realm != scope.realm
        or config.tenant_id != scope.tenant_id
    ):
        raise SagaError("validation_error", "client configuration does not match the tenant scope")


class KeycloakAdminClient:
    """Minimal Keycloak Admin REST client for one or more tenant scopes.

    Tokens live only in a bounded in-memory cache and are never logged or
    returned. The client only issues GET, POST, and PUT requests.
    """

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._clock = clock or time.monotonic
        self._tokens: dict[tuple[str, str, str], tuple[str, float]] = {}
        self._lock = threading.RLock()

    def __repr__(self) -> str:
        return "KeycloakAdminClient(tokens=[REDACTED])"

    def _token_key(self, scope: TenantScopeConfig) -> tuple[str, str, str]:
        return (scope.admin_base_url, scope.admin_realm, scope.admin_client_id)

    def _invalidate_token(self, scope: TenantScopeConfig) -> None:
        with self._lock:
            self._tokens.pop(self._token_key(scope), None)

    def _cached_token(self, scope: TenantScopeConfig, *, force_refresh: bool) -> str | None:
        key = self._token_key(scope)
        with self._lock:
            entry = self._tokens.get(key)
            if force_refresh:
                self._tokens.pop(key, None)
                return None
            if entry is None:
                return None
            token, expires_at = entry
            if expires_at <= self._clock():
                self._tokens.pop(key, None)
                return None
            return token

    def _store_token(self, scope: TenantScopeConfig, token: str, ttl_seconds: float) -> None:
        key = self._token_key(scope)
        with self._lock:
            if key not in self._tokens and len(self._tokens) >= _MAX_TOKEN_CACHE_ENTRIES:
                oldest = next(iter(self._tokens))
                self._tokens.pop(oldest, None)
            self._tokens[key] = (token, self._clock() + ttl_seconds)

    def _send_raw(
        self,
        scope: TenantScopeConfig,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        data: bytes | None,
    ) -> tuple[int, str, bytes]:
        if method not in {"GET", "POST", "PUT"}:
            raise SagaError("integrity_error", "unsupported Keycloak admin HTTP method")
        _validate_same_origin(scope, url)
        request = Request(url, data=data, headers=dict(headers), method=method)
        opener = build_opener(ProxyHandler({}), _RejectRedirect())
        try:
            with opener.open(request, timeout=scope.admin_timeout_seconds) as response:
                status = int(response.status)
                final_url = response.geturl()
                _validate_same_origin(scope, final_url)
                if final_url != url:
                    raise SagaError("keycloak_protocol_error", "Keycloak admin endpoint redirected")
                content_type = (response.headers.get_content_type() or "").lower()
                declared = response.headers.get("Content-Length")
                if declared is not None:
                    try:
                        declared_length = int(declared)
                    except ValueError:
                        raise SagaError("keycloak_protocol_error", "Keycloak response length is invalid") from None
                    if declared_length < 0 or declared_length > scope.admin_max_response_bytes:
                        raise SagaError("keycloak_protocol_error", "Keycloak response is too large")
                raw = response.read(scope.admin_max_response_bytes + 1)
                if len(raw) > scope.admin_max_response_bytes:
                    raise SagaError("keycloak_protocol_error", "Keycloak response is too large")
                return status, content_type, raw
        except SagaError:
            raise
        except HTTPError as error:
            status = int(error.code)
            try:
                error.close()
            except Exception:
                pass
            return status, "", b""
        except Exception:
            raise SagaError("keycloak_unavailable", "Keycloak admin endpoint is unavailable") from None

    def _fetch_token(self, scope: TenantScopeConfig) -> str:
        url = _endpoint(scope, f"/realms/{scope.admin_realm}{_TOKEN_PATH}")
        body = urlencode(
            {
                "grant_type": "client_credentials",
                "client_id": scope.admin_client_id,
                "client_secret": scope.admin_client_secret,
            }
        ).encode("utf-8")
        status, content_type, raw = self._send_raw(
            scope,
            method="POST",
            url=url,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            data=body,
        )
        if status in {400, 401, 403}:
            raise SagaError("keycloak_auth_failed", "Keycloak admin credentials were rejected")
        if status != 200:
            raise _map_status(status)
        if content_type != "application/json":
            raise SagaError("keycloak_protocol_error", "Keycloak token response is not JSON")
        if not raw:
            raise SagaError("keycloak_protocol_error", "Keycloak token response is empty")
        payload = _require_json_object(_strict_json(raw))
        token = payload.get("access_token")
        if not isinstance(token, str) or not token or len(token) > 65_536:
            raise SagaError("keycloak_protocol_error", "Keycloak access token is invalid")
        if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in token):
            raise SagaError("keycloak_protocol_error", "Keycloak access token is invalid")
        token_type = payload.get("token_type")
        if token_type is not None and token_type != "Bearer":
            raise SagaError("keycloak_protocol_error", "Keycloak token type is invalid")
        expires_in = payload.get("expires_in")
        if isinstance(expires_in, bool) or not isinstance(expires_in, (int, float)):
            raise SagaError("keycloak_protocol_error", "Keycloak token lifetime is invalid")
        if not (0 < float(expires_in) <= 86_400):
            raise SagaError("keycloak_protocol_error", "Keycloak token lifetime is invalid")
        ttl = min(float(scope.token_cache_ttl_seconds), max(1.0, float(expires_in) - 5.0))
        self._store_token(scope, token, ttl)
        return token

    def _token(self, scope: TenantScopeConfig, *, force_refresh: bool = False) -> str:
        with self._lock:
            cached = self._cached_token(scope, force_refresh=force_refresh)
            if cached is not None:
                return cached
            return self._fetch_token(scope)

    def _perform(
        self,
        scope: TenantScopeConfig,
        *,
        method: str,
        path: str,
        query: Mapping[str, Any] | None = None,
        json_body: Any = None,
        token: str,
        parse_body: bool,
        allow_404: bool,
    ) -> Any:
        url = _endpoint(scope, path, query)
        headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
        data: bytes | None = None
        if json_body is not None:
            try:
                data = canonicalize(json_body)
            except ContractError:
                raise SagaError("validation_error", "Keycloak request body cannot be serialized") from None
            headers["Content-Type"] = "application/json"
        status, content_type, raw = self._send_raw(
            scope,
            method=method,
            url=url,
            headers=headers,
            data=data,
        )
        if status == 404 and allow_404:
            return _NOT_FOUND
        if status not in {200, 201, 204}:
            raise _HttpFailure(status)
        if status == 204:
            if raw:
                raise SagaError("keycloak_protocol_error", "Keycloak returned an unexpected response body")
            return None
        if not parse_body:
            return None
        if content_type != "application/json":
            raise SagaError("keycloak_protocol_error", "Keycloak admin response is not JSON")
        if not raw:
            raise SagaError("keycloak_protocol_error", "Keycloak admin response is empty")
        return _strict_json(raw)

    def _request(
        self,
        scope: TenantScopeConfig,
        *,
        method: str,
        path: str,
        query: Mapping[str, Any] | None = None,
        json_body: Any = None,
        parse_body: bool = True,
        allow_404: bool = False,
    ) -> Any:
        for attempt in range(2):
            token = self._token(scope, force_refresh=attempt > 0)
            try:
                result = self._perform(
                    scope,
                    method=method,
                    path=path,
                    query=query,
                    json_body=json_body,
                    token=token,
                    parse_body=parse_body,
                    allow_404=allow_404,
                )
                return None if result is _NOT_FOUND else result
            except _HttpFailure as failure:
                if failure.status == 401 and attempt == 0:
                    self._invalidate_token(scope)
                    continue
                raise _map_status(failure.status) from None
        raise SagaError("keycloak_auth_failed", "Keycloak admin authentication failed")

    def _admin_path(self, scope: TenantScopeConfig, suffix: str) -> str:
        return f"/admin/realms/{scope.realm}{suffix}"

    def _get_client_raw(
        self,
        scope: TenantScopeConfig,
        client_uuid: str,
        *,
        allow_404: bool,
    ) -> dict[str, Any] | None:
        client_uuid = _require_client_uuid(client_uuid)
        result = self._request(
            scope,
            method="GET",
            path=self._admin_path(scope, f"/clients/{quote(client_uuid, safe='')}"),
            allow_404=allow_404,
        )
        if result is None and allow_404:
            return None
        return _require_json_object(result)

    def _list_mappers(self, scope: TenantScopeConfig, client_uuid: str) -> list[dict[str, Any]]:
        client_uuid = _require_client_uuid(client_uuid)
        result = self._request(
            scope,
            method="GET",
            path=self._admin_path(
                scope,
                f"/clients/{quote(client_uuid, safe='')}/protocol-mappers/models",
            ),
        )
        entries = _require_json_list(result)
        mappers: list[dict[str, Any]] = []
        for entry in entries:
            mappers.append(_require_json_object(entry))
        return mappers

    def _project_readback(
        self,
        scope: TenantScopeConfig,
        client: Mapping[str, Any],
        mappers: list[dict[str, Any]],
        *,
        expected_client_id: str,
    ) -> Readback:
        client_uuid = _require_client_uuid(client.get("id"))
        client_id = client.get("clientId")
        if not isinstance(client_id, str) or not client_id:
            raise SagaError("keycloak_protocol_error", "Keycloak clientId is invalid")
        if client_id != expected_client_id:
            raise SagaError("integrity_error", "Keycloak client identity does not match the lookup")
        bools: dict[str, bool] = {}
        for field in _CLIENT_BOOL_FIELDS:
            bools[field] = _bool_field(client, field)
        protocol = client.get("protocol")
        if not isinstance(protocol, str) or not protocol:
            raise SagaError("keycloak_protocol_error", "Keycloak client protocol is invalid")
        raw_attributes = client.get("attributes")
        attributes: dict[str, str] = {}
        if raw_attributes is not None:
            if not isinstance(raw_attributes, dict):
                raise SagaError("keycloak_protocol_error", "Keycloak client attributes are invalid")
            for key, value in raw_attributes.items():
                if not isinstance(key, str) or not isinstance(value, str):
                    raise SagaError("keycloak_protocol_error", "Keycloak client attributes are invalid")
                if key.startswith("foundation."):
                    attributes[key] = value
        managed = (
            attributes.get(MANAGED_BY_ATTRIBUTE) == MANAGED_BY_VALUE
            and attributes.get(TENANT_ID_ATTRIBUTE) == scope.tenant_id
        )
        audience_mappers: list[Mapping[str, Any]] = []
        extra_managed = False
        for mapper in mappers:
            name = mapper.get("name")
            if not isinstance(name, str):
                raise SagaError("keycloak_protocol_error", "Keycloak protocol mapper name is invalid")
            if name == AUDIENCE_MAPPER_NAME:
                audience_mappers.append(mapper)
            elif name.startswith(MANAGED_MAPPER_PREFIX):
                extra_managed = True
        projection_valid = False
        observed_audience: str | None = None
        observed_mapper: dict[str, Any] | None = None
        if managed and len(audience_mappers) == 1 and not extra_managed:
            mapper = audience_mappers[0]
            mapper_protocol = mapper.get("protocol")
            mapper_type = mapper.get("protocolMapper")
            consent = mapper.get("consentRequired")
            config = mapper.get("config")
            normalized_config = _normalized_mapper_config(config)
            if (
                isinstance(mapper_protocol, str)
                and isinstance(mapper_type, str)
                and isinstance(consent, bool)
                and normalized_config is not None
            ):
                audience_value = normalized_config.get("included.client.audience")
                try:
                    _require_audience(audience_value)
                except SagaError:
                    audience_value = None
                if isinstance(audience_value, str):
                    observed_audience = audience_value
                    observed_mapper = {
                        "name": AUDIENCE_MAPPER_NAME,
                        "protocol": mapper_protocol,
                        "protocol_mapper": mapper_type,
                        "consent_required": consent,
                        "config": dict(normalized_config),
                    }
                    mapping_id = attributes.get(MAPPING_ID_ATTRIBUTE)
                    projection_valid = (
                        isinstance(mapping_id, str) and ENTITY_ID.fullmatch(mapping_id) is not None
                    )
        config_digest: str | None = None
        if managed and projection_valid and observed_mapper is not None and observed_audience is not None:
            descriptor = {
                "schema": "foundation-core.keycloak-client-config.v1",
                "issuer": scope.issuer,
                "realm": scope.realm,
                "client_id": client_id,
                "enabled": bools["enabled"],
                "protocol": protocol,
                "public_client": bools["publicClient"],
                "standard_flow_enabled": bools["standardFlowEnabled"],
                "implicit_flow_enabled": bools["implicitFlowEnabled"],
                "direct_access_grants_enabled": bools["directAccessGrantsEnabled"],
                "service_accounts_enabled": bools["serviceAccountsEnabled"],
                "full_scope_allowed": bools["fullScopeAllowed"],
                "audience": observed_audience,
                "attributes": dict(attributes),
                "audience_mapper": observed_mapper,
            }
            config_digest = canonical_digest(descriptor)
        return Readback(
            client_id=client_id,
            client_uuid=client_uuid,
            managed=managed,
            enabled=bools["enabled"],
            config_digest=config_digest,
            projection_valid=projection_valid,
        )

    def readback_uuid(
        self,
        scope: TenantScopeConfig,
        client_uuid: str,
        expected_client_id: str,
    ) -> Readback | None:
        _require_identifier(expected_client_id, "client_id")
        client = self._get_client_raw(scope, client_uuid, allow_404=True)
        if client is None:
            return None
        mappers = self._list_mappers(scope, client_uuid)
        return self._project_readback(scope, client, mappers, expected_client_id=expected_client_id)

    def _lookup_entries(self, scope: TenantScopeConfig, client_id: str) -> list[dict[str, Any]]:
        _require_identifier(client_id, "client_id")
        result = self._request(
            scope,
            method="GET",
            path=self._admin_path(scope, "/clients"),
            query={"clientId": client_id},
        )
        entries = _require_json_list(result)
        matching: list[dict[str, Any]] = []
        for entry in entries:
            record = _require_json_object(entry)
            if record.get("clientId") == client_id:
                matching.append(record)
        if len(matching) > 1:
            raise SagaError("integrity_error", "Keycloak returned duplicate client identifiers")
        return matching

    def lookup_client(self, scope: TenantScopeConfig, client_id: str) -> Readback | None:
        matching = self._lookup_entries(scope, client_id)
        if not matching:
            return None
        uuid = _require_client_uuid(matching[0].get("id"))
        return self.readback_uuid(scope, uuid, client_id)

    def readback_client(self, scope: TenantScopeConfig, client_id: str) -> Readback | None:
        return self.lookup_client(scope, client_id)

    def _ensure_audience_mapper(
        self,
        scope: TenantScopeConfig,
        client_uuid: str,
        config: KeycloakClientConfig,
    ) -> None:
        desired = _audience_mapper_payload(config)
        mappers = self._list_mappers(scope, client_uuid)
        foundation_mappers = [
            mapper
            for mapper in mappers
            if isinstance(mapper.get("name"), str) and mapper["name"].startswith(MANAGED_MAPPER_PREFIX)
        ]
        audience = [mapper for mapper in foundation_mappers if mapper.get("name") == AUDIENCE_MAPPER_NAME]
        if len(foundation_mappers) != len(audience) or len(audience) > 1:
            raise SagaError("client_state_mismatch", "Keycloak client has conflicting managed protocol mappers")
        path = self._admin_path(scope, f"/clients/{quote(client_uuid, safe='')}/protocol-mappers/models")
        if not audience:
            self._request(scope, method="POST", path=path, json_body=desired, parse_body=False)
            return
        current = audience[0]
        current_view = {
            "name": current.get("name"),
            "protocol": current.get("protocol"),
            "protocolMapper": current.get("protocolMapper"),
            "consentRequired": current.get("consentRequired"),
            "config": _normalized_mapper_config(current.get("config")),
        }
        if current_view == desired:
            return
        mapper_id = current.get("id")
        if not isinstance(mapper_id, str) or not 1 <= len(mapper_id) <= 256:
            raise SagaError("keycloak_protocol_error", "Keycloak protocol mapper identifier is invalid")
        updated = dict(current)
        updated.update(desired)
        self._request(
            scope,
            method="PUT",
            path=f"{path}/{quote(mapper_id, safe='')}",
            json_body=updated,
            parse_body=False,
        )

    def create_client(self, scope: TenantScopeConfig, config: KeycloakClientConfig) -> str:
        _validate_scope_client_config(scope, config)
        expected_digest = config.digest()
        existing = self.lookup_client(scope, config.client_id)
        if existing is not None:
            if existing.matches(expected_digest):
                return existing.client_uuid
            raise SagaError("client_state_mismatch", "Keycloak client exists with a different configuration")
        create_error: SagaError | None = None
        try:
            self._request(
                scope,
                method="POST",
                path=self._admin_path(scope, "/clients"),
                json_body=_client_representation_to_payload(config),
                parse_body=False,
            )
        except SagaError as error:
            if error.code not in {"keycloak_conflict", "keycloak_unavailable"}:
                raise
            create_error = error
        found = self.lookup_client(scope, config.client_id)
        if found is None:
            if create_error is not None:
                raise create_error
            found = self.lookup_client(scope, config.client_id)
            if found is None:
                raise SagaError("keycloak_protocol_error", "Keycloak client creation was not observable")
        if not found.managed or found.client_id != config.client_id:
            raise SagaError("client_state_mismatch", "Keycloak client does not match the managed saga identity")
        uuid = found.client_uuid
        try:
            self._ensure_audience_mapper(scope, uuid, config)
        except SagaError as error:
            if error.code not in {"keycloak_conflict", "keycloak_unavailable"}:
                raise
            verified = self.readback_uuid(scope, uuid, config.client_id)
            if verified is None or not verified.matches(expected_digest):
                raise error
            return uuid
        verified = self.readback_uuid(scope, uuid, config.client_id)
        if verified is None or not verified.matches(expected_digest):
            raise SagaError("client_state_mismatch", "Keycloak client readback does not match the desired configuration")
        return uuid

    def update_client(self, scope: TenantScopeConfig, client_uuid: str, config: KeycloakClientConfig) -> None:
        _validate_scope_client_config(scope, config)
        client_uuid = _require_client_uuid(client_uuid)
        current = self.readback_uuid(scope, client_uuid, config.client_id)
        if current is None:
            raise SagaError("client_not_found", "Keycloak client was not found")
        if not current.managed:
            raise SagaError("client_state_mismatch", "Keycloak client is not managed by this tenant")
        raw = self._get_client_raw(scope, client_uuid, allow_404=False)
        assert raw is not None
        raw_attributes = raw.get("attributes")
        attributes: dict[str, str] = {}
        if raw_attributes is not None:
            if not isinstance(raw_attributes, dict) or not all(
                isinstance(key, str) and isinstance(value, str)
                for key, value in raw_attributes.items()
            ):
                raise SagaError("keycloak_protocol_error", "Keycloak client attributes are invalid")
            attributes = {
                key: value
                for key, value in raw_attributes.items()
                if not key.startswith("foundation.")
            }
        attributes.update(config.managed_attributes)
        updated = dict(raw)
        updated.update(_client_representation_to_payload(config))
        updated["attributes"] = attributes
        self._request(
            scope,
            method="PUT",
            path=self._admin_path(scope, f"/clients/{quote(client_uuid, safe='')}"),
            json_body=updated,
            parse_body=False,
        )
        self._ensure_audience_mapper(scope, client_uuid, config)
        verified = self.readback_uuid(scope, client_uuid, config.client_id)
        if verified is None or not verified.matches(config.digest()):
            raise SagaError("client_state_mismatch", "Keycloak client readback does not match the desired configuration")

    def get_client_secret(self, scope: TenantScopeConfig, client_uuid: str) -> str:
        client_uuid = _require_client_uuid(client_uuid)
        payload = self._request(
            scope,
            method="GET",
            path=self._admin_path(scope, f"/clients/{quote(client_uuid, safe='')}/client-secret"),
        )
        return _extract_secret(payload)

    def regenerate_client_secret(self, scope: TenantScopeConfig, client_uuid: str) -> str:
        client_uuid = _require_client_uuid(client_uuid)
        payload = self._request(
            scope,
            method="POST",
            path=self._admin_path(scope, f"/clients/{quote(client_uuid, safe='')}/client-secret"),
        )
        return _extract_secret(payload)

    def disable_client(self, scope: TenantScopeConfig, client_uuid: str) -> None:
        client_uuid = _require_client_uuid(client_uuid)
        raw = self._get_client_raw(scope, client_uuid, allow_404=True)
        if raw is None:
            return
        client_id = raw.get("clientId")
        if not isinstance(client_id, str) or not client_id:
            raise SagaError("keycloak_protocol_error", "Keycloak clientId is invalid")
        enabled = raw.get("enabled")
        if not isinstance(enabled, bool):
            raise SagaError("keycloak_protocol_error", "Keycloak client enabled flag is invalid")
        if not enabled:
            return
        updated = dict(raw)
        updated["enabled"] = False
        self._request(
            scope,
            method="PUT",
            path=self._admin_path(scope, f"/clients/{quote(client_uuid, safe='')}"),
            json_body=updated,
            parse_body=False,
        )
        readback = self.readback_uuid(scope, client_uuid, client_id)
        if readback is None:
            return
        if readback.enabled:
            raise SagaError("client_state_mismatch", "Keycloak client remained enabled after disable")

    def list_client_page(
        self,
        scope: TenantScopeConfig,
        *,
        first: int,
        max_results: int,
    ) -> list[dict[str, Any]]:
        if isinstance(first, bool) or not isinstance(first, int) or not 0 <= first <= 1_000_000:
            raise SagaError("validation_error", "client page offset is invalid")
        if isinstance(max_results, bool) or not isinstance(max_results, int) or not 1 <= max_results <= 1000:
            raise SagaError("validation_error", "client page size is invalid")
        result = self._request(
            scope,
            method="GET",
            path=self._admin_path(scope, "/clients"),
            query={"first": first, "max": max_results},
        )
        entries = _require_json_list(result)
        if len(entries) > max_results:
            raise SagaError("keycloak_protocol_error", "Keycloak client page exceeds the requested size")
        page: list[dict[str, Any]] = []
        for entry in entries:
            record = _require_json_object(entry)
            uuid = _require_client_uuid(record.get("id"))
            client_id = record.get("clientId")
            if not isinstance(client_id, str) or not client_id or len(client_id) > 256:
                raise SagaError("keycloak_protocol_error", "Keycloak clientId is invalid")
            if CONTROL.search(client_id):
                raise SagaError("keycloak_protocol_error", "Keycloak clientId is invalid")
            enabled = record.get("enabled")
            if not isinstance(enabled, bool):
                raise SagaError("keycloak_protocol_error", "Keycloak client enabled flag is invalid")
            page.append({"client_uuid": uuid, "client_id": client_id, "enabled": enabled})
        return page


def _extract_secret(payload: Any) -> str:
    record = _require_json_object(payload)
    value = record.get("value")
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 4096
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise SagaError("keycloak_protocol_error", "Keycloak client secret response is invalid")
    return value
