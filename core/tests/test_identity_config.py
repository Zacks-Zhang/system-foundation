from __future__ import annotations

import pytest

from foundation_core.identity import config as config_module
from foundation_core.identity.config import (
    OidcConfig,
    OidcConfigurationError,
    load_oidc_config,
)


ISSUER = "https://identity.example.test/realms/foundation"


def test_default_discovery_is_same_origin_and_explicit() -> None:
    config = OidcConfig(issuer=ISSUER, allowed_audiences=("foundation-api",))
    assert config.discovery_url == f"{ISSUER}/.well-known/openid-configuration"
    assert config.jwks_url is None
    assert config.allowed_algorithms == ("RS256",)
    assert config.redacted()["issuer"] == ISSUER


def test_fixed_same_origin_jwks_and_client_allowlist_are_accepted() -> None:
    config = OidcConfig(
        issuer=ISSUER,
        allowed_audiences=("foundation-api", "foundation-admin"),
        allowed_client_ids=("foundation-web", "foundation-worker"),
        jwks_url="https://identity.example.test/realms/foundation/protocol/openid-connect/certs",
        timeout_seconds=3.5,
        cache_ttl_seconds=60,
        max_unknown_kid_refreshes=2,
    )
    assert config.allowed_client_ids == ("foundation-web", "foundation-worker")
    assert config.timeout_seconds == 3.5


@pytest.mark.parametrize(
    ("kwargs", "fragment"),
    [
        ({"issuer": "http://identity.example.test/realms/f"}, "https"),
        ({"issuer": "https://user:pass@identity.example.test/realms/f"}, "userinfo"),
        ({"issuer": "https://identity.example.test/realms/f?x=1"}, "query"),
        ({"issuer": "https://identity.example.test/realms/f#frag"}, "fragment"),
        ({"issuer": "https://identity.example.test/realms/f/"}, "slash"),
        ({"issuer": "https://identity.example.test/realms//f"}, "canonical"),
        (
            {
                "issuer": ISSUER,
                "discovery_url": "https://other.example.test/realms/f/.well-known/openid-configuration",
            },
            "same-origin",
        ),
        (
            {"issuer": ISSUER, "jwks_url": "https://identity.example.test/realms/f/keys?x=1"},
            "query",
        ),
        (
            {"issuer": ISSUER, "jwks_url": "https://other.example.test/realms/f/keys"},
            "same-origin",
        ),
    ],
)
def test_untrusted_or_noncanonical_urls_are_rejected(kwargs: dict[str, object], fragment: str) -> None:
    arguments: dict[str, object] = {"allowed_audiences": ("foundation-api",), **kwargs}
    with pytest.raises(OidcConfigurationError) as error:
        OidcConfig(**arguments)  # type: ignore[arg-type]
    assert fragment in str(error.value).lower()


@pytest.mark.parametrize(
    "audiences",
    [(), ("",), ("foundation-api", "foundation-api"), ("has space",), ("placeholder",)],
)
def test_allowed_audiences_must_be_nonempty_unique_and_nonplaceholder(audiences: tuple[str, ...]) -> None:
    with pytest.raises(OidcConfigurationError):
        OidcConfig(issuer=ISSUER, allowed_audiences=audiences)


def test_algorithms_and_client_ids_are_strict_allowlists() -> None:
    with pytest.raises(OidcConfigurationError):
        OidcConfig(
            issuer=ISSUER,
            allowed_audiences=("foundation-api",),
            allowed_algorithms=("RS256", "HS256"),
        )
    with pytest.raises(OidcConfigurationError):
        OidcConfig(
            issuer=ISSUER,
            allowed_audiences=("foundation-api",),
            allowed_client_ids=("Uppercase",),
        )
    with pytest.raises(OidcConfigurationError):
        OidcConfig(
            issuer=ISSUER,
            allowed_audiences=("foundation-api",),
            allowed_client_ids=("client-a", "client-a"),
        )


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("timeout_seconds", 0.0),
        ("timeout_seconds", True),
        ("cache_ttl_seconds", 0),
        ("refresh_cooldown_seconds", 61),
        ("max_unknown_kid_refreshes", 6),
        ("refresh_window_seconds", 0),
        ("max_clock_skew_seconds", 121),
        ("max_token_bytes", 100),
        ("max_jwks_bytes", 128),
        ("max_keys", 0),
    ],
)
def test_security_bounds_reject_out_of_range_values(name: str, value: object) -> None:
    with pytest.raises(OidcConfigurationError):
        OidcConfig(
            issuer=ISSUER,
            allowed_audiences=("foundation-api",),
            **{name: value},  # type: ignore[arg-type]
        )


def test_load_oidc_config_requires_explicit_values_and_parses_bounded_settings() -> None:
    env = {
        "FOUNDATION_OIDC_ISSUER": "http://127.0.0.1:18080/realms/foundation",
        "FOUNDATION_OIDC_ALLOWED_AUDIENCES": "foundation-api,foundation-admin",
        "FOUNDATION_OIDC_ALLOWED_CLIENT_IDS": "foundation-web,foundation-worker",
        "FOUNDATION_OIDC_TIMEOUT_SECONDS": "2.5",
        "FOUNDATION_OIDC_CACHE_TTL_SECONDS": "45",
        "FOUNDATION_OIDC_REFRESH_COOLDOWN_SECONDS": "4",
        "FOUNDATION_OIDC_MAX_UNKNOWN_KID_REFRESHES": "2",
        "FOUNDATION_OIDC_REFRESH_WINDOW_SECONDS": "30",
        "FOUNDATION_OIDC_MAX_CLOCK_SKEW_SECONDS": "15",
        "FOUNDATION_OIDC_MAX_TOKEN_BYTES": "8192",
        "FOUNDATION_OIDC_MAX_JWKS_BYTES": "65536",
        "FOUNDATION_OIDC_MAX_KEYS": "32",
    }
    config = load_oidc_config(env)
    assert config.issuer == env["FOUNDATION_OIDC_ISSUER"]
    assert config.allowed_audiences == ("foundation-api", "foundation-admin")
    assert config.allowed_client_ids == ("foundation-web", "foundation-worker")
    assert config.timeout_seconds == 2.5
    assert config.cache_ttl_seconds == 45
    assert config.max_unknown_kid_refreshes == 2


def test_load_oidc_config_rejects_missing_or_invalid_values_without_echoing_input() -> None:
    with pytest.raises(OidcConfigurationError):
        load_oidc_config({})
    secret_like = "sensitive-value-must-not-be-echoed"
    with pytest.raises(OidcConfigurationError) as error:
        load_oidc_config(
            {
                "FOUNDATION_OIDC_ISSUER": ISSUER,
                "FOUNDATION_OIDC_ALLOWED_AUDIENCES": f"foundation-api,{secret_like}",
                "FOUNDATION_OIDC_MAX_KEYS": "not-an-int",
            }
        )
    assert secret_like not in str(error.value)


@pytest.mark.parametrize(
    ("kwargs", "malformed"),
    [
        ({"issuer": "https://[::1"}, "https://[::1"),
        (
            {"issuer": "https://[::1]:not-a-port/realms/foundation"},
            "https://[::1]:not-a-port/realms/foundation",
        ),
        (
            {
                "issuer": ISSUER,
                "discovery_url": "https://[::1/realms/foundation/.well-known/openid-configuration",
            },
            "https://[::1/realms/foundation/.well-known/openid-configuration",
        ),
        (
            {
                "issuer": ISSUER,
                "jwks_url": "https://[::1]:not-a-port/realms/foundation/protocol/openid-connect/certs",
            },
            "https://[::1]:not-a-port/realms/foundation/protocol/openid-connect/certs",
        ),
    ],
)
def test_malformed_ipv6_and_ports_are_wrapped_as_configuration_errors(
    kwargs: dict[str, object], malformed: str
) -> None:
    with pytest.raises(OidcConfigurationError) as captured:
        OidcConfig(allowed_audiences=("foundation-api",), **kwargs)  # type: ignore[arg-type]
    if type(captured.value) is not OidcConfigurationError:
        pytest.fail("malformed URL escaped as a raw parsing exception")
    if malformed in str(captured.value) or captured.value.__cause__ is not None:
        pytest.fail("malformed URL was echoed or leaked a raw parser exception")


@pytest.mark.parametrize(
    ("variable", "malformed"),
    [
        ("FOUNDATION_OIDC_ISSUER", "https://[::1"),
        ("FOUNDATION_OIDC_ISSUER", "https://[::1]:not-a-port/realms/foundation"),
        (
            "FOUNDATION_OIDC_DISCOVERY_URL",
            "https://[::1/realms/foundation/.well-known/openid-configuration",
        ),
        (
            "FOUNDATION_OIDC_JWKS_URL",
            "https://[::1]:not-a-port/realms/foundation/protocol/openid-connect/certs",
        ),
    ],
)
def test_load_oidc_config_wraps_malformed_ipv6_and_ports(variable: str, malformed: str) -> None:
    env = {
        "FOUNDATION_OIDC_ISSUER": ISSUER,
        "FOUNDATION_OIDC_ALLOWED_AUDIENCES": "foundation-api",
    }
    env[variable] = malformed
    with pytest.raises(OidcConfigurationError) as captured:
        load_oidc_config(env)
    if type(captured.value) is not OidcConfigurationError:
        pytest.fail("load_oidc_config leaked a raw URL parsing exception")
    if malformed in str(captured.value) or captured.value.__cause__ is not None:
        pytest.fail("load_oidc_config echoed malformed input or leaked a parser exception")


@pytest.mark.parametrize(
    "malformed",
    [
        "https://[::1",
        "https://[::1]:not-a-port/realms/foundation",
    ],
)
def test_origin_and_same_origin_wrap_malformed_ipv6_and_ports(malformed: str) -> None:
    for operation in (
        lambda: config_module._origin(malformed),
        lambda: config_module._same_origin(ISSUER, malformed),
    ):
        with pytest.raises(OidcConfigurationError) as captured:
            operation()
        if type(captured.value) is not OidcConfigurationError:
            pytest.fail("origin parser leaked a raw URL parsing exception")
        if malformed in str(captured.value) or captured.value.__cause__ is not None:
            pytest.fail("origin parser echoed malformed input or leaked a parser exception")


def test_programmatic_huge_timeout_converges_to_configuration_error() -> None:
    with pytest.raises(OidcConfigurationError) as captured:
        OidcConfig(
            issuer=ISSUER,
            allowed_audiences=("foundation-api",),
            timeout_seconds=10**400,
        )
    if type(captured.value) is not OidcConfigurationError:
        pytest.fail("programmatic huge timeout_seconds leaked a raw overflow exception")
    if captured.value.__cause__ is not None:
        pytest.fail("programmatic huge timeout_seconds leaked a raw overflow cause")


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("FOUNDATION_OIDC_MAX_KEYS", "9" * 5000),
        ("FOUNDATION_OIDC_CACHE_TTL_SECONDS", "9" * 5000),
        ("FOUNDATION_OIDC_TIMEOUT_SECONDS", "9" * 5000),
    ],
)
def test_load_oidc_config_wraps_oversized_numeric_strings(variable: str, value: str) -> None:
    env = {
        "FOUNDATION_OIDC_ISSUER": ISSUER,
        "FOUNDATION_OIDC_ALLOWED_AUDIENCES": "foundation-api",
        variable: value,
    }
    with pytest.raises(OidcConfigurationError) as captured:
        load_oidc_config(env)
    if type(captured.value) is not OidcConfigurationError:
        pytest.fail("oversized numeric environment value leaked a raw ValueError")
    if value in str(captured.value) or captured.value.__cause__ is not None:
        pytest.fail("oversized numeric environment value echoed input or leaked a raw exception")
