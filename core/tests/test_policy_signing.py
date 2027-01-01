from __future__ import annotations

import base64
import copy
from datetime import datetime, timezone
from typing import Any

import pytest

from foundation_contract.jsonio import canonicalize, parse_json
from foundation_core.trust import sign_trust_bundle

from foundation_core.policy.errors import PolicyError
from foundation_core.policy.models import (
    bundle_body_bytes,
    caller_scope,
    global_scope,
    head_body_bytes,
    tenant_scope,
)
from foundation_core.policy.service import PolicyService
from foundation_core.policy.signing import (
    FilePolicyAttestationSigner,
    FilePolicyContentSigner,
    sign_policy_bundle_body,
    sign_policy_head_body,
    verify_policy_bundle_signatures,
    verify_policy_head_signatures,
)

from policy_support import (
    ACTION_READ,
    ATTESTATION_KID,
    CONTENT_KID,
    POLICY_NOW,
    POLICY_NOW_DT,
    PolicyStack,
    TENANT_ACME,
    b64url,
    build_manifest,
    compile_spec,
    effective_action_for,
    forge_jws,
    layer,
    policy_stack,
    tamper_jws,
)
from trust_support import TRUST_NOW


def _resign_trust_bundle(
    stack: PolicyStack,
    mutate: Any,
    *,
    effective_now: Any = TRUST_NOW,
) -> dict[str, Any]:
    body = {
        key: copy.deepcopy(value)
        for key, value in stack.trust_bundle.items()
        if key not in {"content_digest", "content_signatures"}
    }
    mutate(body)
    return sign_trust_bundle(
        bundle_body=body,
        signers=[stack.content_key.signer(CONTENT_KID)],
        effective_now=effective_now,
    )


def _header(signature: str) -> dict[str, Any]:
    segment = signature.split(".")[0]
    decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    return parse_json(decoded)


def _caller_spec(
    manifest: dict[str, Any],
    descriptor: dict[str, Any],
    *,
    bundle_id: str = "bundle-1",
    policy_revision: str = "1",
) -> dict[str, Any]:
    target = caller_scope(TENANT_ACME, "portal")
    return compile_spec(
        target_scope=target,
        layers=[
            layer(
                scope=scope,
                policy_revision=policy_revision,
                effective_actions=[descriptor],
            )
            for scope in (global_scope(), tenant_scope(TENANT_ACME), target)
        ],
        manifests=[manifest],
        bundle_id=bundle_id,
        policy_revision=policy_revision,
    )


def test_policy_bundle_content_signatures_use_content_key_and_closed_header(
    policy_stack: PolicyStack,
) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    compiled = policy_stack.service.compile(_caller_spec(manifest, descriptor))
    bundle = compiled.bundle
    assert compiled.verified_kid == CONTENT_KID
    assert len(bundle["content_signatures"]) == 1
    header = _header(bundle["content_signatures"][0])
    assert header == {
        "alg": "EdDSA",
        "kid": CONTENT_KID,
        "typ": "omni-policy-bundle+jws",
        "contract_version": "1.0",
        "digest_domain": "omni.foundation.policy-bundle.v1",
    }
    assert not ({"jku", "x5u", "jwk", "crit", "b64"} & set(header))
    assert verify_policy_bundle_signatures(
        bundle,
        trust_bundle=policy_stack.trust_bundle,
        effective_now=POLICY_NOW_DT,
    ) == CONTENT_KID

    tampered = copy.deepcopy(bundle)
    tampered["content_signatures"] = [tamper_jws(bundle["content_signatures"][0])]
    with pytest.raises(PolicyError) as error:
        verify_policy_bundle_signatures(
            tampered,
            trust_bundle=policy_stack.trust_bundle,
            effective_now=POLICY_NOW_DT,
        )
    assert error.value.code == "unauthenticated"

    swapped = copy.deepcopy(bundle)
    swapped["bundle_id"] = "bundle-tampered"
    with pytest.raises(PolicyError) as error:
        verify_policy_bundle_signatures(
            swapped,
            trust_bundle=policy_stack.trust_bundle,
            effective_now=POLICY_NOW_DT,
        )
    assert error.value.code in {"unauthenticated", "integrity_error"}

    body = bundle_body_bytes(bundle)
    wrong_usage = forge_jws(
        policy_stack.attestation_key,
        header={
            "alg": "EdDSA",
            "kid": ATTESTATION_KID,
            "typ": "omni-policy-bundle+jws",
            "contract_version": "1.0",
            "digest_domain": "omni.foundation.policy-bundle.v1",
        },
        payload=body,
    )
    swapped = copy.deepcopy(bundle)
    swapped["content_signatures"] = [wrong_usage]
    with pytest.raises(PolicyError) as error:
        verify_policy_bundle_signatures(
            swapped,
            trust_bundle=policy_stack.trust_bundle,
            effective_now=POLICY_NOW_DT,
        )
    assert error.value.code == "unauthenticated"

    forged_headers = (
        {
            "alg": "EdDSA",
            "kid": CONTENT_KID,
            "typ": "omni-policy-bundle+jws",
            "contract_version": "1.0",
            "digest_domain": "omni.foundation.policy-bundle.v1",
            "jku": "https://example.test/jwks",
        },
        {
            "alg": "EdDSA",
            "kid": CONTENT_KID,
            "typ": "omni-policy-bundle+jws",
            "contract_version": "1.0",
        },
        {
            "alg": "EdDSA",
            "kid": CONTENT_KID,
            "typ": "omni-trust-bundle+jws",
            "contract_version": "1.0",
            "digest_domain": "omni.foundation.trust-bundle.v1",
        },
        {
            "alg": "none",
            "kid": CONTENT_KID,
            "typ": "omni-policy-bundle+jws",
            "contract_version": "1.0",
            "digest_domain": "omni.foundation.policy-bundle.v1",
        },
        {
            "alg": "EdDSA",
            "kid": "missing-kid",
            "typ": "omni-policy-bundle+jws",
            "contract_version": "1.0",
            "digest_domain": "omni.foundation.policy-bundle.v1",
        },
        {
            "alg": "EdDSA",
            "kid": CONTENT_KID,
            "typ": "omni-policy-bundle+jws",
            "contract_version": "1.0",
            "digest_domain": "omni.foundation.policy-bundle.v1",
            "crit": ["b64"],
            "b64": True,
        },
    )
    for header in forged_headers:
        candidate = copy.deepcopy(bundle)
        candidate["content_signatures"] = [
            forge_jws(policy_stack.content_key, header=header, payload=body)
        ]
        with pytest.raises(PolicyError) as error:
            verify_policy_bundle_signatures(
                candidate,
                trust_bundle=policy_stack.trust_bundle,
                effective_now=POLICY_NOW_DT,
            )
        assert error.value.code == "unauthenticated", header


def test_policy_head_signatures_use_attestation_key_with_usage_isolation(
    policy_stack: PolicyStack,
) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    spec = _caller_spec(manifest, descriptor)
    outcome = policy_stack.service.publish(spec)
    assert outcome.verified_head_kid == ATTESTATION_KID
    target = caller_scope(TENANT_ACME, "portal")
    record = policy_stack.service.get_head(target, effective_now=POLICY_NOW_DT)
    assert record is not None
    head = record.document
    assert record.verified_kid == ATTESTATION_KID
    header = _header(head["head_signatures"][0])
    assert header == {
        "alg": "EdDSA",
        "kid": ATTESTATION_KID,
        "typ": "omni-policy-head+jws",
        "contract_version": "1.0",
        "digest_domain": "omni.foundation.policy-head.v1",
    }
    assert verify_policy_head_signatures(
        head,
        trust_bundle=policy_stack.trust_bundle,
        effective_now=POLICY_NOW_DT,
    ) == ATTESTATION_KID

    with pytest.raises(PolicyError):
        verify_policy_bundle_signatures(
            {**head, "content_signatures": head["head_signatures"]},
            trust_bundle=policy_stack.trust_bundle,
            effective_now=POLICY_NOW_DT,
        )

    body = head_body_bytes(head)
    forged_with_content_key = forge_jws(
        policy_stack.content_key,
        header={
            "alg": "EdDSA",
            "kid": CONTENT_KID,
            "typ": "omni-policy-head+jws",
            "contract_version": "1.0",
            "digest_domain": "omni.foundation.policy-head.v1",
        },
        payload=body,
    )
    wrong = copy.deepcopy(head)
    wrong["head_signatures"] = [forged_with_content_key]
    with pytest.raises(PolicyError) as error:
        verify_policy_head_signatures(
            wrong,
            trust_bundle=policy_stack.trust_bundle,
            effective_now=POLICY_NOW_DT,
        )
    assert error.value.code == "unauthenticated"

    forged_wrong_purpose = forge_jws(
        policy_stack.attestation_key,
        header={
            "alg": "EdDSA",
            "kid": ATTESTATION_KID,
            "typ": "omni-policy-bundle+jws",
            "contract_version": "1.0",
            "digest_domain": "omni.foundation.policy-bundle.v1",
        },
        payload=body,
    )
    wrong = copy.deepcopy(head)
    wrong["head_signatures"] = [forged_wrong_purpose]
    with pytest.raises(PolicyError) as error:
        verify_policy_head_signatures(
            wrong,
            trust_bundle=policy_stack.trust_bundle,
            effective_now=POLICY_NOW_DT,
        )
    assert error.value.code == "unauthenticated"

    tampered = copy.deepcopy(head)
    tampered["head_signatures"] = [tamper_jws(head["head_signatures"][0])]
    with pytest.raises(PolicyError) as error:
        verify_policy_head_signatures(
            tampered,
            trust_bundle=policy_stack.trust_bundle,
            effective_now=POLICY_NOW_DT,
        )
    assert error.value.code == "unauthenticated"

    changed = copy.deepcopy(head)
    changed["updated_at"] = "2026-12-30T12:00:01.000Z"
    with pytest.raises(PolicyError) as error:
        verify_policy_head_signatures(
            changed,
            trust_bundle=policy_stack.trust_bundle,
            effective_now=POLICY_NOW_DT,
        )
    assert error.value.code in {"unauthenticated", "integrity_error"}

    def make_non_dedicated(body: dict[str, Any]) -> None:
        body["trust_revision"] = "2"
        for key in body["keys"]:
            if key["kid"] == ATTESTATION_KID:
                key["usages"] = ["CONTENT", "ATTESTATION"]

    non_dedicated = _resign_trust_bundle(policy_stack, make_non_dedicated)
    with pytest.raises(PolicyError) as error:
        verify_policy_head_signatures(
            head,
            trust_bundle=non_dedicated,
            effective_now=POLICY_NOW_DT,
        )
    assert error.value.code == "unauthenticated"

    def make_revoked(body: dict[str, Any]) -> None:
        body["trust_revision"] = "2"
        for key in body["keys"]:
            if key["kid"] == ATTESTATION_KID:
                key["state"] = "REVOKED"

    revoked = _resign_trust_bundle(policy_stack, make_revoked)
    with pytest.raises(PolicyError) as error:
        verify_policy_head_signatures(
            head,
            trust_bundle=revoked,
            effective_now=POLICY_NOW_DT,
        )
    assert error.value.code == "unauthenticated"

    def make_expired(body: dict[str, Any]) -> None:
        body["trust_revision"] = "2"
        body["not_before"] = "2026-12-29T00:00:00.000Z"
        body["issued_at"] = "2026-12-29T11:59:00.000Z"
        for root in body["roots"]:
            root["not_before"] = "2026-12-29T00:00:00.000Z"
        for key in body["keys"]:
            key["not_before"] = "2026-12-29T00:00:00.000Z"
            if key["kid"] == ATTESTATION_KID:
                key["valid_until"] = "2026-12-30T00:00:00.000Z"

    expired = _resign_trust_bundle(
        policy_stack,
        make_expired,
        effective_now=datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc),
    )
    with pytest.raises(PolicyError) as error:
        verify_policy_head_signatures(
            head,
            trust_bundle=expired,
            effective_now=POLICY_NOW_DT,
        )
    assert error.value.code in {"snapshot_stale", "unauthenticated"}

    content_signer = FilePolicyContentSigner(
        policy_stack.content_key.path, kid=CONTENT_KID, profile="isolated-local"
    )
    attestation_signer = FilePolicyAttestationSigner(
        policy_stack.attestation_key.path, kid=ATTESTATION_KID, profile="isolated-local"
    )
    with pytest.raises(PolicyError) as error:
        sign_policy_bundle_body(
            b"policy-body",
            signers=[attestation_signer],
            trust_bundle=policy_stack.trust_bundle,
            effective_now=POLICY_NOW_DT,
        )
    assert error.value.code == "unauthenticated"
    with pytest.raises(PolicyError) as error:
        sign_policy_head_body(
            b"head-body",
            signers=[content_signer],
            trust_bundle=policy_stack.trust_bundle,
            effective_now=POLICY_NOW_DT,
        )
    assert error.value.code == "unauthenticated"
    signatures = sign_policy_bundle_body(
        b"policy-body",
        signers=[content_signer],
        trust_bundle=policy_stack.trust_bundle,
        effective_now=POLICY_NOW_DT,
    )
    assert len(signatures) == 1 and signatures[0].count(".") == 2
    head_signatures = sign_policy_head_body(
        b"head-body",
        signers=[attestation_signer],
        trust_bundle=policy_stack.trust_bundle,
        effective_now=POLICY_NOW_DT,
    )
    assert len(head_signatures) == 1 and head_signatures[0] != signatures[0]


def test_policy_signing_rejects_keys_outside_the_current_trust_bundle(
    policy_stack: PolicyStack,
) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    compiled = policy_stack.service.compile(_caller_spec(manifest, descriptor))
    body = bundle_body_bytes(compiled.bundle)
    forged = forge_jws(
        policy_stack.content_key,
        header={
            "alg": "EdDSA",
            "kid": "policy-content-other",
            "typ": "omni-policy-bundle+jws",
            "contract_version": "1.0",
            "digest_domain": "omni.foundation.policy-bundle.v1",
        },
        payload=body,
    )
    candidate = copy.deepcopy(compiled.bundle)
    candidate["content_signatures"] = [forged]
    with pytest.raises(PolicyError) as error:
        verify_policy_bundle_signatures(
            candidate,
            trust_bundle=policy_stack.trust_bundle,
            effective_now=POLICY_NOW_DT,
        )
    assert error.value.code == "unauthenticated"
