from __future__ import annotations

import copy
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import psycopg
import pytest

from foundation_contract.jsonio import canonicalize
from foundation_contract.snapshot import (
    TRUST_BUNDLE_DOMAIN,
    TRUST_BUNDLE_TYP,
    validate_bootstrap_pin as contract_validate_bootstrap_pin,
    verify_compact_jws,
)
from foundation_core.trust import TrustError
from foundation_core.trust_service import TrustService

from trust_support import (
    TRUST_NOW,
    bundle_body,
    initial_trust,
    issuer_trust_descriptor,
    make_key,
    pin_for_root,
    revised_body,
    root_descriptor,
    seed_tenant,
    signing_key_descriptor,
    trust_stack,
)


def test_publish_replay_readback_and_conflicts_use_real_postgres(trust_stack, tmp_path: Path) -> None:
    trust = initial_trust(tmp_path)
    first = trust_stack.service.publish_bundle(
        bundle_body=trust.body,
        signers=[trust.content_signer],
        pin=trust.pin,
        expected_head_revision=None,
        now=TRUST_NOW,
    )
    assert first.trust_revision == 1
    assert first.head_changed is True
    assert first.replayed is False
    head = trust_stack.service.get_head(
        trust_domain=trust.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
    )
    assert head is not None and head.trust_revision == 1
    stored = trust_stack.service.get_bundle(
        trust_domain=trust.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
        trust_revision=1,
        effective_now=TRUST_NOW,
    )
    assert stored is not None
    assert stored.verified_kid == trust.kid
    assert stored.document["content_digest"] == first.content_digest

    replay = trust_stack.service.publish_bundle(
        bundle_body=trust.body,
        signers=[trust.content_signer],
        pin=trust.pin,
        expected_head_revision=None,
        now=TRUST_NOW,
    )
    assert replay.replayed is True
    assert replay.head_changed is False

    second_body = revised_body(trust.body, trust_revision="2", issued_at="2026-12-30T11:59:30.000Z")
    second = trust_stack.service.publish_bundle(
        bundle_body=second_body,
        signers=[trust.content_signer],
        pin=trust.pin,
        expected_head_revision=1,
        now=TRUST_NOW,
    )
    assert second.trust_revision == 2
    replay_second = trust_stack.service.publish_bundle(
        bundle_body=second_body,
        signers=[trust.content_signer],
        pin=trust.pin,
        expected_head_revision=1,
        now=TRUST_NOW,
    )
    assert replay_second.replayed is True
    assert replay_second.head_changed is False

    conflicting = revised_body(trust.body, trust_revision="2", issued_at="2026-12-30T11:59:40.000Z")
    with pytest.raises(TrustError) as conflict:
        trust_stack.service.publish_bundle(
            bundle_body=conflicting,
            signers=[trust.content_signer],
            pin=trust.pin,
            expected_head_revision=2,
            now=TRUST_NOW,
        )
    assert conflict.value.code == "idempotency_conflict"

    third_body = revised_body(trust.body, trust_revision="3", issued_at="2026-12-30T11:59:50.000Z")
    with pytest.raises(TrustError) as stale_head:
        trust_stack.service.publish_bundle(
            bundle_body=third_body,
            signers=[trust.content_signer],
            pin=trust.pin,
            expected_head_revision=1,
            now=TRUST_NOW,
        )
    assert stale_head.value.code == "revision_conflict"
    with pytest.raises(TrustError) as low_revision:
        trust_stack.service.publish_bundle(
            bundle_body=trust.body,
            signers=[trust.content_signer],
            pin=trust.pin,
            expected_head_revision=2,
            now=TRUST_NOW,
        )
    assert low_revision.value.code == "revision_conflict"

    admin = trust_stack.real_database.admin_connection(trust_stack.real_database.db_name)
    try:
        count = admin.execute(
            "SELECT count(*), max(trust_revision) FROM foundation_trust.trust_bundles"
        ).fetchone()
        head_revision = admin.execute(
            "SELECT trust_revision FROM foundation_trust.trust_heads"
        ).fetchone()[0]
    finally:
        admin.close()
    assert int(count[0]) == 2 and int(count[1]) == 2
    assert int(head_revision) == 2


def test_publish_atomically_narrows_existing_root_and_key_usages(trust_stack, tmp_path: Path) -> None:
    trust = initial_trust(tmp_path)
    broad_root = root_descriptor(
        trust.root_key,
        trust_domain=trust.trust_domain,
        root_id=trust.root_id,
        usages=("CONTENT", "ATTESTATION"),
    )
    broad_key = signing_key_descriptor(
        trust.content_key,
        kid=trust.kid,
        root_id=trust.root_id,
        usages=("CONTENT", "ATTESTATION"),
    )
    first_body = bundle_body(
        trust_revision="1",
        roots=[broad_root],
        keys=[broad_key],
    )
    first_pin = pin_for_root(trust_domain=trust.trust_domain, root=broad_root)
    trust_stack.service.publish_bundle(
        bundle_body=first_body,
        signers=[trust.content_signer],
        pin=first_pin,
        expected_head_revision=None,
        now=TRUST_NOW,
    )

    narrow_root = root_descriptor(
        trust.root_key,
        trust_domain=trust.trust_domain,
        root_id=trust.root_id,
        root_revision="2",
        usages=("CONTENT",),
    )
    narrow_key = signing_key_descriptor(
        trust.content_key,
        kid=trust.kid,
        root_id=trust.root_id,
        key_revision="2",
        usages=("CONTENT",),
    )
    second_body = bundle_body(
        trust_revision="2",
        roots=[narrow_root],
        keys=[narrow_key],
        issued_at="2026-12-30T11:59:30.000Z",
    )
    second_pin = pin_for_root(trust_domain=trust.trust_domain, root=narrow_root)
    result = trust_stack.service.publish_bundle(
        bundle_body=second_body,
        signers=[trust.content_signer],
        pin=second_pin,
        expected_head_revision=1,
        now=TRUST_NOW,
    )

    assert result.trust_revision == 2
    assert result.head_changed is True
    stored = trust_stack.service.get_bundle(
        trust_domain=trust.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
        trust_revision=2,
        effective_now=TRUST_NOW,
    )
    assert stored is not None
    assert stored.document["roots"][0]["root_revision"] == "2"
    assert stored.document["roots"][0]["usages"] == ["CONTENT"]
    assert stored.document["keys"][0]["key_revision"] == "2"
    assert stored.document["keys"][0]["usages"] == ["CONTENT"]
    head = trust_stack.service.get_head(
        trust_domain=trust.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
    )
    assert head is not None and head.trust_revision == 2


def test_publish_atomically_expands_existing_root_and_key_usages(trust_stack, tmp_path: Path) -> None:
    trust = initial_trust(tmp_path)
    trust_stack.service.publish_bundle(
        bundle_body=trust.body,
        signers=[trust.content_signer],
        pin=trust.pin,
        expected_head_revision=None,
        now=TRUST_NOW,
    )

    expanded_root = root_descriptor(
        trust.root_key,
        trust_domain=trust.trust_domain,
        root_id=trust.root_id,
        root_revision="2",
        usages=("CONTENT", "ATTESTATION"),
    )
    expanded_key = signing_key_descriptor(
        trust.content_key,
        kid=trust.kid,
        root_id=trust.root_id,
        key_revision="2",
        usages=("CONTENT", "ATTESTATION"),
    )
    expanded_body = bundle_body(
        trust_revision="2",
        roots=[expanded_root],
        keys=[expanded_key],
        issued_at="2026-12-30T11:59:30.000Z",
    )
    expanded_pin = pin_for_root(trust_domain=trust.trust_domain, root=expanded_root)
    result = trust_stack.service.publish_bundle(
        bundle_body=expanded_body,
        signers=[trust.content_signer],
        pin=expanded_pin,
        expected_head_revision=1,
        now=TRUST_NOW,
    )

    assert result.trust_revision == 2
    stored = trust_stack.service.get_bundle(
        trust_domain=trust.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
        trust_revision=2,
        effective_now=TRUST_NOW,
    )
    assert stored is not None
    assert stored.document["roots"][0]["usages"] == ["CONTENT", "ATTESTATION"]
    assert stored.document["keys"][0]["usages"] == ["CONTENT", "ATTESTATION"]
    assert trust_stack.service.get_head(
        trust_domain=trust.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
    ).trust_revision == 2


def test_tenant_scope_is_transaction_local_and_isolated(trust_stack, tmp_path: Path) -> None:
    seed_tenant(trust_stack.real_database, "tenant-a")
    seed_tenant(trust_stack.real_database, "tenant-b")
    trust = initial_trust(
        tmp_path,
        trust_scope="TENANT",
        tenant_id="tenant-a",
        root_id="root-tenant",
        kid="content-tenant",
    )
    result = trust_stack.service.publish_bundle(
        bundle_body=trust.body,
        signers=[trust.content_signer],
        pin=trust.pin,
        expected_head_revision=None,
        now=TRUST_NOW,
    )
    assert result.scope.tenant_id == "tenant-a"
    assert trust_stack.service.get_head(
        trust_domain=trust.trust_domain,
        trust_scope="TENANT",
        tenant_id="tenant-a",
    ).trust_revision == 1
    assert trust_stack.service.get_head(
        trust_domain=trust.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
    ) is None
    assert trust_stack.service.get_head(
        trust_domain=trust.trust_domain,
        trust_scope="TENANT",
        tenant_id="tenant-b",
    ) is None
    assert trust_stack.service.get_bundle(
        trust_domain=trust.trust_domain,
        trust_scope="TENANT",
        tenant_id="tenant-b",
        trust_revision=1,
        effective_now=TRUST_NOW,
    ) is None
    with trust_stack.real_database.connect_app() as app:
        with app.transaction():
            app.execute("SELECT set_config('foundation.tenant_id', %s, true)", ("tenant-b",))
            hidden = app.execute(
                "SELECT count(*) FROM foundation_trust.trust_bundles WHERE tenant_id = 'tenant-a'"
            ).fetchone()[0]
            hidden_head = app.execute(
                "SELECT count(*) FROM foundation_trust.trust_heads WHERE tenant_id = 'tenant-a'"
            ).fetchone()[0]
    assert int(hidden) == 0
    assert int(hidden_head) == 0


def test_concurrent_publications_serialize_on_scope_lock_and_cas(trust_stack, tmp_path: Path) -> None:
    trust = initial_trust(tmp_path)
    trust_stack.service.publish_bundle(
        bundle_body=trust.body,
        signers=[trust.content_signer],
        pin=trust.pin,
        expected_head_revision=None,
        now=TRUST_NOW,
    )
    first = revised_body(trust.body, trust_revision="2", issued_at="2026-12-30T11:59:20.000Z")
    second = revised_body(trust.body, trust_revision="2", issued_at="2026-12-30T11:59:30.000Z")
    barrier = threading.Barrier(3)

    def publish(body: dict) -> object:
        barrier.wait(timeout=10)
        try:
            return trust_stack.service.publish_bundle(
                bundle_body=body,
                signers=[trust.content_signer],
                pin=trust.pin,
                expected_head_revision=1,
                now=TRUST_NOW,
            )
        except TrustError as error:
            return error

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(publish, first), executor.submit(publish, second)]
        barrier.wait(timeout=10)
        outcomes = [future.result(timeout=20) for future in futures]
    successes = [item for item in outcomes if not isinstance(item, TrustError)]
    errors = [item for item in outcomes if isinstance(item, TrustError)]
    assert len(successes) == 1
    assert len(errors) == 1
    assert errors[0].code in {"revision_conflict", "idempotency_conflict"}
    assert trust_stack.service.get_head(
        trust_domain=trust.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
    ).trust_revision == 2


def test_sql_failure_rolls_back_bundle_key_and_head_as_one_transaction(trust_stack, tmp_path: Path) -> None:
    trust = initial_trust(tmp_path)
    trust_stack.service.publish_bundle(
        bundle_body=trust.body,
        signers=[trust.content_signer],
        pin=trust.pin,
        expected_head_revision=None,
        now=TRUST_NOW,
    )
    key_dir = tmp_path / "extra"
    key_dir.mkdir()
    new_key_material = make_key(key_dir, "atomic-content")
    new_key = signing_key_descriptor(new_key_material, kid="content-atomic", root_id=trust.root_id)
    body = revised_body(trust.body, trust_revision="2", issued_at="2026-12-30T11:59:30.000Z")
    body["keys"].append(new_key)
    admin = trust_stack.real_database.admin_connection(trust_stack.real_database.db_name)
    try:
        admin.execute(
            """
            CREATE FUNCTION foundation_trust.test_fail_revision_two() RETURNS trigger
            LANGUAGE plpgsql AS $$
            BEGIN
              IF NEW.trust_revision = 2 THEN
                RAISE EXCEPTION 'injected head failure' USING ERRCODE = 'P0001';
              END IF;
              RETURN NEW;
            END
            $$
            """
        )
        admin.execute(
            """
            CREATE TRIGGER test_fail_revision_two
            BEFORE INSERT OR UPDATE ON foundation_trust.trust_heads
            FOR EACH ROW EXECUTE FUNCTION foundation_trust.test_fail_revision_two()
            """
        )
        with pytest.raises(TrustError) as failed:
            trust_stack.service.publish_bundle(
                bundle_body=body,
                signers=[new_key_material.signer("content-atomic")],
                pin=trust.pin,
                expected_head_revision=1,
                now=TRUST_NOW,
            )
        assert failed.value.code == "database_error"
        key_count = admin.execute(
            "SELECT count(*) FROM foundation_trust.signing_keys WHERE kid = 'content-atomic'"
        ).fetchone()[0]
        bundle_count = admin.execute(
            "SELECT count(*) FROM foundation_trust.trust_bundles WHERE trust_revision = 2"
        ).fetchone()[0]
        head_revision = admin.execute(
            "SELECT trust_revision FROM foundation_trust.trust_heads"
        ).fetchone()[0]
        assert int(key_count) == 0
        assert int(bundle_count) == 0
        assert int(head_revision) == 1
    finally:
        admin.execute("DROP TRIGGER IF EXISTS test_fail_revision_two ON foundation_trust.trust_heads")
        admin.execute("DROP FUNCTION IF EXISTS foundation_trust.test_fail_revision_two()")
        admin.close()


def test_revoked_key_cannot_be_resurrected_and_key_or_root_revision_cannot_regress(trust_stack, tmp_path: Path) -> None:
    trust = initial_trust(tmp_path)
    trust_stack.service.publish_bundle(
        bundle_body=trust.body,
        signers=[trust.content_signer],
        pin=trust.pin,
        expected_head_revision=None,
        now=TRUST_NOW,
    )
    key_dir = tmp_path / "replacement"
    key_dir.mkdir()
    replacement_material = make_key(key_dir, "content-replacement")
    replacement = signing_key_descriptor(
        replacement_material,
        kid="content-replacement",
        root_id=trust.root_id,
        key_revision="1",
    )
    retired = copy.deepcopy(trust.key)
    retired["state"] = "REVOKED"
    retired["key_revision"] = "2"
    rev2 = revised_body(trust.body, trust_revision="2", issued_at="2026-12-30T11:59:30.000Z")
    rev2["keys"] = [retired, replacement]
    trust_stack.service.publish_bundle(
        bundle_body=rev2,
        signers=[replacement_material.signer("content-replacement")],
        pin=trust.pin,
        expected_head_revision=1,
        now=TRUST_NOW,
    )

    resurrected = copy.deepcopy(trust.key)
    resurrected["state"] = "ACTIVE"
    resurrected["key_revision"] = "3"
    rev3 = bundle_body(
        trust_revision="3",
        roots=[trust.root],
        keys=[resurrected, replacement],
        issuer_trusts=[issuer_trust_descriptor()],
        issued_at="2026-12-30T11:59:40.000Z",
    )
    with pytest.raises(TrustError) as resurrect:
        trust_stack.service.publish_bundle(
            bundle_body=rev3,
            signers=[replacement_material.signer("content-replacement")],
            pin=trust.pin,
            expected_head_revision=2,
            now=TRUST_NOW,
        )
    assert resurrect.value.code == "integrity_error"

    broken_key_revision = copy.deepcopy(rev3)
    broken_key_revision["keys"] = [retired, replacement]
    broken_key_revision["keys"][1]["key_revision"] = "0"
    with pytest.raises(TrustError) as key_regression:
        trust_stack.service.publish_bundle(
            bundle_body=broken_key_revision,
            signers=[replacement_material.signer("content-replacement")],
            pin=trust.pin,
            expected_head_revision=2,
            now=TRUST_NOW,
        )
    assert key_regression.value.code == "revision_conflict"

    broken_root_revision = copy.deepcopy(rev3)
    broken_root_revision["keys"] = [retired, replacement]
    broken_root_revision["roots"][0]["root_revision"] = "0"
    with pytest.raises(TrustError) as root_regression:
        trust_stack.service.publish_bundle(
            bundle_body=broken_root_revision,
            signers=[replacement_material.signer("content-replacement")],
            pin=trust.pin,
            expected_head_revision=2,
            now=TRUST_NOW,
        )
    assert root_regression.value.code == "revision_conflict"
    assert trust_stack.service.get_head(
        trust_domain=trust.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
    ).trust_revision == 2


def test_app_role_cannot_persist_trust_mutations(trust_stack) -> None:
    with trust_stack.real_database.connect_app() as connection:
        with pytest.raises(psycopg.Error):
            connection.execute(
                """
                INSERT INTO foundation_trust.trust_heads
                  (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
                VALUES ('denied', 'GLOBAL', NULL, 1, %s)
                """,
                ("sha256:" + "0" * 64,),
            )


def test_same_revision_and_digest_with_different_signature_bytes_is_idempotency_conflict(
    trust_stack,
    tmp_path: Path,
) -> None:
    trust = initial_trust(tmp_path)
    second_material = make_key(tmp_path, "alternate-content")
    second = signing_key_descriptor(
        second_material,
        kid="content-alternate",
        root_id=trust.root_id,
    )
    body = copy.deepcopy(trust.body)
    body["keys"] = [trust.key, second]
    first = trust_stack.service.publish_bundle(
        bundle_body=body,
        signers=[trust.content_signer],
        pin=trust.pin,
        expected_head_revision=None,
        now=TRUST_NOW,
    )
    with pytest.raises(TrustError) as conflict:
        trust_stack.service.publish_bundle(
            bundle_body=body,
            signers=[second_material.signer("content-alternate")],
            pin=trust.pin,
            expected_head_revision=1,
            now=TRUST_NOW,
        )
    assert conflict.value.code == "idempotency_conflict"
    admin = trust_stack.real_database.admin_connection(trust_stack.real_database.db_name)
    try:
        stored = admin.execute(
            "SELECT content_digest, canonical_bytes FROM foundation_trust.trust_bundles WHERE trust_revision = 1"
        ).fetchone()
    finally:
        admin.close()
    assert str(stored[0]) == first.content_digest
    assert bytes(stored[1]) != canonicalize(
        trust_stack.service.sign_bundle(
            body=body,
            signers=[second_material.signer("content-alternate")],
            now=TRUST_NOW,
        )
    )


def test_pin_closure_rejects_pinned_signer_with_rogue_active_root_before_db_write(
    trust_stack,
    tmp_path: Path,
) -> None:
    trust = initial_trust(tmp_path)
    rogue_root_key = make_key(tmp_path, "db-rogue-root")
    rogue_content_key = make_key(tmp_path, "db-rogue-content")
    rogue_root = root_descriptor(
        rogue_root_key,
        trust_domain=trust.trust_domain,
        root_id="root-rogue",
        root_revision="1",
    )
    rogue_key = signing_key_descriptor(
        rogue_content_key,
        kid="content-rogue",
        root_id="root-rogue",
    )
    body = copy.deepcopy(trust.body)
    body["roots"] = [trust.root, rogue_root]
    body["keys"] = [trust.key, rogue_key]
    candidate = trust_stack.service.sign_bundle(
        body=body,
        signers=[trust.content_signer],
        now=TRUST_NOW,
    )
    contract_validate_bootstrap_pin(trust.pin, trust_bundle=candidate, effective_now=TRUST_NOW)
    with pytest.raises(TrustError) as rejected:
        trust_stack.service.publish_bundle(
            bundle_body=body,
            signers=[trust.content_signer],
            pin=trust.pin,
            expected_head_revision=None,
            now=TRUST_NOW,
        )
    assert rejected.value.code == "unauthenticated"
    admin = trust_stack.real_database.admin_connection(trust_stack.real_database.db_name)
    try:
        counts = [
            int(admin.execute(f"SELECT count(*) FROM foundation_trust.{table}").fetchone()[0])
            for table in ("trust_roots", "signing_keys", "trust_bundles", "trust_heads")
        ]
    finally:
        admin.close()
    assert counts == [0, 0, 0, 0]


def test_app_readback_accepts_later_head_but_rejects_missing_or_changed_revision(
    trust_stack,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    trust = initial_trust(tmp_path)
    trust_stack.service.publish_bundle(
        bundle_body=trust.body,
        signers=[trust.content_signer],
        pin=trust.pin,
        expected_head_revision=None,
        now=TRUST_NOW,
    )
    rev2 = revised_body(trust.body, trust_revision="2", issued_at="2026-12-30T11:59:20.000Z")
    rev3 = revised_body(trust.body, trust_revision="3", issued_at="2026-12-30T11:59:30.000Z")
    original = trust_stack.service._repository.get_revision_and_head_snapshot
    injected = {"done": False}
    separate_service = TrustService(
        trust_stack.publisher,
        reader_config=trust_stack.reader,
    )

    def race_to_rev3(**kwargs):
        if not injected["done"] and kwargs["trust_revision"] == 2:
            injected["done"] = True
            separate_service.publish_bundle(
                bundle_body=rev3,
                signers=[trust.content_signer],
                pin=trust.pin,
                expected_head_revision=2,
                now=TRUST_NOW,
            )
        return original(**kwargs)

    monkeypatch.setattr(
        trust_stack.service._repository,
        "get_revision_and_head_snapshot",
        race_to_rev3,
    )
    published = trust_stack.service.publish_bundle(
        bundle_body=rev2,
        signers=[trust.content_signer],
        pin=trust.pin,
        expected_head_revision=1,
        now=TRUST_NOW,
    )
    assert published.trust_revision == 2
    assert injected["done"] is True
    assert trust_stack.service.get_head(
        trust_domain=trust.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
    ).trust_revision == 3
    stored_v2 = trust_stack.service.get_bundle(
        trust_domain=trust.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
        trust_revision=2,
        effective_now=TRUST_NOW,
    )
    assert stored_v2 is not None


@pytest.mark.parametrize("corruption", ["missing", "bytes"])
def test_app_readback_rejects_missing_or_modified_committed_revision(
    trust_stack,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    corruption: str,
) -> None:
    trust = initial_trust(tmp_path)
    trust_stack.service.publish_bundle(
        bundle_body=trust.body,
        signers=[trust.content_signer],
        pin=trust.pin,
        expected_head_revision=None,
        now=TRUST_NOW,
    )
    rev2 = revised_body(trust.body, trust_revision="2", issued_at="2026-12-30T11:59:20.000Z")
    original = trust_stack.service._repository.get_revision_and_head_snapshot

    def corrupt(**kwargs):
        snapshot = original(**kwargs)
        if kwargs["trust_revision"] != 2:
            return snapshot
        if corruption == "missing":
            return replace(snapshot, revision_bundle=None)
        assert snapshot.revision_bundle is not None
        changed = replace(
            snapshot.revision_bundle,
            canonical_bytes=snapshot.revision_bundle.canonical_bytes + b" ",
        )
        return replace(snapshot, revision_bundle=changed)

    monkeypatch.setattr(
        trust_stack.service._repository,
        "get_revision_and_head_snapshot",
        corrupt,
    )
    with pytest.raises(TrustError) as error:
        trust_stack.service.publish_bundle(
            bundle_body=rev2,
            signers=[trust.content_signer],
            pin=trust.pin,
            expected_head_revision=1,
            now=TRUST_NOW,
        )
    assert error.value.code == "integrity_error"


def test_normal_rotation_double_sign_retirement_and_out_of_band_pin_recovery(
    trust_stack,
    tmp_path: Path,
) -> None:
    old = initial_trust(tmp_path)
    trust_stack.service.publish_bundle(
        bundle_body=old.body,
        signers=[old.content_signer],
        pin=old.pin,
        expected_head_revision=None,
        now=TRUST_NOW,
    )

    new_root_id = "root-successor"
    new_kid = "content-successor"
    new_root_material = make_key(tmp_path, "successor-root")
    new_content_material = make_key(tmp_path, "successor-content")
    root2_rev2 = root_descriptor(
        new_root_material,
        trust_domain=old.trust_domain,
        root_id=new_root_id,
        root_revision="2",
    )
    key2 = signing_key_descriptor(
        new_content_material,
        kid=new_kid,
        root_id=new_root_id,
    )
    proof_1_to_2 = trust_stack.service.build_rotation_proof(
        old_root=old.root,
        new_root=root2_rev2,
        old_signer=old.root_signer,
        new_signer=new_root_material.signer(new_root_id),
        trust_domain=old.trust_domain,
    )
    v2 = bundle_body(
        trust_revision="2",
        roots=[old.root, root2_rev2],
        keys=[old.key, key2],
        root_rotation_proofs=[proof_1_to_2],
        issuer_trusts=[issuer_trust_descriptor()],
        issued_at="2026-12-30T11:59:10.000Z",
    )
    double_signed = trust_stack.service.publish_bundle(
        bundle_body=v2,
        signers=[old.content_signer, new_content_material.signer(new_kid)],
        pin=old.pin,
        expected_head_revision=1,
        now=TRUST_NOW,
    )
    stored_v2 = trust_stack.service.get_bundle(
        trust_domain=old.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
        trust_revision=2,
        effective_now=TRUST_NOW,
    )
    assert stored_v2 is not None
    assert len(stored_v2.document["content_signatures"]) == 2
    unsigned_v2 = {
        key: value
        for key, value in stored_v2.document.items()
        if key not in {"content_digest", "content_signatures"}
    }
    payload = canonicalize(unsigned_v2)
    verify_compact_jws(
        stored_v2.document["content_signatures"][0],
        payload=payload,
        domain=TRUST_BUNDLE_DOMAIN,
        typ=TRUST_BUNDLE_TYP,
        kid=old.kid,
        public_jwk=dict(old.content_key.public_jwk),
    )
    verify_compact_jws(
        stored_v2.document["content_signatures"][1],
        payload=payload,
        domain=TRUST_BUNDLE_DOMAIN,
        typ=TRUST_BUNDLE_TYP,
        kid=new_kid,
        public_jwk=dict(new_content_material.public_jwk),
    )
    assert double_signed.verified_kid == old.kid
    replay_reversed_signers = trust_stack.service.publish_bundle(
        bundle_body=v2,
        signers=[new_content_material.signer(new_kid), old.content_signer],
        pin=old.pin,
        expected_head_revision=1,
        now=TRUST_NOW,
    )
    assert replay_reversed_signers.replayed is True
    assert replay_reversed_signers.head_changed is False

    old_root_retiring = root_descriptor(
        old.root_key,
        trust_domain=old.trust_domain,
        root_id=old.root_id,
        root_revision="2",
        state="RETIRING",
    )
    root2_rev3 = root_descriptor(
        new_root_material,
        trust_domain=old.trust_domain,
        root_id=new_root_id,
        root_revision="3",
    )
    old_key_retiring = copy.deepcopy(old.key)
    old_key_retiring["state"] = "RETIRING"
    old_key_retiring["key_revision"] = "2"
    proof_2_to_3 = trust_stack.service.build_rotation_proof(
        old_root=old_root_retiring,
        new_root=root2_rev3,
        old_signer=old.root_signer,
        new_signer=new_root_material.signer(new_root_id),
        trust_domain=old.trust_domain,
    )
    v3 = bundle_body(
        trust_revision="3",
        roots=[old_root_retiring, root2_rev3],
        keys=[old_key_retiring, key2],
        root_rotation_proofs=[proof_2_to_3],
        issuer_trusts=[issuer_trust_descriptor()],
        issued_at="2026-12-30T11:59:20.000Z",
    )
    retired = trust_stack.service.publish_bundle(
        bundle_body=v3,
        signers=[new_content_material.signer(new_kid)],
        pin=old.pin,
        expected_head_revision=2,
        now=TRUST_NOW,
    )
    assert retired.verified_kid == new_kid

    successor_pin = pin_for_root(trust_domain=old.trust_domain, root=root2_rev2)
    old_root_active_rev3 = root_descriptor(
        old.root_key,
        trust_domain=old.trust_domain,
        root_id=old.root_id,
        root_revision="3",
        state="ACTIVE",
    )
    root2_rev4 = root_descriptor(
        new_root_material,
        trust_domain=old.trust_domain,
        root_id=new_root_id,
        root_revision="4",
    )
    retained_proof_3_to_4 = trust_stack.service.build_rotation_proof(
        old_root=old_root_active_rev3,
        new_root=root2_rev4,
        old_signer=old.root_signer,
        new_signer=new_root_material.signer(new_root_id),
        trust_domain=old.trust_domain,
    )
    old_root_revoked = copy.deepcopy(old_root_active_rev3)
    old_root_revoked["state"] = "REVOKED"
    old_key_revoked = copy.deepcopy(old.key)
    old_key_revoked["state"] = "REVOKED"
    old_key_revoked["key_revision"] = "3"
    v4_with_retained_proof = bundle_body(
        trust_revision="4",
        roots=[old_root_revoked, root2_rev4],
        keys=[old_key_revoked, key2],
        root_rotation_proofs=[retained_proof_3_to_4],
        issuer_trusts=[issuer_trust_descriptor()],
        issued_at="2026-12-30T11:59:30.000Z",
    )
    retained_candidate = trust_stack.service.sign_bundle(
        body=v4_with_retained_proof,
        signers=[new_content_material.signer(new_kid)],
        now=TRUST_NOW,
    )
    contract_validate_bootstrap_pin(
        old.pin,
        trust_bundle=retained_candidate,
        effective_now=TRUST_NOW,
    )
    with pytest.raises(TrustError) as retained_old_pin:
        trust_stack.service.validate_bootstrap_pin(
            pin=old.pin,
            bundle=retained_candidate,
            now=TRUST_NOW,
        )
    assert retained_old_pin.value.code == "unauthenticated"
    trust_stack.service.validate_bootstrap_pin(
        pin=successor_pin,
        bundle=retained_candidate,
        now=TRUST_NOW,
    )
    with pytest.raises(TrustError) as proof_rejected:
        trust_stack.service.publish_bundle(
            bundle_body=v4_with_retained_proof,
            signers=[new_content_material.signer(new_kid)],
            pin=successor_pin,
            expected_head_revision=3,
            now=TRUST_NOW,
        )
    assert proof_rejected.value.code == "integrity_error"
    assert trust_stack.service.get_head(
        trust_domain=old.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
    ).trust_revision == 3

    v4 = bundle_body(
        trust_revision="4",
        roots=[old_root_revoked, root2_rev4],
        keys=[old_key_revoked, key2],
        root_rotation_proofs=[],
        issuer_trusts=[issuer_trust_descriptor()],
        issued_at="2026-12-30T11:59:30.000Z",
    )
    recovered = trust_stack.service.publish_bundle(
        bundle_body=v4,
        signers=[new_content_material.signer(new_kid)],
        pin=successor_pin,
        expected_head_revision=3,
        now=TRUST_NOW,
    )
    assert recovered.trust_revision == 4
    assert recovered.verified_kid == new_kid
    stored_v4 = trust_stack.service.get_bundle(
        trust_domain=old.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
        trust_revision=4,
        effective_now=TRUST_NOW,
    )
    assert stored_v4 is not None
    trust_stack.service.validate_bootstrap_pin(
        pin=successor_pin,
        bundle=stored_v4.document,
        now=TRUST_NOW,
    )
    with pytest.raises(TrustError) as old_pin_rejected:
        trust_stack.service.validate_bootstrap_pin(
            pin=old.pin,
            bundle=stored_v4.document,
            now=TRUST_NOW,
        )
    assert old_pin_rejected.value.code == "unauthenticated"

    admin = trust_stack.real_database.admin_connection(trust_stack.real_database.db_name)
    try:
        root_state = admin.execute(
            "SELECT state, root_revision FROM foundation_trust.trust_roots WHERE root_id = %s",
            (old.root_id,),
        ).fetchone()
        key_state = admin.execute(
            "SELECT state, key_revision FROM foundation_trust.signing_keys WHERE kid = %s",
            (old.kid,),
        ).fetchone()
        head_revision = admin.execute(
            "SELECT trust_revision FROM foundation_trust.trust_heads"
        ).fetchone()[0]
        proof_count = admin.execute(
            """
            SELECT count(*)
            FROM foundation_trust.root_rotation_proofs
            WHERE trust_domain = %s
            """,
            (old.trust_domain,),
        ).fetchone()[0]
    finally:
        admin.close()
    assert root_state[0] == "REVOKED" and int(root_state[1]) == 3
    assert key_state[0] == "REVOKED" and int(key_state[1]) == 3
    assert int(head_revision) == 4
    assert int(proof_count) == 2
