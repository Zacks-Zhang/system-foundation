# TrustBundle isolated-local publish example

This example exercises the internal `foundation-trust publish` command. It is
not a public HTTP endpoint and it does not implement production key custody.

Use it only with the `isolated-local` profile and a throwaway PostgreSQL
database created by the Core test bootstrap. Run the example from the repository
root after syncing the frozen Core project environment. The command requires:

- an explicit, regular non-symlink six-member `BootstrapTrustPin` JSON file
  with mode `0600`, passed via `--pin-file`;
- a real Ed25519 PKCS#8 PEM file with mode `0600`, passed as a file path;
- `FOUNDATION_DB_USER=foundation_trust_publisher` and the normal
  `FOUNDATION_DB_*` connection settings for the write connection;
- `FOUNDATION_TRUST_READER_PASSWORD_FILE` pointing to the separate protected
  `foundation_core_app` password file used for commit-time readback;
- the matching signing key `kid` and candidate bundle body. The key must be
  present as an ACTIVE `CONTENT` key under a non-revoked root in that body.

```bash
# From the repository root:
uv sync --project core --frozen

export FOUNDATION_TRUST_PROFILE=isolated-local
export FOUNDATION_DB_HOST=127.0.0.1
export FOUNDATION_DB_PORT=5432
export FOUNDATION_DB_NAME=foundation_core
export FOUNDATION_DB_USER=foundation_trust_publisher
export FOUNDATION_DB_PASSWORD_FILE=/run/secrets/trust-publisher.pw
export FOUNDATION_TRUST_READER_PASSWORD_FILE=/run/secrets/core-app.pw
export FOUNDATION_DB_SSLMODE=disable
export FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS=10
export FOUNDATION_DB_STATEMENT_TIMEOUT_MS=60000
export FOUNDATION_MIGRATIONS_DIR="$PWD/core/migrations"

uv run --project core --frozen python core/examples/trust/publish_bundle.py \
  --bundle-body-file /secure/tmp/bundle-body.json \
  --pin-file /secure/tmp/bootstrap-trust-pin.json \
  --signer-file /secure/tmp/content-signer.pem \
  --signer-kid content-primary \
  --expected-head-revision 1 \
  --effective-time 2026-12-30T12:00:00.000Z
```

Omit `--expected-head-revision` only when the scope has no head. Retrying the
identical revision, canonical bytes and digest is idempotent even when the
retry carries the previous expected head. A different digest or bytes for an
existing revision fails.

The Python API is the same internal implementation:

```python
from foundation_core.trust_config import load_reader_config, load_trust_config
from foundation_core.trust_service import TrustService
from foundation_core.trust_signing import FileEd25519Signer

writer = load_trust_config()
reader = load_reader_config()
service = TrustService(writer, reader_config=reader)
signer = FileEd25519Signer(
    "/secure/tmp/content-signer.pem",
    kid="content-primary",
    profile=writer.profile,
)
result = service.publish_bundle(
    bundle_body=bundle_body,
    signers=[signer],
    pin=explicit_pin,
    expected_head_revision=1,
    now=effective_now,
)
```

When multiple content signers are supplied, the service orders them by canonical
`kid` before signing. Reversing the input signer order therefore produces the
same deterministic Ed25519 signatures and canonical bundle bytes, so a retry is
an idempotent replay.

For a normal root rotation, build a `RootRotationProof` with both the old-root
approval and new-root possession keys, then publish a higher revision signed
by a new `CONTENT` key. If an old root is leaked, stop using it for online
rotation: replace the complete six-member pin out of band, publish with the
new trusted root, and revoke the old material. The recovery bundle must not
leave an unanchored ACTIVE or RETIRING root: any old root still present must be
a REVOKED tombstone whose keys are all REVOKED, and a compromised root must
not sign a new rotation proof. Advancing `identity_epoch` and
invalidating existing envelopes or sessions are T07/T15 responsibilities and
are not performed by this example.

Production KMS/HSM signing, production key custody, public HTTP management,
TLS, HA, PITR, and GA deployment are `UNCOVERED`. The `production` profile
fails closed at the service signing boundary.
