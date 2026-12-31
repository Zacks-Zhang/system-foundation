# Identity saga isolated-local example

`run_saga.py` submits, runs once, and shows one client mapping saga using the
same environment contract as `foundation-saga`:

- `FOUNDATION_SAGA_PROFILE=isolated-local`
- `FOUNDATION_SAGA_SCOPE_CONFIG_FILE` pointing to a protected scope JSON file
- `FOUNDATION_DB_*` / `FOUNDATION_DB_PASSWORD_FILE` / `FOUNDATION_MIGRATIONS_DIR`
  for the `foundation_core_app` role
- A per-tenant minimal Keycloak service-account client granted only
  `realm-management` roles `view-clients`, `query-clients`, and `manage-clients`

`run_saga.py` never prints client secrets or admin tokens. The delivered client
secret is written only to the `0600` file named by `secret_output_path` in the
request. The example exits `2` for configuration/validation errors and `1` when
the saga does not complete.

Request file example (use millisecond UTC timestamps):

```json
{
  "kind": "CREATE",
  "tenant_id": "acme",
  "idempotency_key": "example-create-1",
  "mapping_id": "mapping-example",
  "client_id": "client-example",
  "caller_id": "operator",
  "not_before": "2026-12-31T00:00:00.000Z",
  "valid_until": "2027-01-01T00:00:00.000Z",
  "audience": "foundation-api",
  "secret_output_path": "/absolute/private/path/client-example.secret"
}
```

Run inside the real isolated PostgreSQL 17.12 and Keycloak 26.8.4 stack:

```bash
python3 core/examples/identity_saga/run_saga.py \
  --request-file /absolute/private/path/request.json \
  --worker-id example-worker
```

The script prints one allowlist JSON object. This example does not expose a
public HTTP admin API, operate a production secret manager/KMS, configure
production TLS/HA/PITR, or claim Foundation API/worker production assembly.
