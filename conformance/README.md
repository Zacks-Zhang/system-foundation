# FC-04B Descriptor JWS cross-language L0

Run from the repository root:

```bash
uv sync --project conformance --frozen
uv run --project conformance --frozen pytest conformance/tests
bash conformance/run-l0.sh
bash conformance/check-isolation.sh
```

By default, both entry points copy the current SDK sources into an OS temporary directory and build the wheel, sdist and npm tarball there. To inspect explicit artifacts instead, set all three variables:

```bash
export FC04A_PYTHON_WHEEL=/path/foundation_sdk-0.1.0-py3-none-any.whl
export FC04A_PYTHON_SDIST=/path/foundation_sdk-0.1.0.tar.gz
export FC04A_TS_TARBALL=/path/foundation-sdk-core-0.1.0.tgz
```

`run-l0.sh` parses and digest-checks the catalog OpenAPI artifact, then executes all five catalog vector files: 145 unique IDs with 34 accepted and 111 rejected results. It compares the closed five-field Python/TypeScript projections with each other and with source expected values. The 75 Descriptor JWS vectors additionally use closed seven-field projections and the independent test-only golden: one accepted sign, five accepted verifies and 69 rejects, including private JWK d/x mismatch and over-limit signing output. Separate public-API adapters compare five complete Problem bodies and their three critical headers, ten invalid_request negatives and two object-level 404 equivalences. `check-isolation.sh` inspects archive entries, production dependencies and static export symbols. Reports are written to `conformance/reports/`.

The runner independently recomputes `catalog_digest` from path-sorted artifact identities and the catalog identity fields using RFC 8785 JCS followed by SHA-256, then pins it to the FC-04B baseline. It checks every vector `catalog_digest`, every JSON Schema `x-catalog-digest`, and all four recursive OpenAPI bindings at `info` and component schemas. It does not import the contract generator at runtime.

PASS covers FC-04B / FC-S0 L0 on the recorded artifacts. Parsing OpenAPI does not execute a Foundation server or establish production admission. Production TrustBundle/bootstrap, real key management, the first registration_revision allocation, real Foundation/L2/L3, production deployment, security, performance, disaster recovery and signed publication remain UNCOVERED.
