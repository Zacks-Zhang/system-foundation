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

`run-l0.sh` parses and digest-checks the catalog OpenAPI artifact, then executes all six catalog vector files: 170 unique IDs with 41 accepted and 129 rejected results. The previous five files still contribute 145 vectors (34 accepted / 111 rejected). The new `registration-facts.json` contributes 25 vectors (7 accepted / 18 rejected); an independent source-semantic check requires all four Manifest states to be readable, only ACTIVE to execute, workload DISABLED/REVOKED to be readable but not executable, and workload ACCEPTED to be invalid_request. It also checks unique IDs and the invalid_request/integrity_error/forbidden classes.

All vectors use the closed five-field Python/TypeScript projections, compared with each other and with source expected values. RegistrationFacts uses the public `sdks/python/examples/registration-facts.py --catalog ... --vector ...` probe and the built TypeScript `conformance.js`; the Python example is included in the kit implementation digest. The example/probe is L0-only and is not a production RegistrationFacts component. The 75 Descriptor JWS vectors additionally use closed seven-field projections and the independent test-only golden: one accepted sign, five accepted verifies and 69 rejects, including private JWK d/x mismatch and over-limit signing output. Separate public-API adapters compare five complete Problem bodies and their three critical headers, ten invalid_request negatives and two object-level 404 equivalences. `check-isolation.sh` inspects archive entries, production dependencies and static export symbols. Each wheel, sdist and npm tarball isolated consumer also executes all 25 RegistrationFacts vectors through the installed public API and reports 7 accepted / 18 rejected results with exact canonical/digest and empty-rejection checks. Reports are written to `conformance/reports/`.

The runner independently recomputes `catalog_digest` from path-sorted artifact identities and the catalog identity fields using RFC 8785 JCS followed by SHA-256, then pins it to the current T01 catalog baseline. It checks every vector `catalog_digest`, every JSON Schema `x-catalog-digest`, and the OpenAPI `info` plus every component schema binding (one more than the schema artifact count). It does not import the contract generator at runtime.

PASS covers only the recorded FC-S0/RegistrationFacts L0 artifacts. Parsing OpenAPI does not execute a Foundation server or establish production admission. Production TrustBundle/bootstrap, real key management, registration_revision first/concurrent/recovery allocation, real RegistrationFacts/Fence/Core, production consumers, complete L2/L3, production deployment, security, performance, disaster recovery, signed publication and GA remain UNCOVERED.
