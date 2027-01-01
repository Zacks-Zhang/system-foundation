import { Ajv2020 } from "ajv/dist/2020.js";
import type { ValidateFunction } from "ajv";
import addFormatsModule from "ajv-formats";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

import {
  generatedCatalog,
  registrationFactsSchema,
} from "./_generated/index.js";
import type { RegistrationFacts } from "./_generated/index.js";
import { ContractError, invalidRequest } from "./errors.js";
import { canonicalize } from "./json.js";
import { parseJson } from "./raw.js";
// The only Policy public entry: raw bytes in; exactly the catalog S05-05 stage
// allowlist (eighteen operations) is routed, and operation-named helpers stay
// module-private in policy.ts.
export { executePolicyOperation } from "./policy.js";
export {
  HttpBody,
  InMemoryNonceStore,
  InMemoryReplayStore,
  ReplayGuard,
  asyncContextRecordDigest,
  attenuateAuthorizationScope,
  authorizationScopeDigest,
  buildRequestBinding,
  contextEnvelopeDigest,
  httpBodyDigest,
  normalizeContentType,
  normalizeRequestUri,
  normalizeSemanticHeaders,
  prepareContextEnvelopeSigning,
  rawEnvelopeDigest,
  requestBindingDigest,
  resourceFactsDigest,
  restoreAsyncContextRecord,
  semanticHeadersDigest,
  signAsyncContextRecord,
  signContextEnvelope,
  validateActionInvocation,
  validateAuthorizationScope,
  validateResourceFacts,
  verifyAsyncContextRecord,
  verifyContextEnvelope,
  verifyRequestBinding,
} from "./context-envelope.js";
export type {
  ActionInvocationValidation,
  AsyncContextRecordTrustContext,
  AsyncContextRecordTrustView,
  AsyncContextValidation,
  ConsumeNonceInput,
  ConsumeReplayInput,
  ContextEnvelopeSigningInput,
  ContextEnvelopeTrustContext,
  ContextEnvelopeTrustView,
  ContextMaterial,
  NonceRecord,
  NonceStoreOptions,
  PrepareContextEnvelopeSigningOptions,
  ReplayRecord,
  ReplayStoreOptions,
  RestoreAsyncContextRecordOptions,
  RequestBytes,
  ScopeValidationOptions,
  SignAsyncContextRecordOptions,
  SignContextEnvelopeOptions,
  ValidateActionInvocationOptions,
  VerifiedAuthorizationScope,
  VerifiedContext,
  VerifyAsyncContextRecordOptions,
  VerifyContextEnvelopeOptions,
} from "./context-envelope.js";
export {
  actorAssertionDigest,
  actorAssertionMaterial,
  delegationChainDigest,
  delegationBodyDigest,
  executionContextDigest,
  executionContextMaterial,
  externalSubjectDigest,
  externalSubjectMaterial,
  fieldProjectionDigest,
  fieldProjectionMaterial,
  principalContextDigest,
  principalContextMaterial,
  signActorAssertion,
  signDelegation,
  validateActorContext,
  validateDelegationChain,
  verifyActorAssertion,
} from "./identity-context.js";
export type {
  ActorAssertionReference,
  ActorAssertionTrustContext,
  ActorAssertionTrustView,
  ActorAssertionVerification,
  DelegationChainProjection,
  DelegationChainValidation,
  DelegationProofTrustView,
  IdentityMaterial,
  SignActorAssertionOptions,
  SignDelegationOptions,
  ValidateDelegationChainOptions,
  VerifyActorAssertionOptions,
} from "./identity-context.js";

export interface RegistrationFactsValidationOptions {
  readonly expectedManifestDigest: string;
  readonly expectedWorkloadId: string;
  readonly registrationFactsDigest: string;
  readonly executable?: boolean;
}

const registrationFactsAjv = new Ajv2020({
  allErrors: true,
  ownProperties: true,
  strict: true,
  strictRequired: false,
  validateFormats: true,
});
const addRegistrationFactsFormats = addFormatsModule.default;
addRegistrationFactsFormats(registrationFactsAjv);
for (const keyword of ["x-revision-max", "x-contract-version", "x-source-id"]) {
  registrationFactsAjv.addKeyword({ keyword, schemaType: "string", code: () => undefined });
}
for (const keyword of ["x-generation-profile", "x-machine-identity"]) {
  registrationFactsAjv.addKeyword({ keyword, schemaType: "object", code: () => undefined });
}
const validateRegistrationFactsSchema: ValidateFunction = registrationFactsAjv.compile(
  registrationFactsSchema,
);
const SHA256_DIGEST = /^(?!.*[\r\n])sha256:[0-9a-f]{64}$/;
const ID = /^(?!.*[\r\n])[a-z][a-z0-9_-]{0,127}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validateRegistrationFactsShape(value: unknown): RegistrationFacts {
  const parsed = value instanceof Uint8Array ? parseJson(value) : value;
  if (!isRecord(parsed)) {
    throw invalidRequest("RegistrationFacts must be an object");
  }
  if (!validateRegistrationFactsSchema(parsed)) {
    const location = validateRegistrationFactsSchema.errors?.[0]?.instancePath || "<root>";
    throw invalidRequest(`RegistrationFacts validation failed at ${location}`);
  }
  return parsed as RegistrationFacts;
}

function registrationFactsDigestFromCanonical(canonical: Uint8Array): string {
  const domain = utf8ToBytes(generatedCatalog.registration_facts_digest_domain);
  const input = new Uint8Array(domain.length + 1 + canonical.length);
  input.set(domain);
  input[domain.length] = 0;
  input.set(canonical, domain.length + 1);
  return `sha256:${bytesToHex(sha256(input))}`;
}

export function registrationFactsDigest(value: unknown): string {
  const facts = validateRegistrationFactsShape(value);
  return registrationFactsDigestFromCanonical(canonicalize(facts));
}

export function validateRegistrationFacts(
  value: unknown,
  options: RegistrationFactsValidationOptions,
): RegistrationFacts {
  const facts = validateRegistrationFactsShape(value);
  if (!isRecord(options)) {
    throw invalidRequest("RegistrationFacts validation options must be an object");
  }
  if (
    typeof options.expectedManifestDigest !== "string" ||
    typeof options.expectedWorkloadId !== "string" ||
    typeof options.registrationFactsDigest !== "string" ||
    (Object.hasOwn(options, "executable") && typeof options.executable !== "boolean")
  ) {
    throw invalidRequest("RegistrationFacts bindings must be strings and executable boolean");
  }
  if (!SHA256_DIGEST.test(options.expectedManifestDigest)) {
    throw invalidRequest("expectedManifestDigest is not a canonical SHA-256 digest");
  }
  if (!SHA256_DIGEST.test(options.registrationFactsDigest)) {
    throw invalidRequest("registrationFactsDigest is not a canonical SHA-256 digest");
  }
  if (!ID.test(options.expectedWorkloadId)) {
    throw invalidRequest("expectedWorkloadId is not a canonical id");
  }
  if (registrationFactsDigestFromCanonical(canonicalize(facts)) !== options.registrationFactsDigest) {
    throw new ContractError("integrity_error", "registration_facts_digest does not match RegistrationFacts");
  }
  if (
    facts.manifest.manifest_digest !== options.expectedManifestDigest ||
    facts.workload.workload_id !== options.expectedWorkloadId
  ) {
    throw new ContractError("integrity_error", "RegistrationFacts manifest or workload binding mismatch");
  }
  if (
    options.executable === true &&
    (facts.manifest.state !== "ACTIVE" || facts.workload.state !== "ACTIVE")
  ) {
    throw new ContractError("forbidden", "RegistrationFacts manifest and workload must both be ACTIVE");
  }
  return facts;
}

export { ContractError } from "./errors.js";
export {
  HTTP_EVENT_OPERATIONS,
  UsageLedger,
  applyCloudEvent,
  auditRecordDigest,
  checkWireCompatibility,
  cloudEventDigest,
  executeHttpEventOperation,
  httpRequestDigest,
  issueCursor,
  usageDimensionsDigest,
  usageRecordDigest,
  validateAuditRecord,
  validateIdempotencyKey,
  validateUsageRecord,
  validateCloudEvent,
  verifyCursor,
} from "./http-events.js";
export { canonicalize } from "./json.js";
export { parseJson } from "./raw.js";
export {
  signWorkloadRegistrationDescriptor,
  verifyWorkloadRegistrationDescriptor,
} from "./jws.js";
export type {
  PrivateKeyJwk,
  PublicKeyJwk,
  SignWorkloadRegistrationOptions,
  VerifyWorkloadRegistrationOptions,
  WorkloadRegistrationTrustView,
  WorkloadRegistrationVerification,
} from "./jws.js";
export {
  checkCompatibility,
  descriptorDigest,
  mapError,
  validateCompactShape,
  validateDescriptor,
} from "./semantics.js";
export type {
  CompatibilityInput,
  CompatibilityResult,
  DescriptorDigestOptions,
  DescriptorValidationOptions,
  MapErrorInput,
  MapErrorResult,
} from "./semantics.js";
export {
  checkManifestSubmission,
  deriveApprovalRequest,
  effectiveActionDigest,
  eventSchemaDigest,
  manifestDigest,
  parseUrn,
  requiredEffectiveCategory,
  validateEffectiveAction,
  validateEventType,
  validateFieldProjection,
  validateManifest,
  validateManifestSet,
  validateNamespaceOwnership,
  validateUrn,
} from "./manifest.js";
export type {
  ActionCategory,
  ApprovalRequestDerivation,
  ApprovalRequestDerivationInput,
  EffectiveActionValidation,
  EffectiveActionValidationOptions,
  ManifestSetValidation,
  ManifestSubmission,
  ManifestSubmissionStatus,
  ManifestValidation,
  ManifestValidationOptions,
  NamespaceOwnershipValidation,
  NamespaceScope,
  OwnershipKind,
  ParsedNamespace,
  ParsedUrn,
  UrnKind,
} from "./manifest.js";
export type * from "./_generated/index.js";
export {
  SNAPSHOT_OPERATIONS,
  applyRevocationPage,
  attestationRequestDigest,
  bootstrapRequestDigest,
  componentDigests,
  executeSnapshotOperation,
  loadSnapshot,
  matchOrgUnit,
  parseSnapshotTime,
  registrationCoverageDigest,
  snapshotContentDigest,
  snapshotDomains,
  trustRootDigest,
  validateBootstrapPin,
  validateIdentitySnapshot,
  validatePolicyAttestation,
  validateRegistrationSnapshot,
  validateRevocation,
  validateSnapshotHead,
  validateTrustBundle,
  verifyCompactJws,
  verifyRootRotation,
} from "./snapshot.js";
export type { SnapshotLoad, SnapshotMaterial } from "./snapshot.js";
export {
  FENCE_APPROVAL_OPERATIONS,
  executeFenceApprovalOperation,
} from "./fence-approval.js";
export type { FenceApprovalMaterial } from "./fence-approval.js";
export { DECISION_INPUT_SCHEMA, evaluateLocalPepDecision, validateLocalPepBundleBindings } from "./local-pep.js";
export type {
  LocalPepDecision,
  LocalPepDecisionInput,
  LocalPepDecisionResult,
} from "./local-pep.js";
