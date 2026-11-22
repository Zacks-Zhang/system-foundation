export { ContractError } from "./errors.js";
export { canonicalize } from "./json.js";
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
export type {
  ErrorCode,
  Feature,
  ProblemDetails,
  WorkloadRegistrationDescriptor,
  WorkloadRegistrationDescriptorPreimage,
} from "./_generated/index.js";
