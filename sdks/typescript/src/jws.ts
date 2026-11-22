import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex } from "@noble/hashes/utils.js";

import { generatedCatalog } from "./_generated/index.js";
import type {
  WorkloadRegistrationDescriptor,
  WorkloadRegistrationDescriptorPreimage,
} from "./_generated/index.js";
import { ContractError, invalidRequest } from "./errors.js";
import { canonicalize } from "./json.js";
import { parseJson } from "./raw.js";
import {
  descriptorDigestFromPayload,
  projectDescriptorPreimage,
  validateCompactShape,
  validateDescriptor,
} from "./semantics.js";

const ID = /^[a-z][a-z0-9_-]{0,127}$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const ASCII = /^[\x00-\x7F]*$/;
const REQUIRED_HEADER = ["alg", "kid", "typ", "contract_version", "digest_domain"] as const;
const ALLOWED_HEADER = new Set([...REQUIRED_HEADER, "b64", "crit"]);
const PUBLIC_JWK_FIELDS = ["crv", "kty", "x"];
const PRIVATE_JWK_FIELDS = [...PUBLIC_JWK_FIELDS, "d"];
const MAX_COMPACT_LENGTH = 16384;
const encoder = new TextEncoder();

export interface PublicKeyJwk {
  readonly kty: "OKP";
  readonly crv: "Ed25519";
  readonly x: string;
}

export interface PrivateKeyJwk extends PublicKeyJwk {
  readonly d: string;
}

export interface WorkloadRegistrationTrustView {
  getWorkloadRegistrationKey(
    kid: string,
    context: { readonly issuer: string; readonly effectiveNow: Date },
  ): PublicKeyJwk;
}

export interface SignWorkloadRegistrationOptions {
  readonly privateKeyJwk: PrivateKeyJwk;
  readonly kid: string;
  readonly typ: string;
}

export interface VerifyWorkloadRegistrationOptions {
  readonly trustView: WorkloadRegistrationTrustView;
  readonly issuer: string;
  readonly effectiveNow: Date;
}

export interface WorkloadRegistrationVerification {
  readonly descriptor: WorkloadRegistrationDescriptor;
  readonly payload: Uint8Array;
  readonly descriptorDigest: string;
  readonly verifiedKids: readonly string[];
}

interface ProtectedHeader {
  readonly alg: "EdDSA";
  readonly kid: string;
  readonly typ: string;
  readonly contract_version: "1.0";
  readonly digest_domain: string;
  readonly b64?: true;
  readonly crit?: readonly ["b64"];
}

interface DecodedSignature {
  readonly signingInput: Uint8Array;
  readonly payload: Uint8Array;
  readonly signature: Uint8Array;
  readonly header: ProtectedHeader;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertExactKeys(value: Record<string, unknown>, expected: readonly string[], label: string): void {
  const actual = Object.keys(value);
  if (
    actual.length !== expected.length ||
    expected.some((key) => !Object.hasOwn(value, key)) ||
    actual.some((key) => !expected.includes(key))
  ) {
    throw invalidRequest(`${label} has missing or unknown members`);
  }
}

function decodeBase64url(segment: string, label: string): Uint8Array {
  if (!BASE64URL.test(segment) || segment.length % 4 === 1) {
    throw invalidRequest(`${label} is not canonical base64url`);
  }
  const decoded = Buffer.from(segment, "base64url");
  if (decoded.toString("base64url") !== segment) {
    throw invalidRequest(`${label} is not canonical base64url`);
  }
  return decoded;
}

function encodeBase64url(value: Uint8Array): string {
  return Buffer.from(value).toString("base64url");
}

function assertKid(value: unknown): asserts value is string {
  if (typeof value !== "string" || ID.exec(value)?.[0] !== value) {
    throw invalidRequest("kid is not a canonical id");
  }
}

function assertTyp(value: unknown): asserts value is string {
  if (typeof value !== "string" || value.length === 0) {
    throw invalidRequest("typ must be a non-empty string");
  }
}

function protectedHeader(segment: string): ProtectedHeader {
  const parsed = parseJson(decodeBase64url(segment, "protected header"));
  if (!isRecord(parsed)) throw invalidRequest("protected header must be an object");
  if (Object.keys(parsed).some((key) => !ALLOWED_HEADER.has(key))) {
    throw invalidRequest("protected header contains a forbidden or unknown member");
  }
  for (const key of REQUIRED_HEADER) {
    if (!Object.hasOwn(parsed, key)) throw invalidRequest(`protected header is missing ${key}`);
  }
  if (parsed.alg !== "EdDSA") throw invalidRequest("only EdDSA is allowed");
  assertKid(parsed.kid);
  assertTyp(parsed.typ);
  if (
    parsed.contract_version !== generatedCatalog.contract_version ||
    parsed.digest_domain !== generatedCatalog.workload_digest_domain
  ) {
    throw invalidRequest("protected header contract or digest domain mismatch");
  }
  if (Object.hasOwn(parsed, "crit") || Object.hasOwn(parsed, "b64")) {
    if (
      !Array.isArray(parsed.crit) ||
      parsed.crit.length !== 1 ||
      parsed.crit[0] !== "b64" ||
      parsed.b64 !== true
    ) {
      throw invalidRequest("only registered crit=[b64] with b64=true is understood");
    }
  }
  return parsed as unknown as ProtectedHeader;
}

function decodeCompact(value: unknown): DecodedSignature {
  if (typeof value !== "string" || value.length > MAX_COMPACT_LENGTH) {
    throw invalidRequest("signature must be an ASCII Compact JWS within the schema size limit");
  }
  validateCompactShape(value);
  const parts = value.split(".");
  const headerSegment = parts[0];
  const payloadSegment = parts[1];
  const signatureSegment = parts[2];
  if (headerSegment === undefined || payloadSegment === undefined || signatureSegment === undefined) {
    throw invalidRequest("signature must be a non-detached three-segment Compact JWS");
  }
  const header = protectedHeader(headerSegment);
  const payload = decodeBase64url(payloadSegment, "payload");
  const signature = decodeBase64url(signatureSegment, "signature");
  if (signature.length !== 64) {
    throw invalidRequest("Ed25519 Compact JWS signature must contain 64 bytes");
  }
  return {
    signingInput: encoder.encode(`${headerSegment}.${payloadSegment}`),
    payload,
    signature,
    header,
  };
}

function publicKeyBytes(value: unknown): Uint8Array {
  if (!isRecord(value)) throw invalidRequest("trust key must be a closed public OKP JWK");
  assertExactKeys(value, PUBLIC_JWK_FIELDS, "public JWK");
  if (value.kty !== "OKP" || value.crv !== "Ed25519" || typeof value.x !== "string") {
    throw invalidRequest("trust key must be an Ed25519 OKP key");
  }
  const key = decodeBase64url(value.x, "public JWK x");
  if (key.length !== 32) throw invalidRequest("Ed25519 public key must contain 32 bytes");
  return key;
}

function privateKeyBytes(value: unknown): Uint8Array {
  if (!isRecord(value)) throw invalidRequest("signing key must be a closed private OKP JWK");
  assertExactKeys(value, PRIVATE_JWK_FIELDS, "private JWK");
  const publicKey = publicKeyBytes({
    crv: value.crv,
    kty: value.kty,
    x: value.x,
  });
  if (typeof value.d !== "string") throw invalidRequest("private JWK d must be a string");
  const secret = decodeBase64url(value.d, "private JWK d");
  if (secret.length !== 32) throw invalidRequest("Ed25519 private key must contain 32 bytes");
  let derived: Uint8Array;
  try {
    derived = ed25519.getPublicKey(secret);
  } catch {
    throw invalidRequest("invalid Ed25519 private JWK");
  }
  if (bytesToHex(derived) !== bytesToHex(publicKey)) {
    throw invalidRequest("private JWK public and private members do not match");
  }
  return secret;
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

function bindPayload(payload: Uint8Array, descriptor: WorkloadRegistrationDescriptor): void {
  const parsed = parseJson(payload);
  const preimage = validateDescriptor(parsed);
  if (!equalBytes(canonicalize(preimage), payload)) {
    throw invalidRequest("JWS payload bytes are not the RFC 8785 canonical preimage");
  }
  if (descriptor.descriptor_digest !== descriptorDigestFromPayload(payload)) {
    throw new ContractError(
      "integrity_error",
      "Descriptor digest is not bound to the original payload bytes",
    );
  }
  const full = projectDescriptorPreimage(
    descriptor as unknown as Readonly<Record<string, unknown>>,
  );
  const signed = preimage as unknown as Readonly<Record<string, unknown>>;
  for (const field of Object.keys(full)) {
    if (typeof full[field] !== typeof signed[field] || full[field] !== signed[field]) {
      throw invalidRequest(`full Descriptor field does not match the signed payload: ${field}`);
    }
  }
}

export function signWorkloadRegistrationDescriptor(
  value: unknown,
  options: SignWorkloadRegistrationOptions,
): WorkloadRegistrationDescriptor {
  const preimage = validateDescriptor(value);
  const secret = privateKeyBytes(options.privateKeyJwk);
  assertKid(options.kid);
  assertTyp(options.typ);
  const protectedBytes = canonicalize({
    alg: "EdDSA",
    contract_version: generatedCatalog.contract_version,
    digest_domain: generatedCatalog.workload_digest_domain,
    kid: options.kid,
    typ: options.typ,
  });
  const payload = canonicalize(preimage);
  const signingInput = encoder.encode(
    `${encodeBase64url(protectedBytes)}.${encodeBase64url(payload)}`,
  );
  let signature: Uint8Array;
  try {
    signature = ed25519.sign(signingInput, secret);
  } catch {
    throw invalidRequest("Ed25519 Compact JWS signing failed");
  }
  const compact = `${new TextDecoder().decode(signingInput)}.${encodeBase64url(signature)}`;
  if (!ASCII.test(compact) || compact.length > MAX_COMPACT_LENGTH) {
    throw invalidRequest("signature must be an ASCII Compact JWS within the schema size limit");
  }
  return {
    ...preimage,
    descriptor_digest: descriptorDigestFromPayload(payload),
    signatures: [compact],
  };
}

export function verifyWorkloadRegistrationDescriptor(
  value: unknown,
  options: VerifyWorkloadRegistrationOptions,
): WorkloadRegistrationVerification {
  if (!isRecord(value) || !Array.isArray(value.signatures)) {
    throw invalidRequest("full Descriptor must contain a signatures array");
  }
  if (value.signatures.length < 1 || value.signatures.length > 8) {
    throw invalidRequest("Descriptor must contain between one and eight signatures");
  }
  if (typeof options.issuer !== "string" || options.issuer.length === 0) {
    throw invalidRequest("expected issuer must be a non-empty string");
  }
  if (!(options.effectiveNow instanceof Date) || !Number.isFinite(options.effectiveNow.getTime())) {
    throw invalidRequest("effectiveNow must be a valid Date");
  }

  const decoded: DecodedSignature[] = [];
  const kids = new Set<string>();
  for (const compact of value.signatures) {
    const item = decodeCompact(compact);
    if (kids.has(item.header.kid)) {
      throw invalidRequest("Descriptor signature kid values must be unique");
    }
    kids.add(item.header.kid);
    decoded.push(item);
  }

  const verifiedKids: string[] = [];
  for (const item of decoded) {
    const publicKey = publicKeyBytes(options.trustView.getWorkloadRegistrationKey(item.header.kid, {
      issuer: options.issuer,
      effectiveNow: options.effectiveNow,
    }));
    let verified: boolean;
    try {
      verified = ed25519.verify(item.signature, item.signingInput, publicKey, { zip215: false });
    } catch {
      throw new ContractError("unauthenticated", "Ed25519 Compact JWS verification failed");
    }
    if (!verified) {
      throw new ContractError("integrity_error", "Ed25519 Compact JWS signature mismatch");
    }
    verifiedKids.push(item.header.kid);
  }

  const descriptor = validateDescriptor(value, { full: true });
  const first = decoded[0];
  if (first === undefined) throw invalidRequest("Descriptor requires a signature");
  for (const item of decoded) {
    if (!equalBytes(item.payload, first.payload)) {
      throw invalidRequest("all Descriptor signatures must cover identical payload bytes");
    }
    bindPayload(item.payload, descriptor);
  }
  return {
    descriptor,
    payload: first.payload,
    descriptorDigest: descriptor.descriptor_digest,
    verifiedKids,
  };
}
