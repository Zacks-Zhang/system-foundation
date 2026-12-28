import { createHash, createPublicKey } from "node:crypto";
import { canonicalize, validateBootstrapPin } from "@foundation/sdk-core";

import { contractError, isRecord } from "../runtime/errors.js";

export const PIN_FIELDS = ["trust_domain", "root_id", "min_root_revision", "root_digest", "public_key_jwk", "public_key_thumbprint"] as const;
type PinField = (typeof PIN_FIELDS)[number];

const ID = /^[a-z][a-z0-9_-]{0,127}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const BASE64URL32 = /^[A-Za-z0-9_-]{43}$/;
const MAX_REVISION = (1n << 64n) - 1n;

export interface Ed25519PublicJwk extends Readonly<Record<string, string>> {
  readonly kty: "OKP";
  readonly crv: "Ed25519";
  readonly x: string;
}

function decodePublicKey(jwk: unknown): Ed25519PublicJwk {
  if (!isRecord(jwk) || Object.keys(jwk).length !== 3 || !("kty" in jwk) || !("crv" in jwk) || !("x" in jwk)) {
    throw contractError("invalid_request", "public_key_jwk must contain exactly kty, crv and x");
  }
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519") throw contractError("invalid_request", "public_key_jwk must be an Ed25519 OKP key");
  const encoded = jwk.x;
  if (typeof encoded !== "string" || !BASE64URL32.test(encoded)) {
    throw contractError("invalid_request", "public_key_jwk.x must be canonical unpadded base64url for 32 bytes");
  }
  const raw = Buffer.from(encoded, "base64url");
  if (raw.length !== 32 || raw.toString("base64url") !== encoded) {
    throw contractError("invalid_request", "public_key_jwk.x is not canonical base64url for 32 bytes");
  }
  try {
    createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: encoded }, format: "jwk" });
  } catch {
    throw contractError("invalid_request", "public_key_jwk.x is not an Ed25519 public key");
  }
  return Object.freeze({ kty: "OKP", crv: "Ed25519", x: encoded });
}

/** RFC 7638 thumbprint over the closed Ed25519 public JWK. */
export function publicKeyThumbprint(publicKeyJwk: unknown): string {
  const jwk = decodePublicKey(publicKeyJwk);
  const canonical = canonicalize({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
  return createHash("sha256").update(canonical).digest("base64url");
}

export interface BootstrapTrustPinInit {
  trustDomain: string; rootId: string; minRootRevision: string; rootDigest: string; publicKeyJwk: unknown; publicKeyThumbprint: string;
}

export class BootstrapTrustPin {
  readonly trustDomain: string;
  readonly rootId: string;
  readonly minRootRevision: string;
  readonly rootDigest: string;
  readonly publicKeyJwk: Ed25519PublicJwk;
  readonly publicKeyThumbprint: string;

  constructor(init: BootstrapTrustPinInit) {
    if (typeof init.trustDomain !== "string" || !ID.test(init.trustDomain)) throw contractError("invalid_request", "trust_domain must be a canonical id");
    if (typeof init.rootId !== "string" || !ID.test(init.rootId)) throw contractError("invalid_request", "root_id must be a canonical id");
    if (typeof init.minRootRevision !== "string" || !/^(?:0|[1-9][0-9]{0,19})$/.test(init.minRootRevision) || BigInt(init.minRootRevision) > MAX_REVISION) {
      throw contractError("invalid_request", "min_root_revision must be a canonical unsigned 64-bit decimal string");
    }
    if (typeof init.rootDigest !== "string" || !DIGEST.test(init.rootDigest)) throw contractError("invalid_request", "root_digest must be a canonical sha256 digest");
    const jwk = decodePublicKey(init.publicKeyJwk);
    if (typeof init.publicKeyThumbprint !== "string" || !BASE64URL32.test(init.publicKeyThumbprint)) throw contractError("invalid_request", "public_key_thumbprint must be a canonical padded-free base64url digest");
    if (publicKeyThumbprint(jwk) !== init.publicKeyThumbprint) throw contractError("integrity_error", "public_key_thumbprint does not match public_key_jwk");
    this.trustDomain = init.trustDomain; this.rootId = init.rootId; this.minRootRevision = init.minRootRevision; this.rootDigest = init.rootDigest;
    this.publicKeyJwk = jwk; this.publicKeyThumbprint = init.publicKeyThumbprint;
    Object.freeze(this);
  }

  static fromMapping(value: unknown): BootstrapTrustPin {
    if (!isRecord(value)) throw contractError("invalid_request", "BootstrapTrustPin must be supplied as a mapping");
    const keys = Object.keys(value);
    if (keys.length !== PIN_FIELDS.length || PIN_FIELDS.some((field) => !(field in value))) {
      const missing = PIN_FIELDS.filter((field) => !(field in value));
      const extra = keys.filter((field) => !(PIN_FIELDS as readonly string[]).includes(field));
      throw contractError("invalid_request", `BootstrapTrustPin must contain exactly the six self-contained fields (missing=${JSON.stringify(missing)}, extra=${JSON.stringify(extra)})`);
    }
    return new BootstrapTrustPin({
      trustDomain: value.trust_domain as string,
      rootId: value.root_id as string,
      minRootRevision: value.min_root_revision as string,
      rootDigest: value.root_digest as string,
      publicKeyJwk: value.public_key_jwk,
      publicKeyThumbprint: value.public_key_thumbprint as string,
    });
  }

  toWireObject(): { trust_domain: string; root_id: string; min_root_revision: string; root_digest: string; public_key_jwk: Record<string, string>; public_key_thumbprint: string } {
    return {
      trust_domain: this.trustDomain,
      root_id: this.rootId,
      min_root_revision: this.minRootRevision,
      root_digest: this.rootDigest,
      public_key_jwk: { kty: "OKP", crv: "Ed25519", x: this.publicKeyJwk.x },
      public_key_thumbprint: this.publicKeyThumbprint,
    } as { trust_domain: string; root_id: string; min_root_revision: string; root_digest: string; public_key_jwk: Record<string, string>; public_key_thumbprint: string };
  }
}

/** Reuse the read-only @foundation/sdk-core snapshot verifier for the online TrustBundle path. */
export function verifyBootstrapPin(pin: BootstrapTrustPin, options: { trustBundle: unknown; effectiveNow: Date }): ReturnType<typeof validateBootstrapPin> {
  if (!(pin instanceof BootstrapTrustPin)) throw contractError("invalid_request", "pin must be BootstrapTrustPin");
  return validateBootstrapPin(pin.toWireObject(), { trustBundle: options.trustBundle, effectiveNow: options.effectiveNow });
}
