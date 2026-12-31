import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

import { canonicalize, parseJson } from "@foundation/sdk-core";

export const PORTAL_SESSION_COOKIE = "__Host-portal_session";
export const PORTAL_LOGIN_COOKIE = "__Host-portal_login";
export const LOGIN_STATE_DOMAIN = "omni.foundation.portal-login-state.v1";
export const LOGIN_HANDLE_DOMAIN = "omni.foundation.portal-login-handle.v1";
export const LOGIN_NONCE_DOMAIN = "omni.foundation.portal-login-nonce.v1";
export const SESSION_HANDLE_DOMAIN = "omni.foundation.portal-session-handle.v1";
export const OPERATION_DIGEST_DOMAIN = "omni.foundation.portal-operation.v1";
export const PAYLOAD_DIGEST_DOMAIN = "omni.foundation.portal-payload.v1";

const BASE64URL_43 = /^[A-Za-z0-9_-]{43}$/;
const REQUEST_ID = /^(?:[0-9a-f]{32}|[a-z][a-z0-9_-]{0,127})$/;
const CONTROL = /[\x00-\x1f\x7f]/;
const MAX_REQUEST_ID = 128;

export class HttpError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message = code) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.code = code;
  }
}

export function isHttpError(error: unknown): error is HttpError {
  return error instanceof HttpError;
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

export function sha256Hex(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function sha256DigestOf(bytes: Uint8Array | string): string {
  return `sha256:${sha256Hex(bytes)}`;
}

export function domainDigest(domain: string, value: string | Uint8Array): string {
  const bytes = typeof value === "string" ? Buffer.from(value, "utf8") : Buffer.from(value);
  const input = Buffer.concat([Buffer.from(domain, "utf8"), Buffer.from([0]), bytes]);
  return `sha256:${createHash("sha256").update(input).digest("hex")}`;
}

export function domainDigestJson(domain: string, value: unknown): string {
  return domainDigest(domain, canonicalize(value));
}

export function domainDigestText(domain: string, text: string): string {
  return domainDigest(domain, Buffer.from(text, "utf8"));
}

export function utcMs(value: Date): string {
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) {
    throw new Error("utcMs requires a finite Date");
  }
  return value.toISOString();
}

export function parseStrictJson(bytes: Uint8Array | string): unknown {
  return parseJson(typeof bytes === "string" ? Buffer.from(bytes, "utf8") : bytes);
}

export function base64UrlDecodeStrict(value: unknown, label: string): Uint8Array {
  if (typeof value !== "string" || value.length === 0 || value.length % 4 === 1 || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new HttpError(400, "invalid_request", `${label} is not canonical base64url`);
  }
  const decoded = Buffer.from(value, "base64url");
  if (decoded.toString("base64url") !== value) {
    throw new HttpError(400, "invalid_request", `${label} is not canonical base64url`);
  }
  return new Uint8Array(decoded);
}

export function timingSafeEqualStrings(left: string, right: string): boolean {
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export interface CookieAttributes {
  maxAge?: number;
  path?: string;
  sameSite?: "Lax" | "Strict";
}

export function serializeCookie(name: string, value: string, attributes: CookieAttributes = {}): string {
  if (CONTROL.test(name) || CONTROL.test(value)) {
    throw new Error("cookie values must be control-free");
  }
  const parts = [`${name}=${value}`, `Path=${attributes.path ?? "/"}`, "Secure", "HttpOnly", `SameSite=${attributes.sameSite ?? "Lax"}`];
  if (attributes.maxAge !== undefined) parts.push(`Max-Age=${Math.max(0, Math.floor(attributes.maxAge))}`);
  return parts.join("; ");
}

export function sessionCookie(handle: string, maxAgeSeconds: number): string {
  if (!BASE64URL_43.test(handle)) throw new Error("session handle is not canonical");
  return serializeCookie(PORTAL_SESSION_COOKIE, handle, { maxAge: maxAgeSeconds });
}

export function loginCookie(handle: string, maxAgeSeconds: number): string {
  if (!BASE64URL_43.test(handle)) throw new Error("login handle is not canonical");
  return serializeCookie(PORTAL_LOGIN_COOKIE, handle, { maxAge: maxAgeSeconds });
}

export function clearSessionCookie(): string {
  return serializeCookie(PORTAL_SESSION_COOKIE, "", { maxAge: 0 });
}

export function clearLoginCookie(): string {
  return serializeCookie(PORTAL_LOGIN_COOKIE, "", { maxAge: 0 });
}

export function parseCookieHeader(header: string | undefined): Map<string, string[]> {
  const result = new Map<string, string[]>();
  if (header === undefined) return result;
  if (typeof header !== "string" || header.length > 8192 || CONTROL.test(header)) {
    throw new HttpError(400, "invalid_request", "malformed Cookie header");
  }
  for (const piece of header.split(";")) {
    const trimmed = piece.trim();
    if (trimmed.length === 0) continue;
    const equals = trimmed.indexOf("=");
    if (equals <= 0) continue;
    const name = trimmed.slice(0, equals).trim();
    const value = trimmed.slice(equals + 1).trim();
    const values = result.get(name) ?? [];
    values.push(value);
    result.set(name, values);
  }
  return result;
}

export function cookieHandle(cookies: Map<string, string[]>, name: string): string | null {
  const values = cookies.get(name);
  if (values === undefined) return null;
  if (values.length !== 1 || !BASE64URL_43.test(values[0]!)) {
    throw new HttpError(400, "invalid_request", "duplicate or malformed cookie");
  }
  return values[0]!;
}

export function validateReturnTo(value: unknown): string {
  if (value === null || value === undefined) return "/";
  if (typeof value !== "string") throw new HttpError(400, "invalid_request", "return_to must be a string");
  if (value.length === 0 || value.length > 2048) throw new HttpError(400, "invalid_request", "return_to is out of bounds");
  if (!value.startsWith("/") || value.startsWith("//")) {
    throw new HttpError(400, "invalid_request", "return_to must be a same-origin relative path");
  }
  if (CONTROL.test(value) || value.includes("\\")) {
    throw new HttpError(400, "invalid_request", "return_to contains forbidden characters");
  }
  return value;
}

export function isJsonContentType(header: string | string[] | undefined): boolean {
  const raw = Array.isArray(header) ? header[0] : header;
  if (typeof raw !== "string") return false;
  const mediaType = raw.split(";", 1)[0]!.trim().toLowerCase();
  return mediaType === "application/json";
}

export function headerValues(rawHeaders: string[], name: string): string[] {
  const wanted = name.toLowerCase();
  const values: string[] = [];
  for (let index = 0; index < rawHeaders.length; index += 2) {
    if ((rawHeaders[index] ?? "").toLowerCase() === wanted) values.push(rawHeaders[index + 1] ?? "");
  }
  return values;
}

export function headerValue(rawHeaders: string[], name: string): string | undefined {
  const values = headerValues(rawHeaders, name);
  if (values.length === 0) return undefined;
  if (values.length > 1) throw new HttpError(400, "invalid_request", `duplicate ${name} header`);
  return values[0];
}

export function normalizeOrigin(value: string): string {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new HttpError(500, "internal", "configured Portal origin is invalid");
  }
  return parsed.origin;
}

export function evaluateOrigin(
  rawHeaders: string[],
  expectedOrigin: string,
): { ok: true } | { ok: false; reason: string } {
  const origins = headerValues(rawHeaders, "origin");
  if (origins.length > 1) return { ok: false, reason: "duplicate_origin" };
  if (origins.length === 1) {
    const value = origins[0]!;
    if (value === "null" || value.length === 0) return { ok: false, reason: "null_origin" };
    try {
      const parsed = new URL(value);
      if (parsed.origin !== expectedOrigin) return { ok: false, reason: "cross_origin" };
      return { ok: true };
    } catch {
      return { ok: false, reason: "malformed_origin" };
    }
  }
  const referers = headerValues(rawHeaders, "referer");
  if (referers.length !== 1) return { ok: false, reason: "origin_and_referer_missing" };
  try {
    const parsed = new URL(referers[0]!);
    if (parsed.origin !== expectedOrigin) return { ok: false, reason: "cross_origin_referer" };
    return { ok: true };
  } catch {
    return { ok: false, reason: "malformed_referer" };
  }
}

export function validateRequestId(value: unknown): string | null {
  if (typeof value !== "string") return null;
  if (value.length === 0 || value.length > MAX_REQUEST_ID || CONTROL.test(value)) return null;
  return REQUEST_ID.test(value) ? value : null;
}

export function resolveRequestId(rawHeaders: string[]): string {
  const values = headerValues(rawHeaders, "x-request-id");
  if (values.length === 0) return generateRequestId();
  if (values.length > 1) throw new HttpError(400, "invalid_request", "duplicate X-Request-Id header");
  const validated = validateRequestId(values[0]);
  if (validated === null) throw new HttpError(400, "invalid_request", "X-Request-Id is not canonical");
  return validated;
}

export function generateRequestId(): string {
  return `req_${randomBytes(16).toString("hex")}`;
}

export function generateTraceparent(): string {
  let traceId = "0".repeat(32);
  while (/^0+$/.test(traceId)) traceId = randomBytes(16).toString("hex");
  let spanId = "0".repeat(16);
  while (/^0+$/.test(spanId)) spanId = randomBytes(8).toString("hex");
  return `00-${traceId}-${spanId}-01`;
}

export function logEvent(fields: Record<string, unknown>): void {
  const safe: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(fields)) {
    if (value === undefined) continue;
    safe[key] = value;
  }
  process.stdout.write(`${JSON.stringify(safe)}\n`);
}

export async function readLimitedBody(
  stream: AsyncIterable<Uint8Array | string>,
  maxBytes: number,
): Promise<Uint8Array> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of stream) {
    const buffer = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk);
    total += buffer.length;
    if (total > maxBytes) throw new HttpError(413, "payload_too_large", "request body exceeds limit");
    chunks.push(buffer);
  }
  return new Uint8Array(Buffer.concat(chunks));
}
