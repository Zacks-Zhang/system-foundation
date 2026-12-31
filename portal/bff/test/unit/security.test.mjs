import assert from "node:assert/strict";
import test from "node:test";

import {
  HttpError,
  clearLoginCookie,
  clearSessionCookie,
  cookieHandle,
  domainDigestText,
  evaluateOrigin,
  generateRequestId,
  generateTraceparent,
  headerValue,
  headerValues,
  isJsonContentType,
  loginCookie,
  parseCookieHeader,
  readLimitedBody,
  resolveRequestId,
  serializeCookie,
  sessionCookie,
  timingSafeEqualStrings,
  validateRequestId,
  validateReturnTo,
} from "../../dist/security.js";

const ORIGIN = "http://127.0.0.1:3000";

test("session and login cookies enforce __Host- attributes without Domain", () => {
  const handle = "A".repeat(43);
  const session = sessionCookie(handle, 3600);
  assert.equal(
    session,
    "__Host-portal_session=" + handle + "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600",
  );
  assert.ok(!/Domain=/i.test(session));
  const login = loginCookie(handle, 300);
  assert.ok(login.startsWith("__Host-portal_login=" + handle + ";"));
  assert.match(login, /; Secure; HttpOnly; SameSite=Lax; Max-Age=300$/);
  assert.equal(clearSessionCookie(), "__Host-portal_session=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0");
  assert.equal(clearLoginCookie(), "__Host-portal_login=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0");
  assert.throws(() => sessionCookie("short", 60));
  assert.throws(() => serializeCookie("x", "bad\r\nvalue"));
});

test("cookie parsing rejects duplicates and malformed handles", () => {
  const cookies = parseCookieHeader("__Host-portal_session=" + "B".repeat(43) + "; other=1");
  assert.equal(cookieHandle(cookies, "__Host-portal_session"), "B".repeat(43));
  assert.equal(cookieHandle(cookies, "__Host-portal_login"), null);
  const duplicate = parseCookieHeader("__Host-portal_session=" + "B".repeat(43) + "; __Host-portal_session=" + "C".repeat(43));
  assert.throws(() => cookieHandle(duplicate, "__Host-portal_session"), (error) => error instanceof HttpError && error.status === 400);
  const invalid = parseCookieHeader("__Host-portal_session=short");
  assert.throws(() => cookieHandle(invalid, "__Host-portal_session"), (error) => error instanceof HttpError && error.status === 400);
  assert.throws(() => parseCookieHeader("a=b\x00c"), (error) => error instanceof HttpError && error.status === 400);
});

test("return_to is restricted to same-origin relative paths", () => {
  assert.equal(validateReturnTo(undefined), "/");
  assert.equal(validateReturnTo("/dashboard?tab=1#x"), "/dashboard?tab=1#x");
  for (const bad of ["//evil.example", "https://evil.example", "/\\evil", "/bad\npath", "relative", ""]) {
    assert.throws(() => validateReturnTo(bad), (error) => error instanceof HttpError && error.status === 400, String(bad));
  }
});

test("Origin/Referer checks reject cross-origin, null and missing headers", () => {
  assert.equal(evaluateOrigin(["origin", ORIGIN], ORIGIN).ok, true);
  assert.equal(evaluateOrigin(["referer", `${ORIGIN}/page`], ORIGIN).ok, true);
  for (const headers of [
    [],
    ["origin", "null"],
    ["origin", "http://evil.example"],
    ["origin", "not-a-url"],
    ["origin", ORIGIN, "origin", ORIGIN],
    ["referer", "http://evil.example/page"],
    ["referer", "not-a-url"],
    ["origin", "http://127.0.0.1:3999"],
    ["referer", "http://127.0.0.1:3999/page"],
  ]) {
    assert.equal(evaluateOrigin(headers, ORIGIN).ok, false, JSON.stringify(headers));
  }
});

test("SameSite-only write defence fails without a synchronizer token or origin", () => {
  // A valid session cookie alone never satisfies Origin/CSRF checks.
  assert.equal(evaluateOrigin([], ORIGIN).ok, false);
  assert.equal(timingSafeEqualStrings("", "csrf-token-value"), false);
  assert.equal(timingSafeEqualStrings("csrf-token-value", "csrf-token-value"), true);
  assert.equal(timingSafeEqualStrings("csrf-token-value", "csrf-token-valuX"), false);
});

test("request ids, traceparent and JSON content-type validation", () => {
  assert.equal(validateRequestId("0123456789abcdef0123456789abcdef"), "0123456789abcdef0123456789abcdef");
  assert.equal(validateRequestId("req_abc-123"), "req_abc-123");
  assert.equal(validateRequestId("bad id"), null);
  assert.equal(validateRequestId("x".repeat(129)), null);
  assert.equal(resolveRequestId([]).startsWith("req_"), true);
  assert.equal(resolveRequestId(["x-request-id", "req_abc"]), "req_abc");
  assert.throws(() => resolveRequestId(["x-request-id", "bad id"]), (error) => error instanceof HttpError && error.status === 400);
  assert.throws(() => resolveRequestId(["x-request-id", "req_a", "x-request-id", "req_b"]), (error) => error instanceof HttpError && error.status === 400);
  for (let i = 0; i < 8; i += 1) {
    assert.match(generateTraceparent(), /^00-(?!0{32})[0-9a-f]{32}-(?!0{16})[0-9a-f]{16}-01$/);
  }
  assert.match(generateRequestId(), /^[a-z][a-z0-9_-]{0,127}$/);
  assert.equal(isJsonContentType("application/json"), true);
  assert.equal(isJsonContentType("application/json; charset=utf-8"), true);
  assert.equal(isJsonContentType("text/plain"), false);
  assert.equal(isJsonContentType("application/x-www-form-urlencoded"), false);
  assert.equal(isJsonContentType(undefined), false);
});

test("header accessors reject duplicates and readLimitedBody enforces byte limits", async () => {
  assert.deepEqual(headerValues(["X-Test", "a", "x-test", "b"], "x-test"), ["a", "b"]);
  assert.equal(headerValue(["x-a", "1"], "x-a"), "1");
  assert.throws(() => headerValue(["x-a", "1", "x-a", "2"], "x-a"), (error) => error instanceof HttpError && error.status === 400);
  async function* chunks() {
    yield Buffer.from("abc");
    yield Buffer.from("def");
  }
  assert.equal(Buffer.from(await readLimitedBody(chunks(), 6)).toString("utf8"), "abcdef");
  await assert.rejects(
    readLimitedBody(chunks(), 5),
    (error) => error instanceof HttpError && error.status === 413 && error.code === "payload_too_large",
  );
  const digest = domainDigestText("omni.foundation.test.v1", "value");
  assert.match(digest, /^sha256:[0-9a-f]{64}$/);
  assert.notEqual(digest, domainDigestText("omni.foundation.test.v2", "value"));
});
