// Shared real-component test harness for Portal BFF and View API tests.
// It requires the real PostgreSQL/Keycloak stack started by portal/bff/scripts/ci.sh;
// missing components fail closed instead of skipping.
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

import pg from "pg";
import {
  canonicalize,
  effectiveActionDigest,
  manifestDigest,
} from "@foundation/sdk-core";

import {
  loadBffConfig,
  loadViewApiConfig,
  startBffServer,
  startViewApiServer,
} from "../../dist/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(here, "../../../..");
export const FIXTURE_PATH = path.join(here, "foundation_fixture.py");

export function requireRealComponentsEnv(env = process.env) {
  const required = [
    "FOUNDATION_TEST_BOOTSTRAP_HOST",
    "FOUNDATION_TEST_BOOTSTRAP_PORT",
    "FOUNDATION_TEST_CORE_DB_NAME",
    "FOUNDATION_TEST_CORE_APP_PASSWORD_FILE",
    "FOUNDATION_TEST_TRUST_PUBLISHER_PASSWORD_FILE",
    "FOUNDATION_TEST_KEYCLOAK_HTTP_PORT",
    "KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME",
    "KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD",
  ];
  const missing = required.filter((name) => typeof env[name] !== "string" || env[name].length === 0);
  if (missing.length > 0) {
    throw new Error(`real component test environment is incomplete: ${missing.join(", ")}`);
  }
}

export function runFixture(args, env = process.env) {
  requireRealComponentsEnv(env);
  const result = spawnSync(
    "uv",
    ["run", "--project", path.join(REPO_ROOT, "core"), "--frozen", "python", FIXTURE_PATH, ...args],
    { cwd: REPO_ROOT, env, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 },
  );
  if (result.status !== 0) {
    throw new Error(`foundation_fixture ${args[0]} failed: ${(result.stderr ?? "").trim()}`);
  }
  return JSON.parse(result.stdout);
}

export function readSecretFile(filePath) {
  const value = readFileSync(filePath, "utf8").replace(/\r?\n$/, "");
  if (value.length === 0) throw new Error("secret file is empty");
  return value;
}

export function writeProtectedFile(filePath, content) {
  mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  writeFileSync(filePath, content, { encoding: "utf8", mode: 0o600 });
  chmodSync(filePath, 0o600);
}

export async function pickPort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

export function makeStateDir(parent) {
  return mkdtempSync(path.join(parent, "state-"));
}

export function httpRequest({
  port,
  host = "127.0.0.1",
  method = "GET",
  path: requestPath = "/",
  rawHeaders = [],
  body = null,
  timeoutMs = 20_000,
}) {
  return new Promise((resolve, reject) => {
    const pairs = [...rawHeaders];
    let payload = null;
    if (body !== null && body !== undefined) {
      payload = Buffer.isBuffer(body) ? body : Buffer.from(String(body), "utf8");
      const hasLength = pairs.some(([name]) => String(name).toLowerCase() === "content-length");
      if (!hasLength) pairs.push(["content-length", String(payload.length)]);
    }
    const headerObject = headerObjectFrom(pairs);
    const request = http.request(
      {
        host,
        port,
        method,
        path: requestPath,
        ...(Object.keys(headerObject).length > 0 ? { headers: headerObject } : {}),
        agent: false,
      },
      (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
        response.on("end", () => {
          const responseBody = Buffer.concat(chunks);
          const raw = response.rawHeaders;
          const map = headerMap(raw);
          const responseHeaders = {
            raw: map,
            get(name) {
              const values = map.get(String(name).toLowerCase());
              return values === undefined ? null : values[0];
            },
            has(name) {
              return map.has(String(name).toLowerCase());
            },
            entries() {
              return map.entries();
            },
            [Symbol.iterator]() {
              return map.entries();
            },
          };
          resolve({
            status: response.statusCode ?? 0,
            rawHeaders: raw,
            headers: responseHeaders,
            setCookies: setCookieValues(raw),
            body: responseBody,
            text: () => responseBody.toString("utf8"),
            json: () => JSON.parse(responseBody.toString("utf8")),
          });
        });
        response.on("error", reject);
      },
    );
    request.setTimeout(timeoutMs, () => {
      request.destroy(new Error("http request timed out"));
    });
    request.on("error", reject);
    if (payload !== null) request.write(payload);
    request.end();
  });
}

export function headerObjectFrom(pairs) {
  const headerObject = {};
  for (const [name, value] of pairs) {
    const key = String(name);
    const existingKey = Object.keys(headerObject).find((candidate) => candidate.toLowerCase() === key.toLowerCase()) ?? key;
    let nextValue = String(value);
    if (headerObject[existingKey] === undefined) headerObject[existingKey] = nextValue;
    else if (Array.isArray(headerObject[existingKey])) headerObject[existingKey] = [...headerObject[existingKey], nextValue];
    else headerObject[existingKey] = [headerObject[existingKey], nextValue];
  }
  return headerObject;
}

export function headerMap(rawHeaders) {
  const map = new Map();
  for (let index = 0; index < rawHeaders.length; index += 2) {
    const name = rawHeaders[index].toLowerCase();
    const values = map.get(name) ?? [];
    values.push(rawHeaders[index + 1]);
    map.set(name, values);
  }
  return map;
}

export function headerValueOf(map, name) {
  const values = map.get(name.toLowerCase());
  if (values === undefined) return undefined;
  return Array.isArray(values) ? values[0] : values;
}

export function setCookieValues(rawHeaders) {
  const values = [];
  for (let index = 0; index < rawHeaders.length; index += 2) {
    if (String(rawHeaders[index]).toLowerCase() === "set-cookie") values.push(String(rawHeaders[index + 1]));
  }
  return values;
}

export function parseSetCookie(header) {
  const [pair, ...attributeParts] = header.split(";");
  const equals = pair.indexOf("=");
  const name = equals < 0 ? pair.trim() : pair.slice(0, equals).trim();
  const value = equals < 0 ? "" : pair.slice(equals + 1).trim();
  const attributes = {};
  for (const part of attributeParts) {
    const trimmed = part.trim();
    if (trimmed.length === 0) continue;
    const position = trimmed.indexOf("=");
    if (position < 0) attributes[trimmed.toLowerCase()] = true;
    else attributes[trimmed.slice(0, position).trim().toLowerCase()] = trimmed.slice(position + 1).trim();
  }
  return { name, value, attributes, header };
}

export function findSetCookie(setCookies, name) {
  const parsed = setCookies.map(parseSetCookie);
  return parsed.find((item) => item.name === name) ?? null;
}

export function cookiePairFrom(setCookies, name) {
  const cookie = findSetCookie(setCookies, name);
  if (cookie === null || cookie.value.length === 0) throw new Error(`cookie ${name} was not set`);
  return `${cookie.name}=${cookie.value}`;
}

export function decodeHtml(value) {
  return value
    .replaceAll("&amp;", "&")
    .replaceAll("&quot;", '"')
    .replaceAll("&#x27;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">");
}

export function parseLoginForm(html) {
  const formMatch = /<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"/.exec(html)
    ?? /<form[^>]*action="([^"]+)"/.exec(html);
  if (formMatch === null) throw new Error("Keycloak login form action was not found");
  const action = decodeHtml(formMatch[1]);
  const fields = {};
  for (const tag of html.match(/<input\b[^>]*>/g) ?? []) {
    const type = /\btype="([^"]*)"/.exec(tag);
    const name = /\bname="([^"]*)"/.exec(tag);
    const value = /\bvalue="([^"]*)"/.exec(tag);
    if (name === null) continue;
    if (type !== null && type[1].toLowerCase() !== "hidden" && name[1] !== "username" && name[1] !== "password") continue;
    if (type !== null && type[1].toLowerCase() === "hidden") {
      fields[decodeHtml(name[1])] = value === null ? "" : decodeHtml(value[1]);
    }
  }
  return { action, fields };
}

function keycloakCookieString(cookies) {
  return [...cookies.entries()].map(([name, value]) => `${name}=${value}`).join("; ");
}

function storeKeycloakCookies(cookies, setCookies) {
  for (const header of setCookies) {
    const parsed = parseSetCookie(header);
    if (parsed.value.length === 0) cookies.delete(parsed.name);
    else cookies.set(parsed.name, parsed.value);
  }
}

export async function beginLogin(bffOrigin, returnTo = "/") {
  const login = await httpRequest({
    port: new URL(bffOrigin).port,
    path: `/bff/login?return_to=${encodeURIComponent(returnTo)}`,
  });
  if (login.status !== 302) throw new Error(`GET /bff/login returned ${login.status}`);
  const location = headerValueOf(login.headers, "location");
  if (typeof location !== "string") throw new Error("GET /bff/login omitted Location");
  const loginCookie = findSetCookie(login.setCookies, "__Host-portal_login");
  if (loginCookie === null || loginCookie.value.length === 0) {
    throw new Error("GET /bff/login did not set the login cookie");
  }
  const authorize = new URL(location);
  const state = authorize.searchParams.get("state");
  return {
    response: login,
    loginCookie: `__Host-portal_login=${loginCookie.value}`,
    loginCookieValue: loginCookie.value,
    loginCookieAttributes: loginCookie.attributes,
    authorizeUrl: location,
    state,
  };
}

export async function authorizeAtKeycloak(authorizeUrl, { username, password }) {
  const cookies = new Map();
  let currentUrl = authorizeUrl;
  let loginPage = null;
  for (let hop = 0; hop < 6; hop += 1) {
    const url = new URL(currentUrl);
    const response = await httpRequest({
      port: url.port || "80",
      host: url.hostname,
      path: `${url.pathname}${url.search}`,
      rawHeaders: cookies.size > 0 ? [["cookie", keycloakCookieString(cookies)]] : [],
    });
    storeKeycloakCookies(cookies, response.setCookies);
    if (response.status === 200) {
      const html = response.text();
      if (!html.includes("kc-form-login") && !html.includes('name="password"')) {
        throw new Error("Keycloak did not return a login form");
      }
      loginPage = parseLoginForm(html);
      break;
    }
    if (response.status === 302) {
      const location = headerValueOf(response.headers, "location");
      if (typeof location !== "string") throw new Error("Keycloak redirect omitted Location");
      currentUrl = new URL(location, currentUrl).toString();
      continue;
    }
    throw new Error(`Keycloak authorize returned ${response.status}`);
  }
  if (loginPage === null) throw new Error("Keycloak login form was not reached");
  const form = new URLSearchParams();
  for (const [name, value] of Object.entries(loginPage.fields)) form.set(name, value);
  form.set("username", username);
  form.set("password", password);
  const actionUrl = new URL(loginPage.action, currentUrl);
  const submit = await httpRequest({
    port: actionUrl.port || "80",
    host: actionUrl.hostname,
    method: "POST",
    path: `${actionUrl.pathname}${actionUrl.search}`,
    rawHeaders: [
      ["content-type", "application/x-www-form-urlencoded"],
      ["cookie", keycloakCookieString(cookies)],
    ],
    body: form.toString(),
  });
  storeKeycloakCookies(cookies, submit.setCookies);
  let callbackUrl = null;
  let response = submit;
  let current = actionUrl.toString();
  for (let hop = 0; hop < 6; hop += 1) {
    if (response.status === 302) {
      const location = headerValueOf(response.headers, "location");
      if (typeof location !== "string") throw new Error("Keycloak submit redirect omitted Location");
      const next = new URL(location, current).toString();
      if (new URL(next).pathname === "/bff/callback") {
        callbackUrl = next;
        break;
      }
      const nextUrl = new URL(next);
      response = await httpRequest({
        port: nextUrl.port || "80",
        host: nextUrl.hostname,
        path: `${nextUrl.pathname}${nextUrl.search}`,
        rawHeaders: cookies.size > 0 ? [["cookie", keycloakCookieString(cookies)]] : [],
      });
      storeKeycloakCookies(cookies, response.setCookies);
      current = next;
      continue;
    }
    break;
  }
  if (callbackUrl === null) throw new Error("Keycloak login did not redirect to the BFF callback");
  return { callbackUrl };
}

export async function submitCallback(bffOrigin, callbackUrl, { loginCookie = null, sessionCookie = null, extraHeaders = [] } = {}) {
  const url = new URL(callbackUrl);
  const headers = [...extraHeaders];
  const cookies = [];
  if (loginCookie !== null) cookies.push(loginCookie);
  if (sessionCookie !== null) cookies.push(sessionCookie);
  if (cookies.length > 0) headers.push(["cookie", cookies.join("; ")]);
  return httpRequest({
    port: url.port,
    path: `${url.pathname}${url.search}`,
    rawHeaders: headers,
  });
}

export async function loginPortal(fixture, bffOrigin, options = {}) {
  const username = options.username ?? fixture.data.username;
  const password = options.password ?? readSecretFile(options.passwordFile ?? fixture.data.user_password_file);
  const returnTo = options.returnTo ?? "/";
  const login = await beginLogin(bffOrigin, returnTo);
  const authorized = await authorizeAtKeycloak(login.authorizeUrl, { username, password });
  const callback = await submitCallback(bffOrigin, authorized.callbackUrl, {
    loginCookie: login.loginCookie,
  });
  if (callback.status !== 302) {
    return {
      login,
      authorized,
      callback,
      callbackStatus: callback.status,
      callbackBody: callback.text(),
      sessionCookie: null,
      csrfToken: null,
      session: null,
    };
  }
  const sessionCookie = findSetCookie(callback.setCookies, "__Host-portal_session");
  const result = {
    login,
    authorized,
    callback,
    callbackStatus: callback.status,
    callbackLocation: headerValueOf(callback.headers, "location"),
    sessionCookie: sessionCookie === null || sessionCookie.value.length === 0
      ? null
      : `__Host-portal_session=${sessionCookie.value}`,
    sessionCookieAttributes: sessionCookie?.attributes ?? null,
  };
  if (result.sessionCookie !== null) {
    const sessionResponse = await httpRequest({
      port: new URL(bffOrigin).port,
      path: "/bff/session",
      rawHeaders: [["cookie", result.sessionCookie]],
    });
    result.sessionResponse = sessionResponse;
    if (sessionResponse.status === 200) {
      result.session = sessionResponse.json();
      result.csrfToken = result.session.csrf_token;
    }
  }
  return result;
}

export function makeBffEnv(fixture, { origin, port, stateDir, viewBaseUrl, overrides = {} }) {
  const data = fixture.data;
  return {
    FOUNDATION_PORTAL_PROFILE: "isolated-test",
    FOUNDATION_DB_HOST: data.database.host,
    FOUNDATION_DB_PORT: data.database.port,
    FOUNDATION_DB_NAME: data.database.name,
    FOUNDATION_DB_USER: "foundation_core_app",
    FOUNDATION_DB_PASSWORD_FILE: data.database.password_file,
    FOUNDATION_DB_SSLMODE: "disable",
    FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS: "10",
    FOUNDATION_DB_STATEMENT_TIMEOUT_MS: "60000",
    FOUNDATION_PORTAL_HTTP_HOST: "127.0.0.1",
    FOUNDATION_PORTAL_PORT: String(port),
    FOUNDATION_PORTAL_ORIGIN: origin,
    FOUNDATION_PORTAL_REDIRECT_URI: `${origin}/bff/callback`,
    FOUNDATION_PORTAL_STATE_DIR: stateDir,
    FOUNDATION_PORTAL_OIDC_ISSUER: data.issuer,
    FOUNDATION_PORTAL_OIDC_AUTHORIZATION_ENDPOINT: data.authorization_endpoint,
    FOUNDATION_PORTAL_OIDC_TOKEN_ENDPOINT: data.token_endpoint,
    FOUNDATION_PORTAL_OIDC_REVOCATION_ENDPOINT: data.revocation_endpoint,
    FOUNDATION_PORTAL_OIDC_END_SESSION_ENDPOINT: data.end_session_endpoint,
    FOUNDATION_PORTAL_OIDC_JWKS_URL: data.jwks_url,
    FOUNDATION_PORTAL_OIDC_CLIENT_ID: data.client_id,
    FOUNDATION_PORTAL_OIDC_CLIENT_SECRET_FILE: data.client_secret_file,
    FOUNDATION_PORTAL_OIDC_ALLOWED_AUDIENCES: data.api_audience,
    FOUNDATION_PORTAL_OIDC_ALLOWED_CLIENT_IDS: data.client_id,
    FOUNDATION_PORTAL_OIDC_CLOCK_SKEW_SECONDS: "30",
    FOUNDATION_PORTAL_TENANT_ID: data.tenant_id,
    FOUNDATION_PORTAL_CALLER_ID: data.caller_id,
    FOUNDATION_PORTAL_FOUNDATION_CLIENT_ID: data.foundation_client_id,
    FOUNDATION_PORTAL_TRUST_DOMAIN: data.trust_domain,
    FOUNDATION_PORTAL_ROOT_PIN_FILE: data.root_pin_file,
    FOUNDATION_PORTAL_MIN_TRUST_REVISION: data.min_trust_revision,
    FOUNDATION_PORTAL_TRUST_EPOCH: data.trust_epoch,
    FOUNDATION_PORTAL_MATERIAL_FILE: data.material_file,
    FOUNDATION_PORTAL_BFF_MANIFEST_FILE: data.bff_manifest_file,
    FOUNDATION_PORTAL_WORKLOAD_ID: data.workload_id,
    FOUNDATION_PORTAL_WORKLOAD_ISSUER: data.workload_issuer,
    FOUNDATION_PORTAL_WORKLOAD_KID: data.workload_kid,
    FOUNDATION_PORTAL_WORKLOAD_KEY_FILE: data.workload_key_file,
    FOUNDATION_PORTAL_ACTOR_ISSUER: data.actor_issuer,
    FOUNDATION_PORTAL_ACTOR_KID: data.actor_kid,
    FOUNDATION_PORTAL_ACTOR_KEY_FILE: data.actor_key_file,
    FOUNDATION_PORTAL_API_AUDIENCE: data.api_audience,
    FOUNDATION_PORTAL_VIEW_API_BASE_URL: viewBaseUrl,
    ...overrides,
  };
}

export function makeViewApiEnv(fixture, { port, publicOrigin, stateDir, overrides = {} }) {
  const data = fixture.data;
  return {
    FOUNDATION_VIEW_API_PROFILE: "isolated-test",
    FOUNDATION_DB_HOST: data.database.host,
    FOUNDATION_DB_PORT: data.database.port,
    FOUNDATION_DB_NAME: data.database.name,
    FOUNDATION_DB_USER: "foundation_core_app",
    FOUNDATION_DB_PASSWORD_FILE: data.database.password_file,
    FOUNDATION_DB_SSLMODE: "disable",
    FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS: "10",
    FOUNDATION_DB_STATEMENT_TIMEOUT_MS: "60000",
    FOUNDATION_VIEW_API_BIND_HOST: "127.0.0.1",
    FOUNDATION_VIEW_API_PORT: String(port),
    FOUNDATION_VIEW_API_PUBLIC_ORIGIN: publicOrigin,
    FOUNDATION_VIEW_API_STATE_DIR: stateDir,
    FOUNDATION_VIEW_API_TENANT_ID: data.tenant_id,
    FOUNDATION_VIEW_API_TRUST_DOMAIN: data.trust_domain,
    FOUNDATION_VIEW_API_ROOT_PIN_FILE: data.root_pin_file,
    FOUNDATION_VIEW_API_MIN_TRUST_REVISION: data.min_trust_revision,
    FOUNDATION_VIEW_API_TRUST_EPOCH: data.trust_epoch,
    FOUNDATION_VIEW_API_MATERIAL_FILE: data.material_file,
    FOUNDATION_VIEW_API_MANIFEST_FILE: data.view_manifest_file,
    FOUNDATION_VIEW_API_WORKLOAD_ID: data.view_workload_id,
    FOUNDATION_VIEW_API_WORKLOAD_ISSUER: data.view_workload_issuer,
    FOUNDATION_VIEW_API_WORKLOAD_KID: data.view_workload_kid,
    FOUNDATION_VIEW_API_WORKLOAD_KEY_FILE: data.view_workload_key_file,
    FOUNDATION_VIEW_API_EXPECTED_BFF_ISSUER: data.workload_issuer,
    FOUNDATION_VIEW_API_EXPECTED_BFF_WORKLOAD_ID: data.workload_id,
    FOUNDATION_VIEW_API_AUDIENCE: data.api_audience,
    ...overrides,
  };
}

export async function startBffInstance(fixture, { origin, port, stateDir, viewBaseUrl, overrides = {} }) {
  const env = makeBffEnv(fixture, { origin, port, stateDir, viewBaseUrl, overrides });
  const config = loadBffConfig(env);
  const running = await startBffServer(config, { port });
  return {
    running,
    config,
    origin,
    port,
    stateDir,
    close: () => running.close(),
  };
}

export async function startViewApiInstance(fixture, { port, publicOrigin, stateDir, overrides = {} }) {
  const env = makeViewApiEnv(fixture, { port, publicOrigin, stateDir, overrides });
  const config = loadViewApiConfig(env);
  const running = await startViewApiServer(config, { port });
  return {
    running,
    config,
    origin: publicOrigin,
    port,
    stateDir,
    close: () => running.close(),
  };
}

export async function startRecordingProxy({ a, b = null }) {
  const requests = [];
  const server = http.createServer((request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
    request.on("end", () => {
      const body = Buffer.concat(chunks);
      const instanceHeader = (request.headers["x-test-view-instance"] ?? "a").toString();
      const target = instanceHeader === "b" && b !== null ? b : a;
      requests.push({
        method: request.method ?? "GET",
        url: request.url ?? "/",
        rawHeaders: [...request.rawHeaders],
        bodyLength: body.length,
        target: instanceHeader === "b" && b !== null ? "b" : "a",
      });
      const forwarded = [];
      for (let index = 0; index < request.rawHeaders.length; index += 2) {
        const name = request.rawHeaders[index];
        const normalized = name.toLowerCase();
        if (["host", "content-length", "connection", "transfer-encoding"].includes(normalized)) continue;
        forwarded.push([name, request.rawHeaders[index + 1]]);
      }
      if (body.length > 0) forwarded.push(["content-length", String(body.length)]);
      const upstream = http.request(
        {
          host: target.host ?? "127.0.0.1",
          port: target.port,
          method: request.method,
          path: request.url,
          headers: headerObjectFrom(forwarded),
          agent: false,
        },
        (upstreamResponse) => {
          const responseChunks = [];
          upstreamResponse.on("data", (chunk) => responseChunks.push(Buffer.from(chunk)));
          upstreamResponse.on("end", () => {
            const payload = Buffer.concat(responseChunks);
            const headers = {};
            for (let index = 0; index < upstreamResponse.rawHeaders.length; index += 2) {
              const name = upstreamResponse.rawHeaders[index];
              const value = upstreamResponse.rawHeaders[index + 1];
              if (name.toLowerCase() === "set-cookie") {
                headers[name] = [...(headers[name] ?? []), value];
              } else {
                headers[name] = value;
              }
            }
            response.writeHead(upstreamResponse.statusCode ?? 502, headers);
            response.end(payload);
          });
        },
      );
      upstream.on("error", () => {
        response.writeHead(502, { "content-type": "application/json" });
        response.end(JSON.stringify({ error_code: "upstream_failed" }));
      });
      if (body.length > 0) upstream.write(body);
      upstream.end();
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  return {
    port,
    origin: `http://127.0.0.1:${port}`,
    requests,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

export async function startLoopbackServer(handler) {
  const requests = [];
  const server = http.createServer((request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
    request.on("end", () => {
      const body = Buffer.concat(chunks);
      requests.push({
        method: request.method ?? "GET",
        url: request.url ?? "/",
        rawHeaders: [...request.rawHeaders],
        body,
      });
      handler(request, response, body, requests.length);
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  return {
    port,
    origin: `http://127.0.0.1:${port}`,
    requests,
    server,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

export async function setupPortalFixture({ redirectUri, bffPort = null, env = process.env } = {}) {
  requireRealComponentsEnv(env);
  const workdir = mkdtempSync(path.join(env.TMPDIR ?? "/tmp", "portal-fixture-"));
  chmodSync(workdir, 0o700);
  const effectiveRedirect = redirectUri ?? (bffPort === null ? null : `http://127.0.0.1:${bffPort}/bff/callback`);
  if (typeof effectiveRedirect !== "string") throw new Error("setupPortalFixture requires redirectUri or bffPort");
  const data = runFixture(["setup", "--workdir", workdir, "--redirect-uri", effectiveRedirect], env);
  const fixture = {
    data,
    workdir,
    bffPort,
    stateFile: data.state_file,
    async identityOp(op) {
      return runFixture(["identity-op", "--state", data.state_file, "--op", op], env);
    },
    async cleanup() {
      try {
        runFixture(["cleanup", "--state", data.state_file], env);
      } finally {
        rmSync(workdir, { recursive: true, force: true });
      }
    },
  };
  return fixture;
}

export async function startPortalStack(fixture, { useProxy = true, secondView = false, overrides = {} } = {}) {
  const bffPort = fixture.bffPort ?? await pickPort();
  const viewPort = await pickPort();
  const secondViewPort = secondView ? await pickPort() : null;
  const bffOrigin = `http://127.0.0.1:${bffPort}`;
  const viewDirectOrigin = `http://127.0.0.1:${viewPort}`;
  let viewBaseUrl = viewDirectOrigin;
  let proxy = null;
  let viewApiB = null;
  if (useProxy) {
    proxy = await startRecordingProxy({
      a: { host: "127.0.0.1", port: viewPort },
      b: secondViewPort === null ? null : { host: "127.0.0.1", port: secondViewPort },
    });
    viewBaseUrl = proxy.origin;
  }
  const viewStateDir = makeStateDir(fixture.workdir);
  const viewApi = await startViewApiInstance(fixture, {
    port: viewPort,
    publicOrigin: viewBaseUrl,
    stateDir: viewStateDir,
    overrides: overrides.view ?? {},
  });
  if (secondViewPort !== null) {
    const secondStateDir = makeStateDir(fixture.workdir);
    viewApiB = await startViewApiInstance(fixture, {
      port: secondViewPort,
      publicOrigin: viewBaseUrl,
      stateDir: secondStateDir,
      overrides: overrides.view ?? {},
    });
  }
  const bffStateDir = makeStateDir(fixture.workdir);
  const bff = await startBffInstance(fixture, {
    origin: bffOrigin,
    port: bffPort,
    stateDir: bffStateDir,
    viewBaseUrl,
    overrides: overrides.bff ?? {},
  });
  return {
    bff,
    viewApi,
    viewApiB,
    proxy,
    viewBaseUrl,
    viewDirectOrigin,
    bffOrigin,
    viewPort,
    secondViewPort,
    async close() {
      await bff.close();
      await viewApi.close();
      if (viewApiB !== null) await viewApiB.close();
      if (proxy !== null) await proxy.close();
    },
  };
}

export async function createPortalDb(fixture) {
  const { Pool } = pg;
  const password = readSecretFile(fixture.data.database.password_file);
  const pool = new Pool({
    host: fixture.data.database.host,
    port: Number(fixture.data.database.port),
    database: fixture.data.database.name,
    user: "foundation_core_app",
    password,
    max: 4,
  });
  return {
    async query(tenantId, text, params = []) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await client.query("SELECT set_config('foundation.tenant_id', $1, true)", [tenantId]);
        const result = await client.query(text, params);
        await client.query("COMMIT");
        return result;
      } catch (error) {
        try {
          await client.query("ROLLBACK");
        } catch {
          // preserve the original error
        }
        throw error;
      } finally {
        client.release();
      }
    },
    async close() {
      await pool.end();
    },
  };
}

export function scanStrings(haystack, needles) {
  const list = Array.isArray(haystack) ? haystack : [haystack];
  const found = [];
  for (const needle of needles) {
    if (typeof needle !== "string" || needle.length < 4) continue;
    if (list.some((value) => String(value).includes(needle))) found.push(needle);
  }
  return found;
}

export function generateRsa2048Key(kid) {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
  const jwk = publicKey.export({ format: "jwk" });
  const publicJwk = { kty: "RSA", n: jwk.n, e: jwk.e };
  const thumbprint = createHash("sha256")
    .update(JSON.stringify({ e: publicJwk.e, kty: "RSA", n: publicJwk.n }))
    .digest("base64url");
  return { kid, publicKey, privateKey, publicJwk, thumbprint };
}

export function signRs256Jwt(key, claims, headerOverrides = {}) {
  const header = { alg: "RS256", typ: "JWT", kid: key.kid, ...headerOverrides };
  const headerSegment = Buffer.from(JSON.stringify(header), "utf8").toString("base64url");
  const payloadSegment = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
  const signature = cryptoSign(
    "sha256",
    Buffer.from(`${headerSegment}.${payloadSegment}`, "ascii"),
    key.privateKey,
  );
  return `${headerSegment}.${payloadSegment}.${signature.toString("base64url")}`;
}

export function randomHex(bytes = 16) {
  return randomBytes(bytes).toString("hex");
}

const PORTAL_VIEW_ACTION = "urn:omni:action:foundation.portal:view.read";
const PORTAL_VIEW_RESOURCE = "urn:omni:resource:foundation.portal:view";

function stubJws(header) {
  return `${Buffer.from(canonicalize(header)).toString("base64url")}.e30.AA`;
}

export function makeTestManifest(overrides = {}) {
  const resource = {
    resource_type: PORTAL_VIEW_RESOURCE,
    display_name: "Portal View",
    attributes: [],
    data_scope_features: [],
  };
  const action = {
    action: PORTAL_VIEW_ACTION,
    resource_type: PORTAL_VIEW_RESOURCE,
    declared_category: "LOCAL_READ",
    side_effect: false,
    max_stale_ms: 300000,
    approval_template_id: null,
    approval_template_revision: null,
    idempotency_required: false,
    request_schema: `sha256:${"0".repeat(64)}`,
  };
  const body = {
    schema: "omni.foundation.manifest.v1",
    contract_version: "1.0",
    required_features: [],
    min_reader_minor: 0,
    publisher_id: "foundation-portal",
    module_id: "portal-view-api",
    module_namespace: "foundation.portal",
    module_version: "1.0.0",
    manifest_revision: "1",
    created_at: "2026-12-31T00:00:00.000Z",
    workload: {
      workload_id: "portal-view-api",
      issuer: "https://workloads.foundation.test/portal-view-api",
      default_audiences: ["https://portal-bff-api.foundation.test"],
    },
    apis: [
      {
        api_id: "portal-view-api",
        api_version: "1.0.0",
        protocol: "HTTP",
        base_uri: "https://portal-view-api.foundation.invalid",
        operations: [
          { operation_id: "read-view", action: PORTAL_VIEW_ACTION, method: "GET", path: "/views/{view_id}" },
        ],
      },
    ],
    sdk_requirements: [
      {
        language: "TYPESCRIPT",
        package_name: "@foundation/sdk-core",
        package_version: ">=0.1.0",
        min_contract_major: 1,
        min_contract_minor: 0,
      },
    ],
    required_capabilities: [],
    resources: [resource],
    actions: [action],
    hooks: [],
    microfrontends: [],
    events: [],
    usage_meters: [],
    reconciliation: { idempotency_scope: "MODULE", max_clock_skew_ms: 30000 },
    extensions: {},
    ...overrides,
  };
  const digest = manifestDigest(body);
  return {
    ...body,
    manifest_digest: digest,
    signatures: [
      stubJws({
        alg: "EdDSA",
        contract_version: "1.0",
        digest_domain: "omni.foundation.manifest.v1",
        kid: "content-primary",
        typ: "omni-manifest+jws",
      }),
    ],
  };
}

export function makeTestMaterial() {
  const manifest = makeTestManifest();
  const resourceDescriptor = {
    resource_type: PORTAL_VIEW_RESOURCE,
    display_name: "Portal View",
    attributes: [],
    data_scope_features: [],
  };
  const effectiveBody = {
    schema: "omni.foundation.effective-action-descriptor.v1",
    contract_version: "1.0",
    action: PORTAL_VIEW_ACTION,
    resource_type: PORTAL_VIEW_RESOURCE,
    declared_category: "LOCAL_READ",
    effective_category: "LOCAL_READ",
    effective_max_stale_ms: 300000,
    approval_template_id: null,
    approval_template_revision: null,
    oa_capability: null,
    approval_request_action: null,
    approval_request_field_projection: null,
    manifest_digest: manifest.manifest_digest,
    effective_revision: "1",
  };
  const effectiveAction = {
    ...effectiveBody,
    action_descriptor_digest: effectiveActionDigest({ ...effectiveBody, action_descriptor_digest: `sha256:${"0".repeat(64)}` }),
  };
  return {
    schema: "portal-bff.material.v1",
    manifest,
    effective_action: effectiveAction,
    resource_descriptor: resourceDescriptor,
    declared_fields: [],
    policy_revision: "1",
    trust_revision: "1",
  };
}

export function decodeJwsPayload(jws) {
  return JSON.parse(Buffer.from(jws.split(".")[1], "base64url").toString("utf8"));
}

export function decodeJwsHeader(jws) {
  return JSON.parse(Buffer.from(jws.split(".")[0], "base64url").toString("utf8"));
}
