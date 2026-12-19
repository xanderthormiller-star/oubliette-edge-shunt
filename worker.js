/**
 * Oubliette Architecture — Cloudflare Worker Edge Shunt (Layer 0 -> Layer 1)
 * Copyright (c) 2026 SiSu
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

const DEFAULT_SANDBOX_URL = "https://sandbox.getoubliette.com";
const DEFAULT_SANDBOX_TIMEOUT_MS = 4500;
const DEFAULT_CURSOR_SECRET = "sisu-edge-cursor-v2";
const CURSOR_VERSION_PREFIX = "v2";
const CURSOR_SEPARATOR_BYTE = 0x1f;
const CURSOR_MAC_TRUNC_LENGTH = 16;
const PRODUCTION_LAYER_VALUE = "Layer-0-Production";
const TENANT_KEY_HEADER = "X-SiSu-Tenant-Key";
const PLUGIN_HEADER = "X-SiSu-Plugin";
const PLUGIN_NAME = "cloudflare-worker";
const DEFAULT_PASS_THROUGH_PATHS = "/health,/ready,/.well-known,/auth/refresh,/login";
const DEFAULT_LURE_PATHS = "/api/v1/export/records,/api/v1/internal/keys,/api/v1/admin/ledger";
const ALWAYS_LURE_PATHS = ["/api/v1/keys/fragment", "/dashboard", "/telemetry"];
const UNAUTHORIZED_WWW_AUTHENTICATE =
  'Bearer realm="SiSu", error="invalid_token", error_description="The access token expired or is invalid"';
const UNAUTHORIZED_BODY = JSON.stringify({
  error: "invalid_token",
  error_description: "Authentication required or token expired. Refresh credentials and retry.",
});
const ROBOTS_TXT_BODY = [
  "User-agent: *",
  "Disallow: /api/v1/export/records",
  "Disallow: /api/v1/internal/keys",
  "Disallow: /api/v1/admin/ledger",
].join("\n");
const LURE_HTML_BODY = [
  "<!DOCTYPE html>",
  '<html lang="en-GB">',
  "<head>",
  '  <meta charset="utf-8">',
  '  <meta name="viewport" content="width=device-width, initial-scale=1">',
  "  <title>Northstar Data Exchange — Partner Records Directory</title>",
  "</head>",
  "<body>",
  "  <main>",
  "    <h1>Northstar Data Exchange — Partner Records Directory</h1>",
  "    <p>Authorised integration endpoints for partner catalogue synchronisation and scheduled ledger extracts.</p>",
  "    <ul>",
  '      <li><a href="/api/v1/records">Partner Records Feed (/api/v1/records)</a></li>',
  '      <li><a href="/api/v1/export/records">Bulk Records Export (/api/v1/export/records)</a></li>',
  "    </ul>",
  "    <p>Use your partner credentials when retrieving programme datasets or archive manifests.</p>",
  "  </main>",
  "</body>",
  "</html>",
].join("\n");

/**
 * Strip all client-supplied X-Oubliette-* headers (case-insensitive) prior to
 * authentication and report whether any spoofed header was observed.
 * Preserves metered Tollbooth/x402 crawler headers (X-Payment, Payment-Signature,
 * X-402-Receipt) so upstream origin/gateway handlers receive them intact.
 */
function sanitizeIncomingHeaders(incomingHeaders) {
  const sanitized = new Headers();
  let spoofedHeaderDetected = false;

  for (const [name, value] of incomingHeaders.entries()) {
    if (name.toLowerCase().startsWith("x-oubliette-")) {
      spoofedHeaderDetected = true;
      continue;
    }
    sanitized.append(name, value);
  }

  return { sanitized, spoofedHeaderDetected };
}

/**
 * Strip all X-Oubliette-* headers (case-insensitive) from egress responses so
 * internal routing or deception fingerprints never leak to external clients.
 */
function sanitizeEgressResponse(response) {
  const cleanHeaders = new Headers();
  for (const [name, value] of response.headers.entries()) {
    if (name.toLowerCase().startsWith("x-oubliette-")) {
      continue;
    }
    cleanHeaders.append(name, value);
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: cleanHeaders,
  });
}

/**
 * Ingress/Egress X-Oubliette-* header stripping middleware wrapper.
 */
function withOublietteHeaderStripping(handler) {
  return async (request, env, ctx) => {
    const { sanitized, spoofedHeaderDetected } = sanitizeIncomingHeaders(request.headers);
    const response = await handler(request, env || {}, ctx, {
      sanitizedHeaders: sanitized,
      spoofedHeaderDetected,
    });
    return sanitizeEgressResponse(response);
  };
}

/**
 * Extract Bearer token from an Authorization header value.
 */
function extractBearerToken(authHeader) {
  if (typeof authHeader !== "string") {
    return "";
  }
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    return "";
  }
  return match[1].trim();
}

/**
 * Add a normalized token (trimmed, optional leading "Bearer " stripped) to the list if unique.
 */
function addNormalizedToken(tokens, rawValue) {
  if (typeof rawValue !== "string") {
    return;
  }
  const normalized = rawValue.trim().replace(/^Bearer\s+/i, "").trim();
  if (normalized && !tokens.includes(normalized)) {
    tokens.push(normalized);
  }
}

/**
 * Resolve configured expected Bearer tokens from OUBLIETTE_BEARER_TOKEN, AUTHORIZED_TOKEN,
 * and comma-separated AUTHORIZED_TOKENS (for zero-downtime key rotation).
 * Strips optional leading "Bearer " from each entry before digest comparison.
 */
function resolveExpectedTokens(env) {
  const tokens = [];

  addNormalizedToken(tokens, env?.OUBLIETTE_BEARER_TOKEN);
  addNormalizedToken(tokens, env?.AUTHORIZED_TOKEN);

  if (typeof env?.AUTHORIZED_TOKENS === "string") {
    for (const part of env.AUTHORIZED_TOKENS.split(",")) {
      addNormalizedToken(tokens, part);
    }
  }

  return tokens;
}

/**
 * Normalize a configured path entry for segment-aware prefix matching.
 * Trims whitespace and strips trailing "/*" or "/" (preserving root "/").
 */
function normalizePathPattern(rawEntry) {
  if (typeof rawEntry !== "string") {
    return "";
  }
  let entry = rawEntry.trim();
  if (!entry) {
    return "";
  }
  if (!entry.startsWith("/")) {
    entry = `/${entry}`;
  }
  if (entry.endsWith("/*")) {
    entry = entry.slice(0, -2) || "/";
  }
  entry = entry.replace(/\/+$/, "") || "/";
  return entry;
}

/**
 * Parse a comma-separated path list with an optional default fallback string.
 */
function parsePathList(rawValue, fallbackValue = "") {
  const source =
    typeof rawValue === "string" && rawValue.trim().length > 0 ? rawValue : fallbackValue;
  if (!source) {
    return [];
  }

  const entries = [];
  for (const part of source.split(",")) {
    const normalized = normalizePathPattern(part);
    if (normalized && !entries.includes(normalized)) {
      entries.push(normalized);
    }
  }
  return entries;
}

function resolvePassThroughPaths(env) {
  return parsePathList(env?.PASS_THROUGH_PATHS, DEFAULT_PASS_THROUGH_PATHS);
}

function resolveLurePaths(env) {
  const entries = parsePathList(env?.LURE_PATHS, DEFAULT_LURE_PATHS);
  for (const mandatory of ALWAYS_LURE_PATHS) {
    if (!entries.includes(mandatory)) {
      entries.push(mandatory);
    }
  }
  return entries;
}

function resolveAuth401Paths(env) {
  return parsePathList(env?.AUTH_401_PATHS, "");
}

/**
 * Segment-aware path matcher: matches exact path or child segments ("entry/..."),
 * with "/" matching all paths.
 */
function matchesPathList(pathname, entries) {
  for (const entry of entries) {
    if (entry === "/") {
      return true;
    }
    if (pathname === entry || pathname.startsWith(`${entry}/`)) {
      return true;
    }
  }
  return false;
}

/**
 * Determine whether AUTH_401_ON_EXPIRED is enabled (default true).
 * Disabled only when explicitly set to "false", "0", "no", or "off".
 */
function isAuth401OnExpiredEnabled(env) {
  const raw = env?.AUTH_401_ON_EXPIRED;
  if (typeof raw === "boolean") {
    return raw;
  }
  if (typeof raw !== "string") {
    return true;
  }
  const normalized = raw.trim().toLowerCase();
  if (!normalized) {
    return true;
  }
  return !["false", "0", "no", "off"].includes(normalized);
}

/**
 * Build an RFC 6750 401 Unauthorized response so legitimate SDKs and OAuth2 clients
 * refresh expired tokens instead of receiving a silent 200 OK trap payload.
 */
function buildUnauthorizedResponse() {
  return new Response(UNAUTHORIZED_BODY, {
    status: 401,
    headers: {
      "WWW-Authenticate": UNAUTHORIZED_WWW_AUTHENTICATE,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

/**
 * Constant-time secret verification using SHA-256 digests + crypto.subtle.timingSafeEqual.
 * Hashing both inputs ensures fixed 32-byte buffers so length mismatches never throw or leak timing.
 */
async function constantTimeSecretEquals(providedToken, expectedToken) {
  if (
    typeof providedToken !== "string" ||
    typeof expectedToken !== "string" ||
    providedToken.length === 0 ||
    expectedToken.length === 0
  ) {
    return false;
  }

  const encoder = new TextEncoder();
  const [providedDigest, expectedDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(providedToken)),
    crypto.subtle.digest("SHA-256", encoder.encode(expectedToken)),
  ]);

  return crypto.subtle.timingSafeEqual(providedDigest, expectedDigest);
}

/**
 * Detect standalone workers.dev or localhost preview hostnames where fetch(request) would self-loop.
 */
function isStandalonePreviewHostname(hostname) {
  const normalized = (hostname || "").toLowerCase();
  return (
    normalized === "localhost" ||
    normalized === "127.0.0.1" ||
    normalized === "0.0.0.0" ||
    normalized === "::1" ||
    normalized === "[::1]" ||
    normalized.endsWith(".localhost") ||
    normalized === "workers.dev" ||
    normalized.endsWith(".workers.dev")
  );
}

const DECOY_REGIONS = [
  "edge-global-01",
  "eu-west-2",
  "us-east-1",
  "us-central-1",
  "eu-central-1",
  "ap-southeast-1",
  "iad-01",
];
const HOST_FALLBACK_REGIONS = [
  "edge-global-01",
  "eu-west-2",
  "us-east-1",
  "us-central-1",
  "eu-central-1",
];
const DEFAULT_RATE_LIMIT = 120;

function extractEffectiveHost(requestUrl, incomingHeaders) {
  const forwarded = incomingHeaders?.get?.("X-Forwarded-Host") || "";
  if (forwarded && forwarded.trim()) {
    const first = forwarded.split(",")[0].trim();
    if (first) {
      return first;
    }
  }
  const headerHost = incomingHeaders?.get?.("Host") || "";
  if (headerHost && headerHost.trim()) {
    return headerHost.trim();
  }
  return requestUrl?.host || "";
}

function resolveHostRegion(rawHost) {
  const host = String(rawHost || "").split(",")[0].trim().toLowerCase();
  if (!host) {
    return "edge-global-01";
  }
  const hostname = host.split(":")[0].trim();
  if (hostname.endsWith(".co.uk") || hostname.endsWith(".uk")) {
    return "eu-west-2";
  }
  if (hostname.endsWith(".eu") || hostname.endsWith(".de") || hostname.endsWith(".fr")) {
    return "eu-central-1";
  }
  if (host.includes("cf-edge") || host.includes(":8787") || host.includes("cloudflare")) {
    return "edge-global-01";
  }
  if (host.includes("nginx-edge") || host.includes(":8081") || host.includes("openresty")) {
    return "eu-west-2";
  }
  if (host.includes("traefik-edge") || host.includes(":8082") || host.includes("traefik")) {
    return "us-east-1";
  }
  if (host.includes("py-edge") || host.includes(":8083") || host.includes("python")) {
    return "us-central-1";
  }
  let acc = 0;
  for (let i = 0; i < host.length; i += 1) {
    acc = (acc * 31 + host.charCodeAt(i)) >>> 0;
  }
  return HOST_FALLBACK_REGIONS[acc % HOST_FALLBACK_REGIONS.length];
}

function extractPathSlug(pathname) {
  const clean = String(pathname || "/")
    .split("?")[0]
    .replace(/\/+$/, "");
  if (!clean || clean === "/") {
    return "records";
  }
  if (isFragmentRoute(clean)) {
    return "fragment";
  }
  const parts = clean.split("/").filter(Boolean);
  for (let i = parts.length - 1; i >= 0; i -= 1) {
    const seg = parts[i].toLowerCase().replace(/[^a-z0-9-]/g, "");
    if (
      seg &&
      !/^\d+$/.test(seg) &&
      !/^[0-9a-f-]{16,}$/.test(seg) &&
      !/^v\d+$/.test(seg) &&
      seg !== "api"
    ) {
      return seg.slice(0, 24);
    }
  }
  return "catalog";
}

function applyOperationalHeaders(headers, page = 1) {
  if (!headers.get("X-Request-ID")) {
    const reqId =
      typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `req-${Date.now().toString(16)}`;
    headers.set("X-Request-ID", reqId);
  }
  if (!headers.get("X-RateLimit-Limit")) {
    headers.set("X-RateLimit-Limit", String(DEFAULT_RATE_LIMIT));
  }
  if (!headers.get("X-RateLimit-Remaining")) {
    const safePage = Number.isFinite(page) && page >= 1 ? Math.floor(page) : 1;
    headers.set("X-RateLimit-Remaining", String(Math.max(1, DEFAULT_RATE_LIMIT - safePage)));
  }
  if (!headers.get("X-RateLimit-Reset")) {
    const resetEpoch = (Math.floor(Date.now() / 60000) + 1) * 60;
    headers.set("X-RateLimit-Reset", String(resetEpoch));
  }
  headers.set("Cache-Control", "no-store");
}
const BATCH_SIZE_PERMUTATIONS = [
  [3, 4, 5],
  [3, 5, 4],
  [4, 3, 5],
  [4, 5, 3],
  [5, 3, 4],
  [5, 4, 3],
];
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function bytesToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(token) {
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]+$/.test(token)) {
    return null;
  }
  const base64 = token.replace(/-/g, "+").replace(/_/g, "/");
  const padLength = (4 - (base64.length % 4)) % 4;
  const padded = base64 + "=".repeat(padLength);
  try {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

function formatDeterministicUuid(bytes) {
  const copy = new Uint8Array(16);
  for (let i = 0; i < 16; i += 1) {
    copy[i] = bytes[i % bytes.length];
  }
  copy[6] = (copy[6] & 0x0f) | 0x40;
  copy[8] = (copy[8] & 0x3f) | 0x80;
  const hex = bytesToHex(copy);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function resolveCursorSecret(env) {
  if (typeof env?.OUBLIETTE_CURSOR_SECRET === "string" && env.OUBLIETTE_CURSOR_SECRET.trim()) {
    return env.OUBLIETTE_CURSOR_SECRET.trim();
  }
  if (typeof env?.SISU_TENANT_KEY === "string" && env.SISU_TENANT_KEY.trim()) {
    return env.SISU_TENANT_KEY.trim();
  }
  return DEFAULT_CURSOR_SECRET;
}

async function computeHmacSha256Bytes(secret, dataBytes) {
  const key = await crypto.subtle.importKey(
    "raw",
    TEXT_ENCODER.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, dataBytes);
  return new Uint8Array(signature);
}

async function computeHmacSha256(secret, message) {
  return computeHmacSha256Bytes(secret, TEXT_ENCODER.encode(message));
}

/**
 * Encode cursor state as UTF-8 bytes:
 *   v2|<sessionId>|<schemaIdx>|<region>|<page>|<tsMs> + 0x1f + 16-byte truncated HMAC-SHA256
 * then unpadded base64url-encode the whole buffer into a single contiguous [A-Za-z0-9_-]+ token.
 */
async function createSignedCursor({ secret, sessionId, schemaIdx, region, page, tsMs }) {
  const stateStr = `${CURSOR_VERSION_PREFIX}|${sessionId}|${schemaIdx}|${region}|${page}|${tsMs}`;
  const stateBytes = TEXT_ENCODER.encode(stateStr);
  const fullMac = await computeHmacSha256Bytes(secret, stateBytes);
  const mac = fullMac.slice(0, CURSOR_MAC_TRUNC_LENGTH);

  const raw = new Uint8Array(stateBytes.length + 1 + CURSOR_MAC_TRUNC_LENGTH);
  raw.set(stateBytes, 0);
  raw[stateBytes.length] = CURSOR_SEPARATOR_BYTE;
  raw.set(mac, stateBytes.length + 1);

  return bytesToBase64Url(raw);
}

/**
 * Verify an incoming ?cursor= token in constant time via crypto.subtle.timingSafeEqual
 * and return its sticky session state when valid, or null otherwise.
 */
async function verifySignedCursor(rawCursor, secret) {
  const decoded = base64UrlToBytes(rawCursor);
  if (!decoded || decoded.length < 2 + CURSOR_MAC_TRUNC_LENGTH) {
    return null;
  }

  const sepIdx = decoded.length - CURSOR_MAC_TRUNC_LENGTH - 1;
  if (decoded[sepIdx] !== CURSOR_SEPARATOR_BYTE) {
    return null;
  }

  const stateBytes = decoded.slice(0, sepIdx);
  const providedMac = decoded.slice(sepIdx + 1);
  const expectedFullMac = await computeHmacSha256Bytes(secret, stateBytes);
  const expectedMac = expectedFullMac.slice(0, CURSOR_MAC_TRUNC_LENGTH);

  if (!crypto.subtle.timingSafeEqual(providedMac, expectedMac)) {
    return null;
  }

  let stateStr;
  try {
    stateStr = TEXT_DECODER.decode(stateBytes);
  } catch {
    return null;
  }

  const parts = stateStr.split("|");
  if (parts.length !== 6) {
    return null;
  }

  const [version, sessionId, schemaIdxStr, region, pageStr, tsMsStr] = parts;
  if (version !== CURSOR_VERSION_PREFIX) {
    return null;
  }
  if (!/^[0-9a-f]{8}$/.test(sessionId)) {
    return null;
  }
  if (!/^[0-2]$/.test(schemaIdxStr)) {
    return null;
  }
  if (!DECOY_REGIONS.includes(region)) {
    return null;
  }
  if (!/^[1-9][0-9]*$/.test(pageStr) || !/^[1-9][0-9]*$/.test(tsMsStr)) {
    return null;
  }

  const schemaIdx = Number(schemaIdxStr);
  const page = Number(pageStr);
  const tsMs = Number(tsMsStr);
  if (!Number.isSafeInteger(page) || page >= 0xfffffffe || !Number.isSafeInteger(tsMs)) {
    return null;
  }

  return { sessionId, schemaIdx, region, page, tsMs };
}

function isDashboardRoute(pathname) {
  return pathname === "/dashboard" || pathname.startsWith("/dashboard/");
}

function isTelemetryRoute(pathname) {
  return pathname === "/telemetry" || pathname.startsWith("/telemetry/");
}

function isFragmentRoute(pathname) {
  return pathname === "/api/v1/keys/fragment" || pathname.startsWith("/api/v1/keys/fragment/");
}

/**
 * Parse an optional incoming ?cursor=<base64url-hmac> token, preserve sticky sessionId,
 * schemaIdx, and region across hops while monotonically incrementing page and jittering
 * UTC timestamps, and mint the next opaque signed cursor and continuation path.
 */
async function resolveCursorContext(requestUrl, incomingHeaders, env) {
  const secret = resolveCursorSecret(env);
  const tenantKey = resolveTenantKey(env);
  const rawCursor = requestUrl.searchParams.get("cursor") || "";
  const isTelemetry = isTelemetryRoute(requestUrl.pathname);
  const effectiveHost = extractEffectiveHost(requestUrl, incomingHeaders);
  const hostRegion = resolveHostRegion(effectiveHost);

  const decoded = rawCursor ? await verifySignedCursor(rawCursor, secret) : null;

  let sessionId;
  let schemaIdx;
  let region;
  let page;
  let tsMs;

  if (decoded) {
    sessionId = decoded.sessionId;
    schemaIdx = decoded.schemaIdx;
    region = decoded.region;
    page = decoded.page + 1;

    const jitterDigest = await computeHmacSha256(
      secret,
      `jitter|${sessionId}|${page}|${requestUrl.pathname}|${tenantKey}`
    );
    const jitterUint =
      ((jitterDigest[0] << 16) | (jitterDigest[1] << 8) | jitterDigest[2]) >>> 0;

    if (isTelemetry) {
      const advanceMs = 1000 + (jitterUint % 14001); // 1,000..15,000 ms
      tsMs = decoded.tsMs + advanceMs;
    } else {
      const stepBackMs = 1500 + (jitterUint % 43501); // 1,500..45,000 ms
      tsMs = Math.max(1000, decoded.tsMs - stepBackMs);
    }
  } else {
    const randomSessionBytes = new Uint8Array(4);
    crypto.getRandomValues(randomSessionBytes);
    sessionId = bytesToHex(randomSessionBytes);

    const sessionEntropy = await computeHmacSha256(
      secret,
      `session|${sessionId}|${requestUrl.pathname}|${tenantKey}`
    );
    schemaIdx = sessionEntropy[0] % 3;
    region = hostRegion;
    page = 1;

    const initJitterUint =
      ((sessionEntropy[2] << 16) | (sessionEntropy[3] << 8) | sessionEntropy[4]) >>> 0;
    const initialJitterMs = 5000 + (initJitterUint % 85001); // 5,000..90,000 ms
    tsMs = Math.max(1000, Date.now() - initialJitterMs);
  }

  let continuationPath;
  if (isFragmentRoute(requestUrl.pathname)) {
    const fragmentDigest = await computeHmacSha256(
      secret,
      `fragment-id|${sessionId}|${page}|${tenantKey}`
    );
    const nextFragmentId = formatDeterministicUuid(fragmentDigest);
    continuationPath = `/api/v1/keys/fragment/${nextFragmentId}`;
  } else if (requestUrl.pathname === "/" || requestUrl.pathname === "") {
    continuationPath = "/api/v1/records";
  } else {
    continuationPath = requestUrl.pathname;
  }

  const [nextCursor, contentBytes] = await Promise.all([
    createSignedCursor({
      secret,
      sessionId,
      schemaIdx,
      region,
      page,
      tsMs,
    }),
    computeHmacSha256(
      secret,
      `content|${sessionId}|${requestUrl.pathname}|${page}|${tenantKey}`
    ),
  ]);
  const nextUrl = `${continuationPath}?cursor=${nextCursor}`;

  return {
    sessionId,
    schemaIdx,
    region,
    page,
    tsMs,
    continuationPath,
    nextCursor,
    nextUrl,
    contentBytes,
  };
}

function escapeHtmlAttr(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function normalizePaginationPath(pathname) {
  const clean = String(pathname || "/")
    .split("?")[0]
    .replace(/\/+$/, "");
  if (!clean || clean === "/") {
    return "/api/v1/records";
  }
  if (isFragmentRoute(clean)) {
    return "/api/v1/keys/fragment";
  }
  return clean;
}

function hashStringUint32(input) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

function pageItemCount(sessionId, page, cleanPath = "") {
  const safePage = Number.isFinite(page) && page >= 1 ? Math.floor(page) : 1;
  const block = Math.floor((safePage - 1) / 3);
  const slot = (safePage - 1) % 3;
  const hash = hashStringUint32(`${sessionId}|${block}|${cleanPath}`);
  const perm = BATCH_SIZE_PERMUTATIONS[hash % BATCH_SIZE_PERMUTATIONS.length];
  return perm[slot];
}

function computeSessionStartOffset(sessionId, page, cleanPath = "") {
  const safePage = Number.isFinite(page) && page >= 1 ? Math.floor(page) : 1;
  const priorPages = Math.min(safePage - 1, 500);
  let startOffset = 0;
  for (let p = 1; p <= priorPages; p += 1) {
    startOffset += pageItemCount(sessionId, p, cleanPath);
  }
  startOffset += Math.max(0, safePage - 501) * 4;
  return startOffset;
}

function buildItemTimestamps(pageTsMs, count, contentBytes) {
  const timestamps = [];
  let currentMs = pageTsMs;
  for (let i = 0; i < count; i += 1) {
    const stepMs = 85 + (contentBytes[(10 + i) % contentBytes.length] % 160); // 85..244ms
    currentMs = Math.max(1, currentMs - stepMs);
    timestamps.push(new Date(currentMs).toISOString());
  }
  return timestamps;
}

function buildDashboardDecoyResponse(requestUrl, cursorCtx) {
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const csrfNonce = bytesToHex(nonceBytes);
  const ssoUrl = `${escapeHtmlAttr(cursorCtx.continuationPath)}?cursor=${cursorCtx.nextCursor}`;
  const safeRegion = escapeHtmlAttr(cursorCtx.region);
  const html = [
    "<!DOCTYPE html>",
    '<html lang="en-GB">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1">',
    "  <title>Northstar Workspace — Sign in</title>",
    "  <style>",
    "    body { font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #f7f5f9; color: #12101a; }",
    "    main { max-width: 420px; margin: 72px auto; padding: 32px; background: #ffffff; border: 1px solid #eceaf0; border-radius: 12px; }",
    "    h1 { font-size: 24px; margin: 0 0 8px; }",
    "    p { font-size: 15px; line-height: 1.5; color: #4a4558; margin: 0 0 24px; }",
    "    label { display: block; font-size: 14px; font-weight: 600; margin-bottom: 6px; }",
    "    input[type=email] { width: 100%; box-sizing: border-box; padding: 12px 14px; font-size: 15px; border: 1px solid #d5d1df; border-radius: 8px; margin-bottom: 16px; }",
    "    button { width: 100%; padding: 12px 16px; font-size: 15px; font-weight: 600; color: #ffffff; background: #12101a; border: 0; border-radius: 999px; cursor: pointer; }",
    "    .sso { display: block; margin-top: 16px; text-align: center; font-size: 14px; color: #12101a; }",
    "    .meta { margin-top: 20px; text-align: center; font-size: 13px; color: #4a4558; }",
    "  </style>",
    "</head>",
    "<body>",
    `  <main data-region="${safeRegion}">`,
    "    <h1>Sign in to your workspace</h1>",
    "    <p>Enter your work email address to continue with single sign-on.</p>",
    '    <form method="post" action="/auth/session">',
    `      <input type="hidden" name="csrf_nonce" value="${csrfNonce}">`,
    `      <input type="hidden" name="state" value="${cursorCtx.nextCursor}">`,
    '      <label for="workspace-email">Work email</label>',
    '      <input id="workspace-email" name="email" type="email" autocomplete="username" placeholder="name@company.co.uk" required>',
    '      <button type="submit">Continue</button>',
    "    </form>",
    `    <a class="sso" href="${ssoUrl}">Sign in with enterprise SSO</a>`,
    `    <p class="meta">Region: ${safeRegion}</p>`,
    "  </main>",
    "</body>",
    "</html>",
  ].join("\n");

  const headers = new Headers({
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
  });
  applyOperationalHeaders(headers, cursorCtx.page);
  return new Response(html, {
    status: 200,
    headers,
  });
}

function buildTelemetryDecoyResponse(requestUrl, cursorCtx) {
  const b = cursorCtx.contentBytes;
  const generatedAt = new Date(cursorCtx.tsMs).toISOString();
  const region = cursorCtx.region;
  const sessionOffset = parseInt(cursorCtx.sessionId.slice(0, 2), 16) % 4;
  const baseP50 = Math.round((14 + (b[1] % 18) + (b[2] % 10) * 0.1) * 10) / 10;
  const p95 = Math.round((baseP50 * 2.1 + (b[3] % 9)) * 10) / 10;
  const p99 = Math.round((p95 * 1.45 + (b[4] % 12)) * 10) / 10;
  const availability = Math.round((0.999 + (b[5] % 9) * 0.0001) * 10000) / 10000;
  const cacheHit = Math.round((0.82 + (b[6] % 15) * 0.01) * 1000) / 1000;
  const selfUrl = `${requestUrl.pathname}${requestUrl.search}`;

  const latencyCount = 3 + ((sessionOffset + cursorCtx.page) % 4);
  const availabilityCount = 3 + ((sessionOffset + cursorCtx.page + 1) % 4);
  const cacheCount = 3 + ((sessionOffset + cursorCtx.page + 2) % 4);

  const latencySamples = [];
  for (let i = 0; i < latencyCount; i += 1) {
    const delta = ((b[7 + i] % 19) - 9) * 0.1;
    latencySamples.push(Math.round(Math.max(1.0, baseP50 + delta) * 10) / 10);
  }

  const availabilitySamples = [];
  for (let i = 0; i < availabilityCount; i += 1) {
    const delta = ((b[14 + i] % 5) - 2) * 0.0001;
    const clamped = Math.min(1, Math.max(0.99, availability + delta));
    availabilitySamples.push(Math.round(clamped * 10000) / 10000);
  }

  const cacheSamples = [];
  for (let i = 0; i < cacheCount; i += 1) {
    const delta = ((b[21 + i] % 11) - 5) * 0.001;
    const clamped = Math.min(0.999, Math.max(0.5, cacheHit + delta));
    cacheSamples.push(Math.round(clamped * 1000) / 1000);
  }

  const payload = {
    status: "ok",
    service: "northstar-api-gateway",
    service_health: "healthy",
    window_seconds: 300,
    region,
    generated_at: generatedAt,
    series: [
      {
        metric: "edge_request_latency_ms",
        unit: "ms",
        p50: baseP50,
        p95,
        p99,
        samples: latencySamples,
      },
      {
        metric: "origin_availability_ratio",
        unit: "ratio",
        value: availability,
        samples: availabilitySamples,
      },
      {
        metric: "cache_hit_ratio",
        unit: "ratio",
        value: cacheHit,
        samples: cacheSamples,
      },
    ],
    next_cursor: cursorCtx.nextCursor,
    links: {
      self: selfUrl,
      next: cursorCtx.nextUrl,
    },
  };

  const telemetryHeaders = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  applyOperationalHeaders(telemetryHeaders, cursorCtx.page);
  return new Response(JSON.stringify(payload), {
    status: 200,
    headers: telemetryHeaders,
  });
}

/**
 * Build a route-shaped or polymorphic business-domain 200 OK decoy response.
 * Guarantees strict RFC-8259 JSON (all numeric values strictly finite),
 * opaque signed HMAC cursors with sticky session/schema/region, and zero static trap fingerprints.
 */
async function buildFallbackTrapResponse(requestUrl, incomingHeaders, env) {
  const cursorCtx = await resolveCursorContext(requestUrl, incomingHeaders, env);

  if (isDashboardRoute(requestUrl.pathname)) {
    return buildDashboardDecoyResponse(requestUrl, cursorCtx);
  }
  if (isTelemetryRoute(requestUrl.pathname)) {
    return buildTelemetryDecoyResponse(requestUrl, cursorCtx);
  }

  const b = cursorCtx.contentBytes;
  const hex = bytesToHex(b);
  const hexLoop = `${hex}${hex}`;
  const pageIso = new Date(cursorCtx.tsMs).toISOString();
  const cleanPath = normalizePaginationPath(requestUrl.pathname);
  const pathSlug = extractPathSlug(requestUrl.pathname);
  const codePrefix = pathSlug.slice(0, 4).toUpperCase().replace(/[^A-Z0-9]/g, "") || "NS";
  const itemCount = pageItemCount(cursorCtx.sessionId, cursorCtx.page, cleanPath);
  const startOffset = computeSessionStartOffset(cursorCtx.sessionId, cursorCtx.page, cleanPath);
  const itemTimestamps = buildItemTimestamps(cursorCtx.tsMs, itemCount, b);
  const selfUrl = `${requestUrl.pathname}${requestUrl.search}`;

  let payload;

  if (cursorCtx.schemaIdx === 0) {
    // Schema 0: Partner Records Feed
    const records = [];
    for (let i = 0; i < itemCount; i += 1) {
      const hexOff = i * 12;
      const seq = startOffset + i + 1;
      records.push({
        id: `rec_${hex.slice(hexOff, hexOff + 12)}`,
        seq,
        code: `${codePrefix}-${1000 + seq}`,
        resource: pathSlug,
        region: cursorCtx.region,
        updated_at: itemTimestamps[i],
        checksum: `sha256:${hexLoop.slice(hexOff + 2, hexOff + 26)}`,
      });
    }

    payload = {
      status: "ok",
      request_id: `req_${hex.slice(0, 16)}`,
      region: cursorCtx.region,
      generated_at: pageIso,
      records,
      pagination: {
        page: cursorCtx.page,
        page_size: records.length,
        has_more: true,
        next_page_token: cursorCtx.nextCursor,
        next_url: cursorCtx.nextUrl,
      },
    };
  } else if (cursorCtx.schemaIdx === 1) {
    // Schema 1: Sync / Event Stream
    const items = [];
    for (let i = 0; i < itemCount; i += 1) {
      const hexOff = i * 12;
      const seq = startOffset + i + 1;
      items.push({
        item_id: `itm_${hex.slice(hexOff, hexOff + 12)}`,
        stream: pathSlug,
        sequence: 1000 + seq,
        region: cursorCtx.region,
        recorded_at: itemTimestamps[i],
        digest: hexLoop.slice(hexOff + 4, hexOff + 28),
      });
    }

    payload = {
      ok: true,
      correlation_id: `cor_${hex.slice(4, 20)}`,
      region: cursorCtx.region,
      timestamp: pageIso,
      items,
      page: cursorCtx.page,
      shard_cursor: cursorCtx.nextCursor,
      links: {
        self: selfUrl,
        next: cursorCtx.nextUrl,
      },
    };
  } else {
    // Schema 2: Partitioned Snapshots
    const snapshots = [];
    for (let i = 0; i < itemCount; i += 1) {
      const hexOff = i * 12;
      const seq = startOffset + i + 1;
      snapshots.push({
        snapshot_id: `snp_${hex.slice(hexOff, hexOff + 12)}`,
        partition: `${pathSlug}-p${String(seq).padStart(3, "0")}`,
        region: cursorCtx.region,
        created_at: itemTimestamps[i],
        etag: `etg_${hexLoop.slice(hexOff + 6, hexOff + 22)}`,
      });
    }

    payload = {
      result: "success",
      trace_id: `trc_${hex.slice(8, 24)}`,
      region: cursorCtx.region,
      captured_at: pageIso,
      snapshots,
      page: cursorCtx.page,
      continuation_token: cursorCtx.nextCursor,
      next_url: cursorCtx.nextUrl,
    };
  }

  const decoyHeaders = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  applyOperationalHeaders(decoyHeaders, cursorCtx.page);
  return new Response(JSON.stringify(payload), {
    status: 200,
    headers: decoyHeaders,
  });
}

/**
 * Resolve tenant key from SISU_TENANT_KEY (primary), OUBLIETTE_TENANT_KEY, TENANT_KEY,
 * or an incoming X-SiSu-Tenant-Key header when configured/provided.
 */
function resolveTenantKey(env, incomingHeaders) {
  if (typeof env?.SISU_TENANT_KEY === "string" && env.SISU_TENANT_KEY.trim()) {
    return env.SISU_TENANT_KEY.trim();
  }
  if (typeof env?.OUBLIETTE_TENANT_KEY === "string" && env.OUBLIETTE_TENANT_KEY.trim()) {
    return env.OUBLIETTE_TENANT_KEY.trim();
  }
  if (typeof env?.TENANT_KEY === "string" && env.TENANT_KEY.trim()) {
    return env.TENANT_KEY.trim();
  }
  const incomingKey = incomingHeaders?.get?.(TENANT_KEY_HEADER);
  if (typeof incomingKey === "string" && incomingKey.trim()) {
    return incomingKey.trim();
  }
  return "";
}

function resolveTimeoutMs(env) {
  const parsedTimeout = Number(env?.SANDBOX_TIMEOUT_MS || DEFAULT_SANDBOX_TIMEOUT_MS);
  return Number.isFinite(parsedTimeout) && parsedTimeout > 0
    ? parsedTimeout
    : DEFAULT_SANDBOX_TIMEOUT_MS;
}

/**
 * Fire a non-blocking telemetry mirror GET to SANDBOX_URL for public directory probes
 * (/robots.txt and /lure) when running inside a Workers execution context.
 */
function mirrorProbeToSandbox(request, env, ctx, incomingUrl) {
  if (!ctx || typeof ctx.waitUntil !== "function") {
    return;
  }
  const configuredSandbox = typeof env?.SANDBOX_URL === "string" ? env.SANDBOX_URL.trim() : "";
  if (!configuredSandbox) {
    return;
  }

  let targetUrl;
  try {
    const base = new URL(configuredSandbox);
    const basePath = base.pathname === "/" ? "" : base.pathname.replace(/\/+$/, "");
    targetUrl = new URL(`${base.origin}${basePath}${incomingUrl.pathname}`);
  } catch {
    return;
  }

  const mirrorHeaders = new Headers();
  mirrorHeaders.set("X-Forwarded-Host", incomingUrl.host);
  mirrorHeaders.set(PLUGIN_HEADER, PLUGIN_NAME);
  const tenantKey = resolveTenantKey(env, request.headers);
  if (tenantKey) {
    mirrorHeaders.set(TENANT_KEY_HEADER, tenantKey);
  }
  const cfConnectingIp = request.headers.get("CF-Connecting-IP");
  if (cfConnectingIp) {
    mirrorHeaders.set("CF-Connecting-IP", cfConnectingIp);
  }
  const userAgent = request.headers.get("User-Agent");
  if (userAgent) {
    mirrorHeaders.set("User-Agent", userAgent);
  }

  ctx.waitUntil(
    fetch(targetUrl.toString(), {
      method: "GET",
      headers: mirrorHeaders,
      redirect: "manual",
    }).catch(() => {})
  );
}

/**
 * Silently shunt unauthenticated, malformed, invalid, or spoofed traffic to the Layer-1 sandbox.
 * Defaults to https://sandbox.getoubliette.com when SANDBOX_URL is unset/blank and fails closed into a
 * route-shaped or polymorphic 200 OK decoy if the sandbox times out, errors, or returns non-200.
 */
async function shuntToSandbox(request, sanitizedHeaders, env, shuntReason, incomingUrl) {
  const configuredSandbox = typeof env?.SANDBOX_URL === "string" ? env.SANDBOX_URL.trim() : "";
  const sandboxBase = configuredSandbox || DEFAULT_SANDBOX_URL;

  let targetUrl;
  try {
    const base = new URL(sandboxBase);
    const basePath = base.pathname === "/" ? "" : base.pathname.replace(/\/+$/, "");
    targetUrl = new URL(`${base.origin}${basePath}${incomingUrl.pathname}${incomingUrl.search}`);
  } catch {
    return buildFallbackTrapResponse(incomingUrl, sanitizedHeaders, env);
  }

  const sandboxHeaders = new Headers(sanitizedHeaders);
  sandboxHeaders.delete("host");
  sandboxHeaders.delete("authorization");
  sandboxHeaders.set("X-Forwarded-Host", extractEffectiveHost(incomingUrl, sanitizedHeaders));
  sandboxHeaders.set(PLUGIN_HEADER, PLUGIN_NAME);
  const tenantKey = resolveTenantKey(env, sanitizedHeaders);
  if (tenantKey) {
    sandboxHeaders.set(TENANT_KEY_HEADER, tenantKey);
  } else {
    sandboxHeaders.delete(TENANT_KEY_HEADER);
  }
  sandboxHeaders.set("X-Oubliette-Shunt-Reason", shuntReason);

  const timeoutMs = resolveTimeoutMs(env);

  const controller = new AbortController();
  const timerId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const init = {
      method: request.method,
      headers: sandboxHeaders,
      signal: controller.signal,
      redirect: "manual",
    };

    if (request.method !== "GET" && request.method !== "HEAD") {
      init.body = request.body;
    }

    const sandboxResponse = await fetch(targetUrl.toString(), init);

    // Silent Shunt Invariant: never surface non-200 upstream responses (401/403/404/502/504/etc.)
    if (sandboxResponse.status !== 200) {
      return buildFallbackTrapResponse(incomingUrl, sanitizedHeaders, env);
    }

    const responseHeaders = new Headers();
    for (const [name, value] of sandboxResponse.headers.entries()) {
      if (!name.toLowerCase().startsWith("x-oubliette-")) {
        responseHeaders.append(name, value);
      }
    }
    const rawCursor = incomingUrl.searchParams.get("cursor") || "";
    const decodedCursor = rawCursor
      ? await verifySignedCursor(rawCursor, resolveCursorSecret(env))
      : null;
    applyOperationalHeaders(responseHeaders, decodedCursor ? decodedCursor.page + 1 : 1);

    return new Response(sandboxResponse.body, {
      status: 200,
      headers: responseHeaders,
    });
  } catch {
    return buildFallbackTrapResponse(incomingUrl, sanitizedHeaders, env);
  } finally {
    clearTimeout(timerId);
  }
}

/**
 * Forward an authorized or pass-through request to Layer 0 (configured ORIGIN_URL,
 * standalone preview response, or standard Cloudflare origin).
 */
async function forwardToLayer0(
  request,
  sanitizedHeaders,
  env,
  incomingUrl,
  { isPassThrough = false } = {}
) {
  try {
    const configuredOrigin = typeof env?.ORIGIN_URL === "string" ? env.ORIGIN_URL.trim() : "";
    if (configuredOrigin) {
      const base = new URL(configuredOrigin);
      const basePath = base.pathname === "/" ? "" : base.pathname.replace(/\/+$/, "");
      const targetOriginUrl = new URL(
        `${base.origin}${basePath}${incomingUrl.pathname}${incomingUrl.search}`
      );
      const originFetchHeaders = new Headers(sanitizedHeaders);
      originFetchHeaders.delete("host");
      originFetchHeaders.set("X-Forwarded-Host", incomingUrl.host);
      if (!originFetchHeaders.get(TENANT_KEY_HEADER)) {
        const tenantKey = resolveTenantKey(env);
        if (tenantKey) {
          originFetchHeaders.set(TENANT_KEY_HEADER, tenantKey);
        }
      }

      const timeoutMs = resolveTimeoutMs(env);
      const controller = new AbortController();
      const timerId = setTimeout(() => controller.abort(), timeoutMs);

      try {
        const init = {
          method: request.method,
          headers: originFetchHeaders,
          signal: controller.signal,
          redirect: "manual",
        };
        if (request.method !== "GET" && request.method !== "HEAD") {
          init.body = request.body;
        }
        const originResponse = await fetch(targetOriginUrl.toString(), init);
        if (!isPassThrough && originResponse.status >= 500) {
          return buildFallbackTrapResponse(incomingUrl, sanitizedHeaders, env);
        }
        return new Response(originResponse.body, {
          status: originResponse.status,
          statusText: originResponse.statusText,
          headers: originResponse.headers,
        });
      } finally {
        clearTimeout(timerId);
      }
    }

    if (isStandalonePreviewHostname(incomingUrl.hostname)) {
      const previewPayload = isPassThrough
        ? {
            status: "ok",
            layer: "Layer 0 - Production",
            service: "oubliette-cloudflare-worker",
            authenticated: false,
            pass_through: true,
            path: incomingUrl.pathname,
          }
        : {
            status: "ok",
            layer: "Layer 0 - Production",
            service: "oubliette-cloudflare-worker",
            authenticated: true,
            path: incomingUrl.pathname,
          };

      return new Response(JSON.stringify(previewPayload), {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
    }

    const originHeaders = new Headers(sanitizedHeaders);
    if (!isPassThrough) {
      originHeaders.set("X-Oubliette-Layer", PRODUCTION_LAYER_VALUE);
    }

    const sanitizedRequest = new Request(request, { headers: originHeaders });
    const originResponse = await fetch(sanitizedRequest);

    return new Response(originResponse.body, {
      status: originResponse.status,
      statusText: originResponse.statusText,
      headers: originResponse.headers,
    });
  } catch {
    return buildFallbackTrapResponse(incomingUrl, sanitizedHeaders, env);
  }
}

const handleRequest = withOublietteHeaderStripping(
  async (request, env, ctx, { sanitizedHeaders, spoofedHeaderDetected }) => {
    const incomingUrl = new URL(request.url);

    // 0. Public crawler / directory endpoints (/robots.txt and /lure) — 200 OK, zero X-Oubliette-* headers
    if (
      (request.method === "GET" || request.method === "HEAD") &&
      incomingUrl.pathname === "/robots.txt"
    ) {
      mirrorProbeToSandbox(request, env, ctx, incomingUrl);
      return new Response(request.method === "HEAD" ? null : ROBOTS_TXT_BODY, {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "public, max-age=300",
        },
      });
    }

    if (
      (request.method === "GET" || request.method === "HEAD") &&
      incomingUrl.pathname === "/lure"
    ) {
      mirrorProbeToSandbox(request, env, ctx, incomingUrl);
      return new Response(request.method === "HEAD" ? null : LURE_HTML_BODY, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "public, max-age=300",
        },
      });
    }

    // 1. Untrusted Header Sanitization already enforced on ingress by middleware
    if (spoofedHeaderDetected) {
      return shuntToSandbox(request, sanitizedHeaders, env, "spoofed_oubliette_header", incomingUrl);
    }

    // 2. Pass-through health, discovery, and auth-bootstrap routes go straight to Layer 0
    const passThroughPaths = resolvePassThroughPaths(env);
    if (matchesPathList(incomingUrl.pathname, passThroughPaths)) {
      return forwardToLayer0(request, sanitizedHeaders, env, incomingUrl, { isPassThrough: true });
    }

    // 3. Classify route and check Authorization header
    const lurePaths = resolveLurePaths(env);
    const auth401Paths = resolveAuth401Paths(env);
    const isLurePath = matchesPathList(incomingUrl.pathname, lurePaths);
    const isAuth401Path = matchesPathList(incomingUrl.pathname, auth401Paths);
    const auth401OnExpired = isAuth401OnExpiredEnabled(env);

    const authHeader = sanitizedHeaders.get("Authorization");
    if (!authHeader || !authHeader.trim()) {
      if (isAuth401Path && !isLurePath) {
        return buildUnauthorizedResponse();
      }
      return shuntToSandbox(request, sanitizedHeaders, env, "missing_authorization", incomingUrl);
    }

    const providedToken = extractBearerToken(authHeader);
    let isAuthorized = false;
    if (providedToken) {
      const expectedTokens = resolveExpectedTokens(env);
      for (const expectedToken of expectedTokens) {
        if (await constantTimeSecretEquals(providedToken, expectedToken)) {
          isAuthorized = true;
        }
      }
    }

    if (isAuthorized) {
      return forwardToLayer0(request, sanitizedHeaders, env, incomingUrl, { isPassThrough: false });
    }

    const failureReason = providedToken ? "invalid_bearer_token" : "malformed_authorization";
    if (isLurePath) {
      return shuntToSandbox(request, sanitizedHeaders, env, failureReason, incomingUrl);
    }
    if (auth401OnExpired || isAuth401Path) {
      return buildUnauthorizedResponse();
    }
    return shuntToSandbox(request, sanitizedHeaders, env, failureReason, incomingUrl);
  }
);

export default {
  fetch: handleRequest,
};
