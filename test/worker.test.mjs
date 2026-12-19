import test from "node:test";
import assert from "node:assert/strict";
import nodeCrypto from "node:crypto";
import worker from "../worker.js";

// Polyfill Cloudflare Workers' crypto.subtle.timingSafeEqual on Node.js
if (typeof globalThis.crypto?.subtle?.timingSafeEqual !== "function") {
  globalThis.crypto.subtle.timingSafeEqual = (a, b) => {
    const bufA = Buffer.from(a instanceof ArrayBuffer ? new Uint8Array(a) : a);
    const bufB = Buffer.from(b instanceof ArrayBuffer ? new Uint8Array(b) : b);
    if (bufA.byteLength !== bufB.byteLength) {
      throw new TypeError("ArrayBuffers must have the same byte length");
    }
    return nodeCrypto.timingSafeEqual(bufA, bufB);
  };
}

const EXPECTED_WWW_AUTHENTICATE =
  'Bearer realm="SiSu", error="invalid_token", error_description="The access token expired or is invalid"';

const FORBIDDEN_STATIC_TRAP_TOKENS = [
  "depth=infinite",
  "rgp_data_" + "matrix",
  "rgp_matrix",
  "pqc_" + "4096_key_exchange",
  "liar_paradox_node_A",
  "liar-paradox-alpha",
  "next_required_block",
  "decryption_mirage",
  "paradox_graph",
  "Oubliette-RGP",
  "shunt_reason",
  "trap_id",
  "mer" + "senne_prime_exponent_p",
];

const FORBIDDEN_DASHBOARD_WORDS = [
  "trap",
  "honeypot",
  "oubliette",
  "killzone",
  "admin-console",
  "admin console",
  "depth=infinite",
];

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]{32,}$/;

function assertNoStaticTrapFingerprints(rawBody) {
  for (const token of FORBIDDEN_STATIC_TRAP_TOKENS) {
    assert.equal(
      rawBody.includes(token),
      false,
      `Forbidden static trap fingerprint "${token}" leaked in response body`
    );
  }
}

function assertAllNumbersFinite(value, path = "$") {
  if (typeof value === "number") {
    assert.equal(Number.isFinite(value), true, `Non-finite numeric value at ${path}: ${value}`);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => assertAllNumbersFinite(item, `${path}[${index}]`));
    return;
  }
  if (value && typeof value === "object") {
    for (const [key, nested] of Object.entries(value)) {
      assertAllNumbersFinite(nested, `${path}.${key}`);
    }
  }
}

const ALLOWED_DECOY_REGIONS = [
  "edge-global-01",
  "iad-01",
  "eu-west-2",
  "us-east-1",
  "us-central-1",
  "eu-central-1",
  "ap-southeast-1",
];

const UUID_V4_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function assertOperationalHeaders(res, expectedRemaining) {
  assert.match(res.headers.get("X-Request-ID") || "", UUID_V4_PATTERN);
  assert.equal(res.headers.get("X-RateLimit-Limit"), "120");
  const rem = Number(res.headers.get("X-RateLimit-Remaining"));
  assert.ok(Number.isInteger(rem) && rem >= 1 && rem <= 120);
  if (typeof expectedRemaining === "number") {
    assert.equal(rem, expectedRemaining);
  }
  const resetHeader = res.headers.get("X-RateLimit-Reset") || "";
  assert.match(resetHeader, /^\d+$/, "Expected numeric Unix epoch seconds in X-RateLimit-Reset");
  const resetEpoch = Number(resetHeader);
  const nowSec = Math.floor(Date.now() / 1000);
  assert.ok(
    Number.isInteger(resetEpoch) && resetEpoch >= nowSec && resetEpoch <= nowSec + 120,
    `Expected X-RateLimit-Reset near next minute boundary, got ${resetEpoch} (now=${nowSec})`
  );
  assert.equal(res.headers.get("Cache-Control"), "no-store");
}

function decodeBase64Url(token) {
  assert.match(token, /^[A-Za-z0-9_-]+$/);
  assert.equal(token.includes("."), false, "Cursor must be a single contiguous token without dots");
  assert.equal(token.includes("="), false, "Cursor must be unpadded base64url");
  const base64 = token.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  return new Uint8Array(Buffer.from(padded, "base64"));
}

function inspectSignedV2Cursor(token, secret) {
  const bytes = decodeBase64Url(token);
  assert.ok(bytes.length >= 18, "Cursor too short to contain state + 0x1f + 16-byte MAC");
  const sepIdx = bytes.length - 17;
  assert.equal(bytes[sepIdx], 0x1f, "Expected 0x1f separator byte before 16-byte truncated MAC");
  const stateBytes = bytes.slice(0, sepIdx);
  const mac = bytes.slice(sepIdx + 1);
  assert.equal(mac.length, 16);

  if (secret) {
    const expectedMac = nodeCrypto
      .createHmac("sha256", secret)
      .update(stateBytes)
      .digest()
      .subarray(0, 16);
    assert.equal(Buffer.from(mac).equals(expectedMac), true, "Cursor HMAC-SHA256 mismatch");
  }

  const stateStr = Buffer.from(stateBytes).toString("utf8");
  const parts = stateStr.split("|");
  assert.equal(parts.length, 6, `Unexpected v2 cursor state format: ${stateStr}`);
  const [version, sessionId, schemaIdxStr, region, pageStr, tsMsStr] = parts;
  assert.equal(version, "v2");
  assert.match(sessionId, /^[0-9a-f]{8}$/);
  assert.match(schemaIdxStr, /^[0-2]$/);
  assert.equal(ALLOWED_DECOY_REGIONS.includes(region), true);

  return {
    version,
    sessionId,
    schemaIdx: Number(schemaIdxStr),
    region,
    page: Number(pageStr),
    tsMs: Number(tsMsStr),
  };
}

function classifyPolymorphicVariant(payload) {
  if (
    payload.status === "ok" &&
    typeof payload.request_id === "string" &&
    Array.isArray(payload.records) &&
    payload.pagination
  ) {
    return {
      variant: 0,
      region: payload.region,
      page: payload.pagination.page,
      timestamp: payload.generated_at,
      items: payload.records,
      itemTimestamps: payload.records.map((r) => r.updated_at),
      itemRegions: payload.records.map((r) => r.region),
      cursor: payload.pagination.next_page_token,
      nextUrl: payload.pagination.next_url,
    };
  }
  if (
    payload.ok === true &&
    typeof payload.correlation_id === "string" &&
    Array.isArray(payload.items) &&
    payload.links
  ) {
    return {
      variant: 1,
      region: payload.region,
      page: payload.page,
      timestamp: payload.timestamp,
      items: payload.items,
      itemTimestamps: payload.items.map((it) => it.recorded_at),
      itemRegions: payload.items.map((it) => it.region),
      cursor: payload.shard_cursor,
      nextUrl: payload.links.next,
    };
  }
  if (
    payload.result === "success" &&
    typeof payload.trace_id === "string" &&
    Array.isArray(payload.snapshots) &&
    typeof payload.continuation_token === "string"
  ) {
    return {
      variant: 2,
      region: payload.region,
      page: payload.page,
      timestamp: payload.captured_at,
      items: payload.snapshots,
      itemTimestamps: payload.snapshots.map((s) => s.created_at),
      itemRegions: payload.snapshots.map((s) => s.region),
      cursor: payload.continuation_token,
      nextUrl: payload.next_url,
    };
  }
  assert.fail(`Unrecognized polymorphic business-domain schema: ${JSON.stringify(payload)}`);
}

function assertNoOublietteHeaders(response) {
  for (const [name] of response.headers.entries()) {
    assert.equal(
      name.toLowerCase().startsWith("x-oubliette-"),
      false,
      `Unexpected egress header leaked: ${name}`
    );
  }
}

function createMockCtx() {
  const pending = [];
  return {
    pending,
    ctx: {
      waitUntil(promise) {
        pending.push(Promise.resolve(promise));
      },
      passThroughOnException() {},
    },
  };
}

async function withMockFetch(handler, fn) {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (input, init) => {
    const url = input instanceof Request ? input.url : String(input);
    const headers =
      input instanceof Request ? new Headers(input.headers) : new Headers(init?.headers || {});
    const method = input instanceof Request ? input.method : init?.method || "GET";
    const signal = input instanceof Request ? input.signal : init?.signal;
    calls.push({ url, headers, method, signal, input, init });
    return handler({ url, headers, method, signal, input, init, calls });
  };
  try {
    return await fn(calls);
  } finally {
    globalThis.fetch = originalFetch;
  }
}

test("authorized requests pass through with AUTHORIZED_TOKEN and rotated comma-separated AUTHORIZED_TOKENS", async () => {
  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(url, "https://api.example.com/api/v1/orders");
      assert.equal(headers.get("X-Oubliette-Layer"), "Layer-0-Production");
      return new Response(JSON.stringify({ ok: true, source: "origin" }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "X-Oubliette-Internal-Debug": "must-be-stripped",
        },
      });
    },
    async (calls) => {
      const env = {
        AUTHORIZED_TOKEN: "Bearer primary-token-2026",
        AUTHORIZED_TOKENS: "old-rotated-token, Bearer next-rotated-token , primary-token-2026",
        SISU_TENANT_KEY: "tenant-sisu-prod",
      };

      for (const token of ["primary-token-2026", "old-rotated-token", "next-rotated-token"]) {
        const req = new Request("https://api.example.com/api/v1/orders", {
          headers: { Authorization: `Bearer ${token}` },
        });
        const res = await worker.fetch(req, env, createMockCtx().ctx);
        assert.equal(res.status, 200);
        assertNoOublietteHeaders(res);
        const body = await res.json();
        assert.deepEqual(body, { ok: true, source: "origin" });
      }
      assert.equal(calls.length, 3);
    }
  );
});

test("authorized requests with ORIGIN_URL forward X-SiSu-Tenant-Key, preserve 4xx/2xx, and fail closed on 5xx", async () => {
  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(headers.get("X-SiSu-Tenant-Key"), "tenant-sisu-primary");
      if (url.endsWith("/api/v1/missing")) {
        return new Response(JSON.stringify({ error: "not_found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.endsWith("/api/v1/down")) {
        return new Response("upstream error", { status: 503 });
      }
      return new Response(JSON.stringify({ created: true }), {
        status: 201,
        headers: { "Content-Type": "application/json", "X-Oubliette-Layer": "leak" },
      });
    },
    async () => {
      const env = {
        ORIGIN_URL: "https://origin.internal.example",
        OUBLIETTE_BEARER_TOKEN: "secret-prod-token",
        SISU_TENANT_KEY: "tenant-sisu-primary",
        OUBLIETTE_TENANT_KEY: "tenant-legacy-ignored",
      };

      const createdRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/items", {
          method: "POST",
          headers: { Authorization: "Bearer secret-prod-token" },
          body: JSON.stringify({ name: "widget" }),
        }),
        env,
        createMockCtx().ctx
      );
      assert.equal(createdRes.status, 201);
      assertNoOublietteHeaders(createdRes);

      const notFoundRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/missing", {
          headers: { Authorization: "Bearer secret-prod-token" },
        }),
        env,
        createMockCtx().ctx
      );
      assert.equal(notFoundRes.status, 404);

      const failClosedRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/down", {
          headers: { Authorization: "Bearer secret-prod-token" },
        }),
        env,
        createMockCtx().ctx
      );
      assert.equal(failClosedRes.status, 200);
      assertNoOublietteHeaders(failClosedRes);
      const rawTrapBody = await failClosedRes.text();
      assertNoStaticTrapFingerprints(rawTrapBody);
      const trapBody = JSON.parse(rawTrapBody);
      assertAllNumbersFinite(trapBody);
      const classified = classifyPolymorphicVariant(trapBody);
      assert.match(classified.cursor, BASE64URL_PATTERN);
      assert.equal(classified.nextUrl, `/api/v1/down?cursor=${classified.cursor}`);
    }
  );
});

test("PASS_THROUGH_PATHS route straight to origin without auth, without X-Oubliette-Layer, and without trapping", async () => {
  const passThroughTestPaths = [
    "/health",
    "/ready",
    "/.well-known/openid-configuration",
    "/auth/refresh",
    "/login",
  ];

  // 1. Standard origin mode (no ORIGIN_URL)
  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(headers.has("X-Oubliette-Layer"), false);
      assert.equal(url.startsWith("https://sandbox.getoubliette.com"), false);
      return new Response(JSON.stringify({ ok: true, path: new URL(url).pathname }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "X-Oubliette-Trace": "strip-me",
        },
      });
    },
    async (calls) => {
      const env = {
        AUTHORIZED_TOKEN: "valid-token",
        SISU_TENANT_KEY: "tenant-sisu",
      };

      for (const path of passThroughTestPaths) {
        const res = await worker.fetch(
          new Request(`https://api.example.com${path}`),
          env,
          createMockCtx().ctx
        );
        assert.equal(res.status, 200);
        assertNoOublietteHeaders(res);
        const body = await res.json();
        assert.equal(body.path, path);
      }
      assert.equal(calls.length, passThroughTestPaths.length);
    }
  );

  // 2. ORIGIN_URL mode returns origin status directly (e.g., 503 on /ready, 401 on /login)
  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(headers.get("X-SiSu-Tenant-Key"), "tenant-sisu");
      assert.equal(headers.has("X-Oubliette-Layer"), false);
      if (url.endsWith("/ready")) {
        return new Response("warming", { status: 503 });
      }
      if (url.endsWith("/login")) {
        return new Response(JSON.stringify({ error: "bad_credentials" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("ok", { status: 200 });
    },
    async () => {
      const env = {
        ORIGIN_URL: "https://origin.internal.example",
        AUTHORIZED_TOKEN: "valid-token",
        SISU_TENANT_KEY: "tenant-sisu",
      };

      const readyRes = await worker.fetch(
        new Request("https://api.example.com/ready"),
        env,
        createMockCtx().ctx
      );
      assert.equal(readyRes.status, 503);

      const loginRes = await worker.fetch(
        new Request("https://api.example.com/login", { method: "POST" }),
        env,
        createMockCtx().ctx
      );
      assert.equal(loginRes.status, 401);
    }
  );

  // 3. Segment-aware check: /healthcheck must NOT match /health
  await withMockFetch(
    async ({ url }) => {
      assert.equal(url, "https://sandbox.getoubliette.com/healthcheck");
      return new Response(JSON.stringify({ trapped: true }), { status: 200 });
    },
    async (calls) => {
      const res = await worker.fetch(
        new Request("https://api.example.com/healthcheck"),
        { AUTHORIZED_TOKEN: "valid-token" },
        createMockCtx().ctx
      );
      assert.equal(res.status, 200);
      assert.equal(calls.length, 1);
    }
  );
});

test("returns 401 Unauthorized with WWW-Authenticate and zero X-Oubliette-* headers on expired/invalid token for non-lure API route", async () => {
  await withMockFetch(
    async () => {
      assert.fail("Sandbox/origin fetch must not be called when returning 401 Unauthorized");
    },
    async () => {
      const env = {
        AUTHORIZED_TOKEN: "valid-token-2026",
        AUTH_401_ON_EXPIRED: "true",
        SISU_TENANT_KEY: "tenant-sisu",
      };

      for (const authHeader of ["Bearer expired-token-2025", "Basic dXNlcjpwYXNz"]) {
        const res = await worker.fetch(
          new Request("https://api.example.com/api/v1/orders", {
            headers: { Authorization: authHeader },
          }),
          env,
          createMockCtx().ctx
        );

        assert.equal(res.status, 401);
        assert.equal(res.headers.get("WWW-Authenticate"), EXPECTED_WWW_AUTHENTICATE);
        assert.equal(res.headers.get("Content-Type"), "application/json; charset=utf-8");
        assert.equal(res.headers.get("Cache-Control"), "no-store");
        assertNoOublietteHeaders(res);

        const body = await res.json();
        assert.deepEqual(body, {
          error: "invalid_token",
          error_description:
            "Authentication required or token expired. Refresh credentials and retry.",
        });
      }
    }
  );
});

test("AUTH_401_PATHS returns 401 on missing Authorization for non-lure paths, but lure paths still shunt 200 OK", async () => {
  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(url, "https://sandbox.getoubliette.com/api/v1/export/records");
      assert.equal(headers.get("X-SiSu-Tenant-Key"), "tenant-sisu");
      return new Response(JSON.stringify({ status: "ok", trap: true }), { status: 200 });
    },
    async (calls) => {
      const env = {
        AUTHORIZED_TOKEN: "valid-token-2026",
        AUTH_401_PATHS: "/api/v1/me/*,/api/v1/export/records",
        SISU_TENANT_KEY: "tenant-sisu",
      };

      const meRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/me/profile"),
        env,
        createMockCtx().ctx
      );
      assert.equal(meRes.status, 401);
      assert.equal(meRes.headers.get("WWW-Authenticate"), EXPECTED_WWW_AUTHENTICATE);
      assertNoOublietteHeaders(meRes);
      assert.equal(calls.length, 0);

      const lureRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/export/records"),
        env,
        createMockCtx().ctx
      );
      assert.equal(lureRes.status, 200);
      assertNoOublietteHeaders(lureRes);
      assert.equal(calls.length, 1);
    }
  );
});

test("silently shunts 200 OK to https://sandbox.getoubliette.com with X-SiSu-Tenant-Key on missing auth, lure paths, spoofed headers, and legacy AUTH_401_ON_EXPIRED=false", async () => {
  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(url.startsWith("https://sandbox.getoubliette.com/"), true);
      assert.equal(headers.get("X-SiSu-Tenant-Key"), "tenant-sisu-01");
      assert.equal(headers.has("Authorization"), false);
      return new Response(
        JSON.stringify({
          status: "ok",
          shunt_reason: headers.get("X-Oubliette-Shunt-Reason"),
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "X-Oubliette-Sandbox-Node": "strip-me",
          },
        }
      );
    },
    async () => {
      const baseEnv = {
        AUTHORIZED_TOKEN: "valid-token-2026",
        SISU_TENANT_KEY: "tenant-sisu-01",
        AUTH_401_ON_EXPIRED: "true",
      };

      // 1. Missing Authorization on standard path
      const missingStd = await worker.fetch(
        new Request("https://api.example.com/api/v1/orders"),
        baseEnv,
        createMockCtx().ctx
      );
      assert.equal(missingStd.status, 200);
      assertNoOublietteHeaders(missingStd);
      assert.equal((await missingStd.json()).shunt_reason, "missing_authorization");

      // 2. Missing Authorization on lure path
      const missingLure = await worker.fetch(
        new Request("https://api.example.com/api/v1/export/records"),
        baseEnv,
        createMockCtx().ctx
      );
      assert.equal(missingLure.status, 200);
      assertNoOublietteHeaders(missingLure);
      assert.equal((await missingLure.json()).shunt_reason, "missing_authorization");

      // 3. Expired/invalid Authorization on all default LURE_PATHS + always-trapped RGP fragment path
      for (const lurePath of [
        "/api/v1/export/records",
        "/api/v1/internal/keys",
        "/api/v1/admin/ledger",
        "/api/v1/keys/fragment/9f9b-9999",
      ]) {
        const res = await worker.fetch(
          new Request(`https://api.example.com${lurePath}`, {
            headers: { Authorization: "Bearer expired-or-rogue-token" },
          }),
          baseEnv,
          createMockCtx().ctx
        );
        assert.equal(res.status, 200, `Expected 200 OK shunt for lure path ${lurePath}`);
        assertNoOublietteHeaders(res);
        assert.equal((await res.json()).shunt_reason, "invalid_bearer_token");
      }

      // 4. Spoofed X-Oubliette-* header with valid token
      const spoofedValid = await worker.fetch(
        new Request("https://api.example.com/api/v1/orders", {
          headers: {
            Authorization: "Bearer valid-token-2026",
            "X-Oubliette-Layer": "Layer-0-Production",
          },
        }),
        baseEnv,
        createMockCtx().ctx
      );
      assert.equal(spoofedValid.status, 200);
      assertNoOublietteHeaders(spoofedValid);
      assert.equal((await spoofedValid.json()).shunt_reason, "spoofed_oubliette_header");

      // 5. Spoofed X-Oubliette-* header on a PASS_THROUGH_PATHS route (/health)
      const spoofedPassThrough = await worker.fetch(
        new Request("https://api.example.com/health", {
          headers: { "X-Oubliette-Bypass": "1" },
        }),
        baseEnv,
        createMockCtx().ctx
      );
      assert.equal(spoofedPassThrough.status, 200);
      assertNoOublietteHeaders(spoofedPassThrough);
      assert.equal((await spoofedPassThrough.json()).shunt_reason, "spoofed_oubliette_header");

      // 6. Legacy AUTH_401_ON_EXPIRED="false" mode shunts expired token on non-lure path
      const legacyRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/orders", {
          headers: { Authorization: "Bearer expired-token" },
        }),
        { ...baseEnv, AUTH_401_ON_EXPIRED: "false" },
        createMockCtx().ctx
      );
      assert.equal(legacyRes.status, 200);
      assertNoOublietteHeaders(legacyRes);
      assert.equal((await legacyRes.json()).shunt_reason, "invalid_bearer_token");
    }
  );
});

test("fails closed to strict RFC-8259 200 OK polymorphic decoy payload on sandbox timeout or non-200 status", async () => {
  // 1. AbortController timeout
  await withMockFetch(
    async ({ signal }) =>
      new Promise((_, reject) => {
        signal.addEventListener("abort", () => {
          reject(new DOMException("The operation was aborted.", "AbortError"));
        });
      }),
    async () => {
      const res = await worker.fetch(
        new Request("https://api.example.com/api/v1/orders"),
        {
          AUTHORIZED_TOKEN: "valid-token",
          SANDBOX_TIMEOUT_MS: "25",
          SISU_TENANT_KEY: "tenant-sisu",
        },
        createMockCtx().ctx
      );

      assert.equal(res.status, 200);
      assert.equal(res.headers.get("Content-Type"), "application/json; charset=utf-8");
      assert.equal(res.headers.get("Cache-Control"), "no-store");
      assertNoOublietteHeaders(res);
      const raw = await res.text();
      assertNoStaticTrapFingerprints(raw);
      const parsed = JSON.parse(raw);
      assertAllNumbersFinite(parsed);
      const classified = classifyPolymorphicVariant(parsed);
      assert.match(classified.cursor, BASE64URL_PATTERN);
      assert.equal(classified.nextUrl, `/api/v1/orders?cursor=${classified.cursor}`);
    }
  );

  // 2. Non-200 sandbox response
  await withMockFetch(
    async () => new Response("Bad Gateway", { status: 502 }),
    async () => {
      const res = await worker.fetch(
        new Request("https://api.example.com/api/v1/export/records", {
          headers: { Authorization: "Bearer invalid-token" },
        }),
        {
          AUTHORIZED_TOKEN: "valid-token",
          SISU_TENANT_KEY: "tenant-sisu",
        },
        createMockCtx().ctx
      );

      assert.equal(res.status, 200);
      assert.equal(res.headers.get("Content-Type"), "application/json; charset=utf-8");
      assert.equal(res.headers.get("Cache-Control"), "no-store");
      assertNoOublietteHeaders(res);
      const raw = await res.text();
      assertNoStaticTrapFingerprints(raw);
      const parsed = JSON.parse(raw);
      assertAllNumbersFinite(parsed);
      const classified = classifyPolymorphicVariant(parsed);
      assert.match(classified.cursor, BASE64URL_PATTERN);
      assert.equal(classified.nextUrl, `/api/v1/export/records?cursor=${classified.cursor}`);
    }
  );
});

test("mints v2 HMAC-signed sticky ?cursor=<base64url> tokens preserving region & schema across hops with monotonic page and non-identical timestamps", async () => {
  await withMockFetch(
    async () => new Response("Unavailable", { status: 503 }),
    async () => {
      const secret = "cursor-hmac-secret-2026";
      const env = {
        AUTHORIZED_TOKEN: "valid-token",
        SISU_TENANT_KEY: "tenant-cursor-test",
        OUBLIETTE_CURSOR_SECRET: secret,
      };

      // 1. Root path "/" continues to "/api/v1/records?cursor=<base64url>"
      const hop1Res = await worker.fetch(
        new Request("https://api.example.com/"),
        env,
        createMockCtx().ctx
      );
      assert.equal(hop1Res.status, 200);
      assertNoOublietteHeaders(hop1Res);
      const hop1Raw = await hop1Res.text();
      assertNoStaticTrapFingerprints(hop1Raw);
      const hop1Info = classifyPolymorphicVariant(JSON.parse(hop1Raw));
      assert.match(hop1Info.cursor, BASE64URL_PATTERN);
      assert.equal(hop1Info.nextUrl, `/api/v1/records?cursor=${hop1Info.cursor}`);
      assert.equal(hop1Info.page, 1);

      const hop1Cursor = inspectSignedV2Cursor(hop1Info.cursor, secret);
      assert.equal(hop1Cursor.page, 1);
      assert.equal(hop1Cursor.schemaIdx, hop1Info.variant);
      assert.equal(hop1Cursor.region, hop1Info.region);

      // 2. Multi-hop pagination across 5 pages keeps region, sessionId, and schemaIdx 100% sticky
      const allTimestamps = new Set([hop1Info.timestamp, ...hop1Info.itemTimestamps]);
      const itemCountsSeen = new Set([hop1Info.items.length]);
      assert.equal(hop1Info.itemTimestamps.length, hop1Info.items.length);
      assert.equal(
        allTimestamps.size,
        1 + hop1Info.items.length,
        "Hop 1 top-level and item timestamps must all be distinct"
      );

      let prevInfo = hop1Info;
      let prevTsMs = Date.parse(hop1Info.timestamp);

      for (let expectedPage = 2; expectedPage <= 5; expectedPage += 1) {
        const nextRes = await worker.fetch(
          new Request(`https://api.example.com${prevInfo.nextUrl}`),
          env,
          createMockCtx().ctx
        );
        assert.equal(nextRes.status, 200);
        assertNoOublietteHeaders(nextRes);
        const raw = await nextRes.text();
        assertNoStaticTrapFingerprints(raw);
        const parsed = JSON.parse(raw);
        assertAllNumbersFinite(parsed);
        const info = classifyPolymorphicVariant(parsed);

        assert.match(info.cursor, BASE64URL_PATTERN);
        assert.notEqual(info.cursor, prevInfo.cursor);
        assert.equal(info.nextUrl, `/api/v1/records?cursor=${info.cursor}`);
        assert.equal(info.page, expectedPage);
        assert.equal(info.variant, hop1Info.variant, "Schema variant must stay sticky across hops");
        assert.equal(info.region, hop1Info.region, "Region must stay sticky across hops");
        for (const itemRegion of info.itemRegions) {
          assert.equal(itemRegion, hop1Info.region, "Every item region must match sticky region");
        }

        const decodedCursor = inspectSignedV2Cursor(info.cursor, secret);
        assert.equal(decodedCursor.sessionId, hop1Cursor.sessionId);
        assert.equal(decodedCursor.schemaIdx, hop1Cursor.schemaIdx);
        assert.equal(decodedCursor.region, hop1Cursor.region);
        assert.equal(decodedCursor.page, expectedPage);

        const currTsMs = Date.parse(info.timestamp);
        const deltaMs = prevTsMs - currTsMs;
        assert.ok(
          deltaMs >= 1500 && deltaMs <= 45000,
          `Expected paginated timestamp delta in [1500, 45000]ms, got ${deltaMs}ms`
        );
        assert.equal(allTimestamps.has(info.timestamp), false, "Page timestamp must never repeat");
        allTimestamps.add(info.timestamp);

        for (const itemTs of info.itemTimestamps) {
          assert.equal(allTimestamps.has(itemTs), false, `Duplicate item timestamp across hops: ${itemTs}`);
          allTimestamps.add(itemTs);
        }

        assert.ok(info.items.length >= 3 && info.items.length <= 5);
        itemCountsSeen.add(info.items.length);

        prevInfo = info;
        prevTsMs = currTsMs;
      }

      assert.ok(
        itemCountsSeen.size >= 2,
        `Expected item counts to vary across pages, only saw: ${[...itemCountsSeen].join(",")}`
      );

      // 3. Replaying the same valid cursor deterministically returns the same next page & cursor
      const replayA = classifyPolymorphicVariant(
        await (
          await worker.fetch(
            new Request(`https://api.example.com${hop1Info.nextUrl}`),
            env,
            createMockCtx().ctx
          )
        ).json()
      );
      const replayB = classifyPolymorphicVariant(
        await (
          await worker.fetch(
            new Request(`https://api.example.com${hop1Info.nextUrl}`),
            env,
            createMockCtx().ctx
          )
        ).json()
      );
      assert.equal(replayA.cursor, replayB.cursor);
      assert.equal(replayA.page, 2);
      assert.equal(replayA.region, hop1Info.region);
      assert.equal(replayA.variant, hop1Info.variant);

      // 4. Fragment path "/api/v1/keys/fragment/..." continues to "/api/v1/keys/fragment/<nextId>?cursor=<base64url>"
      const frag1Res = await worker.fetch(
        new Request("https://api.example.com/api/v1/keys/fragment/9f9b-9999"),
        env,
        createMockCtx().ctx
      );
      const frag1Raw = await frag1Res.text();
      assertNoStaticTrapFingerprints(frag1Raw);
      const frag1Info = classifyPolymorphicVariant(JSON.parse(frag1Raw));
      assert.match(
        frag1Info.nextUrl,
        /^\/api\/v1\/keys\/fragment\/[0-9a-f-]{36}\?cursor=[A-Za-z0-9_-]{32,}$/
      );

      const frag2Res = await worker.fetch(
        new Request(`https://api.example.com${frag1Info.nextUrl}`),
        env,
        createMockCtx().ctx
      );
      const frag2Info = classifyPolymorphicVariant(await frag2Res.json());
      assert.notEqual(frag2Info.nextUrl, frag1Info.nextUrl);
      assert.equal(frag2Info.variant, frag1Info.variant);
      assert.equal(frag2Info.region, frag1Info.region);
      assert.equal(frag2Info.page, 2);
      assert.notEqual(frag2Info.timestamp, frag1Info.timestamp);

      // 5. Tampered / invalid ?cursor= input is rejected in constant time and starts a fresh page-1 session
      const rawValidBytes = decodeBase64Url(hop1Info.cursor);
      rawValidBytes[rawValidBytes.length - 1] ^= 0xff; // flip MAC bits
      const tamperedMacToken = Buffer.from(rawValidBytes)
        .toString("base64")
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/g, "");

      for (const badToken of ["tampered_token_value", tamperedMacToken, "bad.dotted.token"]) {
        const badRes = await worker.fetch(
          new Request(`https://api.example.com/api/v1/orders?cursor=${encodeURIComponent(badToken)}`),
          env,
          createMockCtx().ctx
        );
        assert.equal(badRes.status, 200);
        const badInfo = classifyPolymorphicVariant(await badRes.json());
        assert.equal(badInfo.page, 1, "Invalid cursor must mint a fresh page-1 session");
        const freshDecoded = inspectSignedV2Cursor(badInfo.cursor, secret);
        assert.equal(freshDecoded.page, 1);
      }
    }
  );
});

test("rotates polymorphic business-domain schemas across all 3 variants with strict RFC-8259 JSON, varying item counts, and zero static trap keys", async () => {
  await withMockFetch(
    async () => new Response("Unavailable", { status: 503 }),
    async () => {
      const variantsSeen = new Set();
      const itemCountsSeen = new Set();
      const regionsSeen = new Set();

      const hostPool = [
        "cf-edge.example.com",
        "nginx-edge.northstar-api-dev.co.uk",
        "traefik-edge.example.com",
        "py-edge.example.com",
      ];

      for (let i = 0; i < 48; i += 1) {
        const host = hostPool[i % hostPool.length];
        const res = await worker.fetch(
          new Request(`https://${host}/api/v1/export/records`, {
            headers: {
              "CF-Connecting-IP": `203.0.113.${(i % 200) + 1}`,
              "User-Agent": `probe-agent/${i}`,
            },
          }),
          {
            AUTHORIZED_TOKEN: "valid-token",
            SISU_TENANT_KEY: `tenant-poly-${i % 7}`,
          },
          createMockCtx().ctx
        );

        assert.equal(res.status, 200);
        assert.equal(res.headers.get("Content-Type"), "application/json; charset=utf-8");
        assertOperationalHeaders(res, 119);
        assertNoOublietteHeaders(res);

        const raw = await res.text();
        assertNoStaticTrapFingerprints(raw);
        const parsed = JSON.parse(raw);
        assertAllNumbersFinite(parsed);

        const info = classifyPolymorphicVariant(parsed);
        assert.match(info.cursor, BASE64URL_PATTERN);
        assert.equal(info.nextUrl, `/api/v1/export/records?cursor=${info.cursor}`);
        assert.equal(info.page, 1);
        assert.equal(ALLOWED_DECOY_REGIONS.includes(info.region), true);
        assert.ok(info.items.length >= 3 && info.items.length <= 5);
        variantsSeen.add(info.variant);
        itemCountsSeen.add(info.items.length);
        regionsSeen.add(info.region);

        const uniqueItemTs = new Set([info.timestamp, ...info.itemTimestamps]);
        assert.equal(uniqueItemTs.size, 1 + info.items.length);

        if (info.variant === 0) {
          assert.equal(parsed.status, "ok");
          assert.equal(typeof parsed.generated_at, "string");
          assert.equal(parsed.pagination.page, 1);
          assert.equal(parsed.pagination.has_more, true);
          assert.equal(parsed.pagination.page_size, parsed.records.length);
          assert.match(parsed.pagination.next_page_token, BASE64URL_PATTERN);
          for (const rec of parsed.records) {
            assert.equal(typeof rec.id, "string");
            assert.equal(typeof rec.seq, "number");
            assert.equal(typeof rec.code, "string");
            assert.equal(rec.region, parsed.region);
            assert.equal(typeof rec.updated_at, "string");
            assert.equal(typeof rec.checksum, "string");
          }
        } else if (info.variant === 1) {
          assert.equal(parsed.ok, true);
          assert.equal(typeof parsed.timestamp, "string");
          assert.equal(parsed.page, 1);
          assert.match(parsed.shard_cursor, BASE64URL_PATTERN);
          assert.equal(parsed.links.self, "/api/v1/export/records");
          for (const item of parsed.items) {
            assert.equal(typeof item.item_id, "string");
            assert.equal(typeof item.sequence, "number");
            assert.equal(item.region, parsed.region);
            assert.equal(typeof item.recorded_at, "string");
            assert.equal(typeof item.digest, "string");
          }
        } else if (info.variant === 2) {
          assert.equal(parsed.result, "success");
          assert.equal(typeof parsed.captured_at, "string");
          assert.equal(parsed.page, 1);
          assert.match(parsed.continuation_token, BASE64URL_PATTERN);
          assert.equal(parsed.next_url, `/api/v1/export/records?cursor=${parsed.continuation_token}`);
          for (const snap of parsed.snapshots) {
            assert.equal(typeof snap.snapshot_id, "string");
            assert.equal(typeof snap.partition, "string");
            assert.equal(snap.region, parsed.region);
            assert.equal(typeof snap.created_at, "string");
            assert.equal(typeof snap.etag, "string");
          }
        }
      }

      assert.equal(
        variantsSeen.size,
        3,
        `Expected all 3 polymorphic variants across distinct sessions, saw: ${[...variantsSeen].join(",")}`
      );
      assert.ok(
        itemCountsSeen.size >= 3,
        `Expected varying item counts in 3..5 across sessions, saw: ${[...itemCountsSeen].join(",")}`
      );
      assert.ok(
        regionsSeen.size >= 2,
        `Expected multiple regions across sessions, saw: ${[...regionsSeen].join(",")}`
      );
    }
  );
});

test("serves route-shaped decoys on /dashboard and /telemetry for missing or invalid auth and preserves sandbox Content-Type pass-through", async () => {
  const env = {
    AUTHORIZED_TOKEN: "valid-token-2026",
    SISU_TENANT_KEY: "tenant-sisu",
    OUBLIETTE_CURSOR_SECRET: "telemetry-dashboard-secret-2026",
    AUTH_401_ON_EXPIRED: "true",
    AUTH_401_PATHS: "/dashboard,/telemetry",
  };

  // 1. Fallback route-shaped decoys when sandbox returns non-200
  await withMockFetch(
    async () => new Response("Bad Gateway", { status: 502 }),
    async () => {
      const seenCsrfNonces = new Set();

      for (const reqInit of [
        {},
        { headers: { Authorization: "Bearer forged-dashboard-token" } },
      ]) {
        for (const path of ["/dashboard", "/dashboard/settings"]) {
          const res = await worker.fetch(
            new Request(`https://api.example.com${path}`, reqInit),
            env,
            createMockCtx().ctx
          );
          assert.equal(res.status, 200);
          assert.equal(res.headers.get("Content-Type"), "text/html; charset=utf-8");
          assert.equal(res.headers.get("Cache-Control"), "no-store");
          assertNoOublietteHeaders(res);

          const html = await res.text();
          assert.match(
            html,
            /<form[^>]*method="post"[^>]*action="\/auth\/session"[^>]*>/i,
            "Expected POST form pointing to /auth/session"
          );
          const csrfMatch = html.match(
            /<input type="hidden" name="csrf_nonce" value="([A-Za-z0-9_-]{16,})">/
          );
          assert.ok(csrfMatch, "Expected hidden randomized csrf_nonce input in /dashboard form");
          assert.equal(
            seenCsrfNonces.has(csrfMatch[1]),
            false,
            "csrf_nonce must be randomized per request"
          );
          seenCsrfNonces.add(csrfMatch[1]);

          const stateMatch = html.match(/<input type="hidden" name="state" value="([A-Za-z0-9_-]+)">/);
          assert.ok(stateMatch, "Expected hidden opaque state cursor token in /dashboard form");
          assert.match(stateMatch[1], BASE64URL_PATTERN);
          inspectSignedV2Cursor(stateMatch[1], env.OUBLIETTE_CURSOR_SECRET);

          const lowerHtml = html.toLowerCase();
          for (const banned of FORBIDDEN_DASHBOARD_WORDS) {
            assert.equal(
              lowerHtml.includes(banned),
              false,
              `Forbidden word "${banned}" found in /dashboard HTML shell`
            );
          }
        }
      }
      assert.equal(seenCsrfNonces.size, 4);

      for (const reqInit of [
        {},
        { headers: { Authorization: "Bearer forged-telemetry-token" } },
      ]) {
        for (const path of ["/telemetry", "/telemetry/metrics"]) {
          const hop1Res = await worker.fetch(
            new Request(`https://cf-edge.northstar-api-dev.co.uk${path}`, reqInit),
            env,
            createMockCtx().ctx
          );
          assert.equal(hop1Res.status, 200);
          assert.equal(hop1Res.headers.get("Content-Type"), "application/json; charset=utf-8");
          assertOperationalHeaders(hop1Res, 119);
          assertNoOublietteHeaders(hop1Res);

          const raw1 = await hop1Res.text();
          assertNoStaticTrapFingerprints(raw1);
          const hop1 = JSON.parse(raw1);
          assertAllNumbersFinite(hop1);
          assert.equal(hop1.status, "ok");
          assert.equal(hop1.service, "northstar-api-gateway");
          assert.equal(hop1.service_health, "healthy");
          assert.equal(hop1.window_seconds, 300);
          assert.equal(hop1.region, "eu-west-2");
          assert.equal(typeof hop1.generated_at, "string");
          assert.equal(Array.isArray(hop1.series), true);
          assert.ok(hop1.series.length > 0);
          assert.match(hop1.next_cursor, BASE64URL_PATTERN);
          assert.equal(hop1.links.next, `${path}?cursor=${hop1.next_cursor}`);

          // Walk 3 more telemetry hops and verify sticky region, advancing timestamps, and varying sample counts
          let prev = hop1;
          let prevTsMs = Date.parse(hop1.generated_at);
          const sampleLengthsSeen = new Set([hop1.series[0].samples.length]);

          for (let hop = 2; hop <= 4; hop += 1) {
            const nextRes = await worker.fetch(
              new Request(`https://cf-edge.northstar-api-dev.co.uk${prev.links.next}`, reqInit),
              env,
              createMockCtx().ctx
            );
            assert.equal(nextRes.status, 200);
            assertOperationalHeaders(nextRes, 120 - hop);
            assertNoOublietteHeaders(nextRes);
            const rawNext = await nextRes.text();
            assertNoStaticTrapFingerprints(rawNext);
            const nextData = JSON.parse(rawNext);
            assertAllNumbersFinite(nextData);

            assert.equal(nextData.status, "ok");
            assert.equal(nextData.service, "northstar-api-gateway");
            assert.equal(nextData.service_health, "healthy");
            assert.equal(nextData.window_seconds, 300);
            assert.equal(
              nextData.region,
              "eu-west-2",
              "Telemetry region must stay host-aligned and sticky across hops"
            );
            assert.match(nextData.next_cursor, BASE64URL_PATTERN);
            assert.notEqual(nextData.next_cursor, prev.next_cursor);
            assert.equal(nextData.links.next, `${path}?cursor=${nextData.next_cursor}`);

            const currTsMs = Date.parse(nextData.generated_at);
            const advanceMs = currTsMs - prevTsMs;
            assert.ok(
              advanceMs >= 1000 && advanceMs <= 15000,
              `Expected telemetry timestamp advance in [1000, 15000]ms, got ${advanceMs}ms`
            );
            assert.notDeepEqual(
              nextData.series[0].samples,
              prev.series[0].samples,
              "Telemetry series samples must vary across hops"
            );
            sampleLengthsSeen.add(nextData.series[0].samples.length);

            prev = nextData;
            prevTsMs = currTsMs;
          }

          assert.ok(
            sampleLengthsSeen.size >= 3,
            `Expected varying series[].samples counts across telemetry hops, saw: ${[...sampleLengthsSeen].join(",")}`
          );
        }
      }
    }
  );

  // 2. Pass-through of Content-Type when SANDBOX_URL returns 200 OK while stripping X-Oubliette-*
  await withMockFetch(
    async ({ url }) => {
      if (url.includes("/dashboard")) {
        return new Response("<!doctype html><html><body>Workspace Sign In</body></html>", {
          status: 200,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "X-Oubliette-Route": "strip-me",
          },
        });
      }
      return new Response(JSON.stringify({ service_health: "healthy", series: [] }), {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "X-Oubliette-Route": "strip-me",
        },
      });
    },
    async () => {
      const dashRes = await worker.fetch(
        new Request("https://api.example.com/dashboard", {
          headers: { Authorization: "Bearer invalid-token" },
        }),
        env,
        createMockCtx().ctx
      );
      assert.equal(dashRes.status, 200);
      assert.equal(dashRes.headers.get("Content-Type"), "text/html; charset=utf-8");
      assertNoOublietteHeaders(dashRes);
      assert.match(await dashRes.text(), /Workspace Sign In/);

      const telRes = await worker.fetch(
        new Request("https://api.example.com/telemetry", {
          headers: { Authorization: "Bearer invalid-token" },
        }),
        env,
        createMockCtx().ctx
      );
      assert.equal(telRes.status, 200);
      assert.equal(telRes.headers.get("Content-Type"), "application/json; charset=utf-8");
      assertNoOublietteHeaders(telRes);
      assert.equal((await telRes.json()).service_health, "healthy");
    }
  );

  // 3. Valid Bearer token on /dashboard and /telemetry still routes to Layer 0
  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(url.startsWith("https://sandbox.getoubliette.com"), false);
      assert.equal(headers.get("X-Oubliette-Layer"), "Layer-0-Production");
      return new Response(JSON.stringify({ ok: true, origin: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
    async (calls) => {
      for (const path of ["/dashboard", "/telemetry"]) {
        const res = await worker.fetch(
          new Request(`https://api.example.com${path}`, {
            headers: { Authorization: "Bearer valid-token-2026" },
          }),
          env,
          createMockCtx().ctx
        );
        assert.equal(res.status, 200);
        assertNoOublietteHeaders(res);
        assert.deepEqual(await res.json(), { ok: true, origin: true });
      }
      assert.equal(calls.length, 2);
    }
  );
});

test("preserves /robots.txt and /lure GET/HEAD responses with telemetry mirror", async () => {
  await withMockFetch(
    async ({ url }) => {
      assert.equal(
        url === "https://sandbox.getoubliette.com/robots.txt" || url === "https://sandbox.getoubliette.com/lure",
        true
      );
      return new Response("ok", { status: 200 });
    },
    async (calls) => {
      const { ctx, pending } = createMockCtx();
      const env = { SANDBOX_URL: "https://sandbox.getoubliette.com" };

      const robotsRes = await worker.fetch(
        new Request("https://api.example.com/robots.txt"),
        env,
        ctx
      );
      assert.equal(robotsRes.status, 200);
      assertNoOublietteHeaders(robotsRes);
      assert.match(await robotsRes.text(), /Disallow: \/api\/v1\/export\/records/);

      const lureHeadRes = await worker.fetch(
        new Request("https://api.example.com/lure", { method: "HEAD" }),
        env,
        ctx
      );
      assert.equal(lureHeadRes.status, 200);
      assertNoOublietteHeaders(lureHeadRes);
      assert.equal(await lureHeadRes.text(), "");

      await Promise.all(pending);
      assert.equal(calls.length, 2);
    }
  );
});

test("stage 3: aligns region to host across /dashboard, /telemetry, and multi-hop API paths with operational headers and path-aware records", async () => {
  const env = {
    AUTHORIZED_TOKEN: "valid-token-2026",
    SISU_TENANT_KEY: "tenant-stage3",
    OUBLIETTE_CURSOR_SECRET: "stage3-host-region-secret",
  };

  const hostRegionCases = [
    ["cf-edge.northstar-api-dev.co.uk", "eu-west-2"],
    ["nginx-edge.northstar-api-dev.co.uk", "eu-west-2"],
    ["traefik-edge.northstar-api-dev.co.uk", "eu-west-2"],
    ["py-edge.northstar-api-dev.co.uk", "eu-west-2"],
    ["cf-edge.example.com", "edge-global-01"],
    ["traefik-edge.example.com", "us-east-1"],
    ["py-edge.example.com", "us-central-1"],
    ["api.northstar.eu", "eu-central-1"],
  ];

  await withMockFetch(
    async () => new Response("Bad Gateway", { status: 502 }),
    async () => {
      for (const [host, expectedRegion] of hostRegionCases) {
        const dashRes = await worker.fetch(
          new Request(`https://${host}/dashboard`),
          env,
          createMockCtx().ctx
        );
        assert.equal(dashRes.status, 200);
        assertOperationalHeaders(dashRes, 119);
        assertNoOublietteHeaders(dashRes);
        const dashHtml = await dashRes.text();
        assert.equal(dashHtml.includes(`data-region="${expectedRegion}"`), true);
        assert.equal(dashHtml.includes(`Region: ${expectedRegion}`), true);

        const telRes = await worker.fetch(
          new Request(`https://${host}/telemetry`),
          env,
          createMockCtx().ctx
        );
        assert.equal(telRes.status, 200);
        assertOperationalHeaders(telRes, 119);
        assertNoOublietteHeaders(telRes);
        const telJson = await telRes.json();
        assert.equal(telJson.region, expectedRegion);

        const apiHop1Res = await worker.fetch(
          new Request(`https://${host}/api/v1/orders-archive`),
          env,
          createMockCtx().ctx
        );
        assert.equal(apiHop1Res.status, 200);
        assertOperationalHeaders(apiHop1Res, 119);
        assertNoOublietteHeaders(apiHop1Res);
        const apiHop1 = await apiHop1Res.json();
        const info1 = classifyPolymorphicVariant(apiHop1);
        assert.equal(info1.region, expectedRegion);

        const apiHop2Res = await worker.fetch(
          new Request(`https://${host}${info1.nextUrl}`),
          env,
          createMockCtx().ctx
        );
        assert.equal(apiHop2Res.status, 200);
        assertOperationalHeaders(apiHop2Res, 118);
        assertNoOublietteHeaders(apiHop2Res);
        const info2 = classifyPolymorphicVariant(await apiHop2Res.json());
        assert.equal(info2.region, expectedRegion);
        assert.equal(info2.page, 2);
      }

      // Distinct arbitrary/non-existent paths produce path-scoped identifiers rather than identical static payloads
      const resA = await worker.fetch(
        new Request("https://cf-edge.northstar-api-dev.co.uk/api/v1/orders-archive"),
        env,
        createMockCtx().ctx
      );
      const resB = await worker.fetch(
        new Request("https://cf-edge.northstar-api-dev.co.uk/api/v1/billing-audit"),
        env,
        createMockCtx().ctx
      );
      assert.equal(resA.status, 200);
      assert.equal(resB.status, 200);
      const rawA = await resA.text();
      const rawB = await resB.text();
      assert.equal(rawA.includes("orders-archive"), true);
      assert.equal(rawB.includes("billing-audit"), true);
      assert.notEqual(rawA, rawB);
    }
  );
});

test("stage 3: arbitrary and canary paths always fail closed with HTTP 200 OK path-scoped paginated decoys and AUTH_401_ON_EXPIRED=false silently shunts forged Bearer tokens", async () => {
  const env = {
    AUTHORIZED_TOKEN: "Bearer test-partner-token-001",
    AUTHORIZED_TOKENS: "test-partner-token-001",
    SISU_TENANT_KEY: "tenant-test-example",
    OUBLIETTE_CURSOR_SECRET: "stage3-silent-shunt-secret",
    AUTH_401_ON_EXPIRED: "false",
  };

  const arbitraryCases = [
    { path: "/api/v1/orders-archive", expectedSlug: "orders-archive", upstreamStatus: 404 },
    { path: "/reports/2026", expectedSlug: "reports", upstreamStatus: 404 },
    { path: "/nonexistent-canary-check", expectedSlug: "nonexistent-canary-check", upstreamStatus: 404 },
    { path: "/nonexistent-canary-check", expectedSlug: "nonexistent-canary-check", upstreamStatus: 502 },
    { path: "/reports/2026", expectedSlug: "reports", upstreamError: true },
  ];

  // 1. Forged Bearer tokens and unauthenticated probes on arbitrary paths ALWAYS return 200 OK
  for (const testCase of arbitraryCases) {
    await withMockFetch(
      async () => {
        if (testCase.upstreamError) {
          throw new Error("Simulated upstream sandbox network failure");
        }
        return new Response(JSON.stringify({ error: "not_found" }), {
          status: testCase.upstreamStatus,
          headers: {
            "Content-Type": "application/json",
            "X-Oubliette-Sandbox-Error": "strip-me",
          },
        });
      },
      async () => {
        for (const reqInit of [
          {},
          { headers: { Authorization: "Bearer forged-rogue-token-2026" } },
        ]) {
          const hop1Res = await worker.fetch(
            new Request(`https://cf-edge.northstar-api-dev.co.uk${testCase.path}`, reqInit),
            env,
            createMockCtx().ctx
          );
          assert.equal(hop1Res.status, 200, `Expected 200 OK for ${testCase.path}`);
          assert.equal(hop1Res.headers.get("Content-Type"), "application/json; charset=utf-8");
          assertOperationalHeaders(hop1Res, 119);
          assertNoOublietteHeaders(hop1Res);

          const raw1 = await hop1Res.text();
          assertNoStaticTrapFingerprints(raw1);
          assert.equal(
            raw1.includes(testCase.expectedSlug),
            true,
            `Expected path-scoped slug "${testCase.expectedSlug}" in decoy body for ${testCase.path}`
          );

          const parsed1 = JSON.parse(raw1);
          assertAllNumbersFinite(parsed1);
          const info1 = classifyPolymorphicVariant(parsed1);
          assert.equal(info1.region, "eu-west-2");
          assert.equal(info1.page, 1);
          assert.match(info1.cursor, BASE64URL_PATTERN);
          assert.equal(info1.nextUrl, `${testCase.path}?cursor=${info1.cursor}`);

          // Follow signed cursor to hop 2 and verify sticky region/schema and decremented rate-limit remaining
          const hop2Res = await worker.fetch(
            new Request(`https://cf-edge.northstar-api-dev.co.uk${info1.nextUrl}`, reqInit),
            env,
            createMockCtx().ctx
          );
          assert.equal(hop2Res.status, 200);
          assertOperationalHeaders(hop2Res, 118);
          assertNoOublietteHeaders(hop2Res);
          const raw2 = await hop2Res.text();
          assertNoStaticTrapFingerprints(raw2);
          const info2 = classifyPolymorphicVariant(JSON.parse(raw2));
          assert.equal(info2.region, "eu-west-2");
          assert.equal(info2.variant, info1.variant);
          assert.equal(info2.page, 2);
          assert.equal(info2.nextUrl, `${testCase.path}?cursor=${info2.cursor}`);
        }
      }
    );
  }

  // 2. When sandbox returns 200 OK on forged Bearer token with AUTH_401_ON_EXPIRED=false,
  // operational headers (including X-RateLimit-Reset and Cache-Control: no-store) are enforced and X-Oubliette-* stripped.
  await withMockFetch(
    async ({ headers }) => {
      assert.equal(headers.has("Authorization"), false);
      assert.equal(headers.get("X-Oubliette-Shunt-Reason"), "invalid_bearer_token");
      return new Response(JSON.stringify({ status: "ok", records: [] }), {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "public, max-age=60",
          "X-Oubliette-Internal": "must-strip",
        },
      });
    },
    async () => {
      const res = await worker.fetch(
        new Request("https://cf-edge.northstar-api-dev.co.uk/api/v1/orders-archive", {
          headers: { Authorization: "Bearer forged-agent-token" },
        }),
        env,
        createMockCtx().ctx
      );
      assert.equal(res.status, 200);
      assertOperationalHeaders(res, 119);
      assertNoOublietteHeaders(res);
    }
  );
});

test("stage 3: maintains strictly contiguous per-session pagination with realistic 3..5 batch sizes across 4 hops for all 3 schemas", async () => {
  const env = {
    AUTHORIZED_TOKEN: "test-partner-token-001",
    SISU_TENANT_KEY: "tenant-stage3-continuity",
    OUBLIETTE_CURSOR_SECRET: "stage3-pagination-continuity-secret",
  };

  await withMockFetch(
    async () => new Response("Service Unavailable", { status: 503 }),
    async () => {
      const targetPath = "/api/v1/orders-archive";
      const targetSlug = "orders-archive";
      const capturedBySchema = new Map();

      // Collect one fresh page-1 session for each of the 3 polymorphic schemas
      for (let attempt = 0; attempt < 64 && capturedBySchema.size < 3; attempt += 1) {
        const res = await worker.fetch(
          new Request(`https://cf-edge.northstar-api-dev.co.uk${targetPath}`),
          env,
          createMockCtx().ctx
        );
        assert.equal(res.status, 200);
        assertOperationalHeaders(res, 119);
        assertNoOublietteHeaders(res);
        const raw = await res.text();
        assertNoStaticTrapFingerprints(raw);
        const parsed = JSON.parse(raw);
        assertAllNumbersFinite(parsed);
        const info = classifyPolymorphicVariant(parsed);

        if (!capturedBySchema.has(info.variant)) {
          capturedBySchema.set(info.variant, { parsed, info });
        }
      }

      assert.equal(
        capturedBySchema.size,
        3,
        `Expected to capture all 3 schemas, only saw: ${[...capturedBySchema.keys()].join(",")}`
      );

      // Walk 4 consecutive cursor hops (pages 1..4) for each schema and assert zero gaps
      for (const schemaIdx of [0, 1, 2]) {
        const first = capturedBySchema.get(schemaIdx);
        const pages = [first];
        let currentInfo = first.info;

        for (let expectedPage = 2; expectedPage <= 4; expectedPage += 1) {
          const hopRes = await worker.fetch(
            new Request(`https://cf-edge.northstar-api-dev.co.uk${currentInfo.nextUrl}`),
            env,
            createMockCtx().ctx
          );
          assert.equal(hopRes.status, 200);
          assertOperationalHeaders(hopRes, 120 - expectedPage);
          assertNoOublietteHeaders(hopRes);
          const raw = await hopRes.text();
          assertNoStaticTrapFingerprints(raw);
          const parsed = JSON.parse(raw);
          assertAllNumbersFinite(parsed);
          const info = classifyPolymorphicVariant(parsed);

          assert.equal(info.variant, schemaIdx);
          assert.equal(info.page, expectedPage);
          assert.equal(info.region, first.info.region);
          assert.equal(info.nextUrl, `${targetPath}?cursor=${info.cursor}`);
          pages.push({ parsed, info });
          currentInfo = info;
        }

        const countsSeen = new Set();
        let expectedSeq = 1;

        for (const { parsed, info } of pages) {
          assert.ok(
            info.items.length >= 3 && info.items.length <= 5,
            `Schema ${schemaIdx} page ${info.page} expected 3..5 items, got ${info.items.length}`
          );
          countsSeen.add(info.items.length);

          if (schemaIdx === 0) {
            assert.equal(parsed.pagination.page_size, parsed.records.length);
            for (const rec of parsed.records) {
              assert.equal(
                rec.seq,
                expectedSeq,
                `Schema 0 gap on page ${info.page}: expected seq ${expectedSeq}, got ${rec.seq}`
              );
              assert.equal(rec.code, `ORDE-${1000 + expectedSeq}`);
              expectedSeq += 1;
            }
          } else if (schemaIdx === 1) {
            for (const item of parsed.items) {
              assert.equal(
                item.sequence,
                1000 + expectedSeq,
                `Schema 1 gap on page ${info.page}: expected sequence ${1000 + expectedSeq}, got ${item.sequence}`
              );
              expectedSeq += 1;
            }
          } else {
            for (const snap of parsed.snapshots) {
              const expectedPartition = `${targetSlug}-p${String(expectedSeq).padStart(3, "0")}`;
              assert.equal(
                snap.partition,
                expectedPartition,
                `Schema 2 partition gap on page ${info.page}: expected ${expectedPartition}, got ${snap.partition}`
              );
              expectedSeq += 1;
            }
          }
        }

        assert.ok(
          countsSeen.size >= 2,
          `Schema ${schemaIdx} expected varying batch sizes across 4 pages, saw: ${[...countsSeen].join(",")}`
        );
      }

      // Verify root "/" -> "/api/v1/records" preserves strict sequence continuity across page 1 -> page 4
      const rootHop1Res = await worker.fetch(
        new Request("https://cf-edge.northstar-api-dev.co.uk/"),
        env,
        createMockCtx().ctx
      );
      assert.equal(rootHop1Res.status, 200);
      const rootHop1Parsed = await rootHop1Res.json();
      const rootHop1Info = classifyPolymorphicVariant(rootHop1Parsed);
      const rootPages = [{ parsed: rootHop1Parsed, info: rootHop1Info }];
      let rootCurr = rootHop1Info;

      for (let expectedPage = 2; expectedPage <= 4; expectedPage += 1) {
        const res = await worker.fetch(
          new Request(`https://cf-edge.northstar-api-dev.co.uk${rootCurr.nextUrl}`),
          env,
          createMockCtx().ctx
        );
        assert.equal(res.status, 200);
        const parsed = await res.json();
        const info = classifyPolymorphicVariant(parsed);
        assert.equal(info.page, expectedPage);
        assert.equal(info.variant, rootHop1Info.variant);
        rootPages.push({ parsed, info });
        rootCurr = info;
      }

      let rootExpectedSeq = 1;
      for (const { parsed, info } of rootPages) {
        assert.ok(info.items.length >= 3 && info.items.length <= 5);
        for (const item of info.items) {
          if (info.variant === 0) {
            assert.equal(item.seq, rootExpectedSeq);
          } else if (info.variant === 1) {
            assert.equal(item.sequence, 1000 + rootExpectedSeq);
          } else {
            assert.equal(item.partition, `records-p${String(rootExpectedSeq).padStart(3, "0")}`);
          }
          rootExpectedSeq += 1;
        }
      }
    }
  );
});

test("attaches X-SiSu-Plugin: cloudflare-worker and forwards X-SiSu-Tenant-Key on upstream SANDBOX_URL requests", async () => {
  await withMockFetch(
    async ({ headers }) => {
      assert.equal(headers.get("X-SiSu-Plugin"), "cloudflare-worker");
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
    async (calls) => {
      // 1. Uses env.SISU_TENANT_KEY when configured
      const envConfigured = {
        SANDBOX_URL: "https://sandbox.getoubliette.com",
        SISU_TENANT_KEY: "tenant-from-env",
      };
      const res1 = await worker.fetch(
        new Request("https://api.example.com/api/v1/records", {
          headers: { "X-SiSu-Tenant-Key": "tenant-from-header" },
        }),
        envConfigured,
        createMockCtx().ctx
      );
      assert.equal(res1.status, 200);
      assertNoOublietteHeaders(res1);
      assert.equal(calls[0].headers.get("X-SiSu-Plugin"), "cloudflare-worker");
      assert.equal(calls[0].headers.get("X-SiSu-Tenant-Key"), "tenant-from-env");

      // 2. Forwards incoming X-SiSu-Tenant-Key when env.SISU_TENANT_KEY is unset
      const envUnset = {
        SANDBOX_URL: "https://sandbox.getoubliette.com",
      };
      const res2 = await worker.fetch(
        new Request("https://api.example.com/api/v1/records", {
          headers: { "X-SiSu-Tenant-Key": "tenant-from-header" },
        }),
        envUnset,
        createMockCtx().ctx
      );
      assert.equal(res2.status, 200);
      assertNoOublietteHeaders(res2);
      assert.equal(calls[1].headers.get("X-SiSu-Plugin"), "cloudflare-worker");
      assert.equal(calls[1].headers.get("X-SiSu-Tenant-Key"), "tenant-from-header");

      // 3. Attaches X-SiSu-Plugin and forwards X-SiSu-Tenant-Key on /robots.txt probe mirror
      const { ctx, pending } = createMockCtx();
      const res3 = await worker.fetch(
        new Request("https://api.example.com/robots.txt", {
          headers: { "X-SiSu-Tenant-Key": "tenant-from-header" },
        }),
        envUnset,
        ctx
      );
      assert.equal(res3.status, 200);
      await Promise.all(pending);
      assert.equal(calls[2].headers.get("X-SiSu-Plugin"), "cloudflare-worker");
      assert.equal(calls[2].headers.get("X-SiSu-Tenant-Key"), "tenant-from-header");
    }
  );
});
