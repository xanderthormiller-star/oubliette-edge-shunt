# Oubliette Edge Shunt — Cloudflare Worker

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/xanderthormiller-star/oubliette-cloudflare-worker)

Drop-in Cloudflare Worker defensive edge middleware for Oubliette. Approved requests pass through to your origin API, expired sessions on standard API routes receive RFC 6750 401 Unauthorized so clients can refresh credentials, and rogue, spoofed, or lure-path traffic is silently shunted (200 OK) to the Oubliette Kill Zone at https://sandbox.getoubliette.com.

All polymorphic deception, Recursive Gradient Poisoning (RGP), and bounded compute-sink mechanics run server-side inside the air-gapped Oubliette Kill Zone—nothing proprietary is embedded in this thin-edge Worker. 

Edge Layer-0 / Layer-1 security router and silent shunt for Cloudflare Workers. Approved requests with valid Bearer credentials are forwarded to your production origin (`Layer-0-Production`). Unauthenticated probes, spoofed `X-Oubliette-*` headers, and lure-path hits receive an ordinary `200 OK` and are silently diverted to the Oubliette Layer-1 sandbox (`https://sandbox.getoubliette.com`), failing closed to an embedded polymorphic decoy if the sandbox is unreachable.

## 60-Second Quickstart (`wrangler` CLI)

```bash
# 1. Clone and enter the repository
git clone https://github.com/xanderthormiller-star/oubliette-cloudflare-worker.git
cd oubliette-cloudflare-worker

# 2. Set your production secrets
npx wrangler secret put AUTHORIZED_TOKENS
npx wrangler secret put SISU_TENANT_KEY
npx wrangler secret put OUBLIETTE_CURSOR_SECRET

# 3. Deploy to Cloudflare Workers
npx wrangler deploy
```

> **Tip:** `AUTHORIZED_TOKENS` accepts a comma-separated list of Bearer tokens for zero-downtime key rotation (for example: `tok_live_current,tok_live_next`).

## Verify with `curl`

Replace `https://your-worker.example.com` and `YOUR_VALID_TOKEN` with your deployed route and configured token:

```bash
# 1. Approved request -> passes through to your Layer-0 origin
curl -i https://your-worker.example.com/api/v1/orders \
  -H "Authorization: Bearer YOUR_VALID_TOKEN"

# 2. Expired or invalid Bearer token on a non-lure API route -> RFC 6750 401 Unauthorized
curl -i https://your-worker.example.com/api/v1/orders \
  -H "Authorization: Bearer expired-or-invalid-token"

# 3. Unauthenticated probe or lure-path request -> silent 200 OK shunt to Layer-1 sandbox
curl -i https://your-worker.example.com/api/v1/export/records

# 4. Pass-through health check -> routes straight to origin without auth
curl -i https://your-worker.example.com/health
```

## Configuration

Variables in `wrangler.toml` (`[vars]`) and Wrangler secrets:

| Variable | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `AUTHORIZED_TOKENS` | Secret | `""` | Comma-separated Layer-0 Bearer tokens for constant-time validation and zero-downtime key rotation |
| `SANDBOX_URL` | Var | `"https://sandbox.getoubliette.com"` | Centralised SiSu Layer-1 Sandbox URL for shunted traffic |
| `SISU_TENANT_KEY` | Secret | `""` | Tenant metering key sent as `X-SiSu-Tenant-Key` to the sandbox and origin |
| `OUBLIETTE_CURSOR_SECRET` | Secret | `""` | HMAC-SHA256 signing secret for opaque `?cursor=` continuation tokens (falls back to `SISU_TENANT_KEY`) |
| `AUTH_401_ON_EXPIRED` | Var | `"true"` | Return RFC 6750 `401 Unauthorized` on invalid/expired Bearer tokens for non-lure routes (`"false"` for silent `200 OK` shunt) |
| `PASS_THROUGH_PATHS` | Var | `"/health,/ready,/.well-known,/auth/refresh,/login"` | Comma-separated segment-aware path prefixes routed directly to Layer 0 without requiring auth |

Additional optional variables supported by `worker.js`: `OUBLIETTE_BEARER_TOKEN`, `AUTHORIZED_TOKEN`, `ORIGIN_URL`, `LURE_PATHS`, `AUTH_401_PATHS`, and `SANDBOX_TIMEOUT_MS`.

## Running Tests

Requires Node.js 20+:

```bash
node --check worker.js && node --test
```

## How to View Your Live GUI Dashboard

1. **Oubliette Command Center (Hosted Kill Zone Telemetry):** Open `https://sandbox.getoubliette.com/dashboard?tenant=<YOUR_SISU_TENANT_KEY>` in your browser to view real-time KPIs (`SSE LIVE`), track your **Hits Left** in real time against your Oubliette Developer (Free) tier quota (**50,000 (`50k`) hits/month**), and inspect trapped Layer 3 sessions, hop-by-hop scraper timelines, `/robots.txt` honeypot hits, and compute-sink attrition (ms) for your tenant.
   > **Note:** Oubliette's free Developer tier provides **50,000 hits/month** of hosted Kill Zone telemetry and shunting (distinct from Cloudflare Workers' own Free Plan platform limit of 100,000 requests/day).
2. **Cloudflare Native Edge Logs & Metrics:** Open **Cloudflare Dashboard -> Workers & Pages -> `oubliette-edge-shunt` -> Logs / Metrics** to inspect real-time Worker invocations and CPU execution time.
3. **Local Testing:** If running locally (`http://localhost:8000`), open `http://localhost:8000/dashboard`.

## Support & Contact

For any comments, suggestions or help, please email xanderthor@sisuworldwide.com
