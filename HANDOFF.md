# SentinelLook — project handoff

Paste-ready brief for continuing this project on another platform (e.g. Emergent) or a fresh agent.

## Transfer steps
1. **Import repo:** `https://github.com/saqi100/sentinellook` (branch `master`). Merge any open PRs you want included.
2. **Runtime:** Node ≥ 18, CommonJS, Express. Start: `npm install` then `npm start` (serves on `PORT`, default 3000). No build step — static frontend in `public/`.
3. **Set env vars** (real values are secrets; names below).
4. **DB:** Supabase project already provisioned (US region). Schema in `db/schema.sql` — run it in the Supabase SQL Editor if recreating.
5. **Health check path:** `/api/health`.

## What it is
A **passive** website security + data-protection scanner, becoming a SaaS. Given a URL the user is
authorized to assess, it fetches the page server-side and reports: TLS, security headers, cookies,
tech fingerprint, known CVEs (OSV) flagged exploited-in-wild (CISA KEV), email auth (SPF/DKIM/DMARC),
data-protection + framework signals (GDPR/CCPA/DPDP/PCI/SOC2/HIPAA — indicative only), a 0–100
posture score + A–F grade, and a downloadable HTML/PDF report. Standard scan = one page; Deep scan =
same-origin crawl (≤5 pages) + well-known file probes + HTTP→HTTPS redirect check.

**NOT** an active scanner / pentest / audit. Keep it passive.

## Stack
- Node ≥18, CommonJS, Express. No build step; frontend is static HTML in `public/` (Tailwind v4 +
  lucide + jsPDF + supabase-js, all **vendored** in `public/vendor/` — NO runtime CDN, because
  `cdn.tailwindcss.com` is DNS-blocked in some environments).
- Postgres via Supabase (`pg` pool). Supabase Auth for login. Helmet + express-rate-limit.
- Deployed on Render (Blueprint `render.yaml`, branch `master`). Supabase US region.

## Repo / live
- github.com/saqi100/sentinellook (branch `master`)
- https://sentinellook.onrender.com

## File map
```
server.js — Express app + all routes + scan orchestration (performScan).
lib/
  ssrf.js          assertSafeUrl() — blocks private/reserved IPs + non-http(s). SAFETY-CRITICAL.
  fetchSite.js     raw http(s) fetch w/ peer cert; re-checks SSRF every redirect hop; decompresses
                   gzip/deflate/br; 2MB body cap, 10s timeout, honest identifying User-Agent.
  analyzeHeaders.js  security headers + CORS checks.
  analyzeCookies.js  Set-Cookie flag checks.
  fingerprint.js   stack/lib detection -> npm ecosystem for OSV.
  compliance.js    observable signals -> GDPR/CCPA/DPDP/PCI/SOC2/HIPAA (indicative).
  cve.js           OSV lookups.
  kev.js           CISA KEV catalog fetch+cache (6h, serves stale).
  crawl.js         extractLinks() same-origin only (deep scan).
  score.js         scoreReport() -> posture {score,grade,label,deductions[]} (defensible; each
                   deduction traces to a finding; sums exactly to score).
  badge.js         postureBadge() shields-style SVG grade badge.
  emailSecurity.js SPF/DKIM/DMARC via dns.promises; `available` flag = resolver reachable.
  scheduler.js     legacy file-based rescan store (data/rescans.json) — superseded by DB monitors.
  db.js            pg pool from DATABASE_URL (no-op + env-key fallback if unset). Key hashing,
                   profiles/api_keys/monitors helpers.
  auth.js          verify Supabase session via GET /auth/v1/user (no JWT secret). requireAuth mw.
scripts/genkey.js  manual API-key issuance (pre-dashboard).
db/schema.sql      Supabase schema: profiles, api_keys (hashed), monitors, scan_history (opt-in),
                   subscriptions. RLS owner-only policies.
public/
  index.html       single-page scanner UI (consent gate, loader+3s delay, posture card deep-only,
                   live animated bg, PDF/HTML/badge export, monitor form, Sign in/up).
  login.html, reset.html, dashboard.html  Supabase Auth + self-serve keys/monitors.
  api-docs.html    v1 API docs.
  vendor/          tailwind.js, lucide.min.js, jspdf.umd.min.js, supabase.js.
  legal/           privacy/terms/acceptable-use/fair-usage (DRAFT — lawyer review before launch).
```

## API endpoints
- `POST /api/scan` — UI scan. Body `{url, authorized:true, deep?}`. 10/min/IP.
- `GET /api/badge?url=&label=` — embeddable SVG grade badge (SSRF + 20/min + 1h cache; standard only).
- `GET /api/v1/scan?url=&key=` — CI/CD API. Key via `?key=` or `x-api-key`. DB keys (per-user, plan)
  first, env keys admin fallback. No keys + no DB → 501. Returns scan JSON + `meta{version,docs}`.
- `GET /api/v1/scan/status` — `{ok, kev_feed, timestamp}`.
- `GET /api/health` — liveness.
- `GET /api/config` — public Supabase url + publishable key + authEnabled (for frontend).
- `GET /api/me` — (auth) profile `{email, plan}`.
- `GET/POST /api/keys`, `POST /api/keys/:id/revoke` — (auth) self-serve API keys.
- `GET/POST /api/monitors`, `DELETE /api/monitors/:id` — (auth) monitored sites.
- `POST /api/monitor` — legacy beta monitor (file store).

## Plan quotas (already enforced in `apiLimiter`)
free 60/hr · pro 1000/hr · business 10000/hr · admin (env key) 100000/hr. Plan stored on `profiles.plan`.

## SAFETY RULES — do not regress
- **SSRF:** `assertSafeUrl()` rejects non-http(s), localhost, private/reserved/metadata IPs (v4+v6),
  re-run on **every** redirect hop. Malformed = unsafe.
- **Authorization gate:** `POST /api/scan` requires `authorized:true`; UI consent checkbox mirrors it.
- **Passive only:** one GET/hop, identifying UA (do NOT spoof to evade bot protection — detect
  interstitial via `detectInterstitial()` and disclose instead).
- **No persistence of scan RESULTS.** Only persisted: `api_keys`/`monitors`/`profiles` in Postgres,
  legacy `data/rescans.json`. `scan_history` table is OPT-IN (paid monitoring), summary only.
- **Posture score is a heuristic indicator**, never an audit/certification. Keep that framing.
- **Badge GET can't carry consent** → kept safe by SSRF + rate limit + cache; gate behind domain
  ownership verification before public launch.

## Env vars
`PORT`, `SENTINELLOOK_API_KEYS`, `DATABASE_URL` (Supabase pooler URI, port 6543),
`SUPABASE_URL`, `SUPABASE_ANON_KEY`.
Phase 2 (TODO): `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_PRO`,
`STRIPE_PRICE_BUSINESS`, `APP_URL`.

## Status
**Done:** public deploy (Render + Supabase), DB-backed per-user API keys + plan quotas, Supabase Auth
login/signup, self-serve dashboard (keys + monitors), password reset, posture scoring, PDF/HTML
report, embeddable badge, email-auth checks, CORS check, interstitial/bot-challenge disclosure,
deep-scan crawl.

## TODO (build next)
1. **Stripe billing (Phase 2):** `lib/billing.js` + routes
   - `POST /api/billing/checkout` (auth) → Stripe Checkout session (mode `subscription`, price from
     `STRIPE_PRICE_PRO/BUSINESS`, `client_reference_id=userId`), return url.
   - `POST /api/billing/portal` (auth) → Stripe Customer Portal url.
   - `POST /api/stripe/webhook` → **raw body** (exempt from `express.json`), verify signature with
     `STRIPE_WEBHOOK_SECRET`; on `checkout.session.completed` / `customer.subscription.updated|deleted`:
     set `profiles.plan` (map price→plan), store `stripe_customer_id`, upsert `subscriptions` row.
   - Dashboard upgrade buttons (currently placeholders) call `/api/billing/checkout` + redirect.
   - **Webhook must read the raw request body** — register a json-skip for `/api/stripe/webhook`.
2. **Scheduled monitoring + email:** cron (node-cron or host scheduler) reads due monitors, runs
   `performScan`, writes `scan_history`, diffs vs last; send email (Resend/Postmark) on grade drop or
   new KEV CVE. Upgrade Render to always-on (Starter) for cron.
3. **Domain-ownership verification** (DNS TXT / file token) before scheduled scans + public badge.
4. **Reliability:** Redis rate limiter (Upstash) for multi-instance; retry/backoff on OSV/KEV.
5. **Legal:** lawyer review of `public/legal/*` before paid launch; privacy policy currently says
   "EU infrastructure" but Supabase is US — reconcile.

## Local run
```
npm install && npm start   # http://localhost:3000
# TLS-intercepting AV/proxy: node --use-system-ca server.js
```
DB/auth/Stripe features are no-op until their env vars are set (app still boots + scans).
