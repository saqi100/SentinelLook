# CLAUDE.md — SentinelLook

Guidance for Claude (and humans) working in this repo. Read this before changing scan
logic, the request path, or the authorization/SSRF safety rails.

## What this is

SentinelLook is a **passive** website security + data-protection signal scanner (MVP).
Given a single URL the user is authorized to assess, it fetches **one page** server-side and
reports:

- **TLS** certificate summary (issuer, protocol, expiry)
- **Security headers** present/missing (HSTS, CSP, X-Frame-Options, etc.)
- **Cookie** flags (Secure / HttpOnly / SameSite)
- **Technology fingerprint** (server software, generators, versioned JS libs)
- **Known CVEs** for fingerprinted components via the **OSV** database
- **Exploited-in-the-wild** flagging by cross-referencing the **CISA KEV** catalog
- **Data-protection & framework signals** (indicative GDPR / CCPA / DPDP / **PCI DSS / SOC 2 /
  HIPAA** markers — *not* legal advice or an audit)
- **Security score & grade** (0–100 + A+–F) and a downloadable standalone HTML **report**

It is **not** an active scanner, a pentest tool, or a compliance certification. Keep it that way.
The score is a heuristic posture indicator — never present it as an audit or certification.

## Architecture

CommonJS, Node ≥ 18, Express. No build step — the frontend is static HTML served from `public/`.

```
server.js                 Express app: rate limit, /api/health, /api/scan orchestration
lib/
  ssrf.js                 assertSafeUrl() — blocks private/reserved IPs & non-http(s). SAFETY-CRITICAL.
  fetchSite.js            Raw http(s).request fetch (needs peer cert); re-checks SSRF on every redirect
                          hop; decompresses gzip/deflate/br responses (else body is binary garbage)
  analyzeHeaders.js       Security-header presence/quality checks
  analyzeCookies.js       Set-Cookie flag analysis
  fingerprint.js          Stack/library detection (maps JS libs to npm ecosystem for OSV)
  compliance.js           Maps observable signals -> data-protection controls (indicative only)
  cve.js                  OSV lookups (api.osv.dev) for fingerprinted components
  kev.js                  Fetches + caches the CISA KEV catalog (6h TTL), serves stale on failure
  crawl.js                extractLinks() — same-origin link extraction for deep scan. SSRF still enforced by fetchSite.
  score.js                scoreReport() — defensible posture indicator: 0–100 score, A–F grade,
                          STRONG..CRITICAL label, traceable deductions (heuristic, not an audit)
  badge.js                postureBadge() — shields-style SVG grade badge for /api/badge
  emailSecurity.js        SPF/DKIM/DMARC via DNS TXT (dns.promises). `available` flag = resolver
                          reachable (don't penalise score when DNS is down). Missing SPF/DMARC = -5 each.
  scheduler.js            Re-scan job store. ONLY thing written to disk → data/rescans.json.
                          scheduleRescan / listRescans / markScanned. No email sending yet (beta).
public/
  index.html             Single-page UI (Tailwind v4 + lucide, vendored locally — see Frontend)
  vendor/                tailwind.js, lucide.min.js  (NO runtime CDN dependency)
  legal/                 Privacy / Terms / Acceptable Use / Fair Usage
```

### Request flow (`POST /api/scan`)
1. Rate-limit gate (in-memory, 10 req/min/IP) → 429 if exceeded.
2. Require `authorized === true` in the body → 400 otherwise. **Do not remove this.**
3. Normalize URL (prepend `https://` if no scheme). Read optional `deep` flag.
4. `fetchSite()` → which calls `assertSafeUrl()` **before every hop** (redirects can bypass SSRF).
5. Run analyzers (headers, cookies, fingerprint, compliance) on the landing page.
6. **Deep mode (`deep: true`):** `extractLinks()` pulls same-origin links; up to `DEEP_MAX_PAGES`
   (5) extra pages are fetched with bounded concurrency (`DEEP_POOL` = 3), each through
   `fetchSite()` (so SSRF + body/time caps still apply). Technologies and cookie findings are
   aggregated/deduped across all pages; well-known files (robots/sitemap/security.txt/humans) are
   probed. Headers/TLS/compliance stay from the landing page (representative).
7. Best-effort `security.txt` probe (single source, both modes). Deep mode also checks the
   HTTP→HTTPS redirect posture (securityheaders-style) and surfaces the redirect chain (`hops`).
8. `findCves()` (OSV) over the (unioned) technologies → annotate each with `exploited` via `getKevSet()` (KEV).
9. `scoreReport()` computes a `posture` object — `{ score, grade, label, deductions[], rationale }`
   — where every deduction traces to a specific finding (the listed deductions sum exactly to the
   score). Grade bands: A≥90 STRONG · B≥75 ADEQUATE · C≥50 WEAK · D≥25 AT RISK · F<25 CRITICAL.
   KEV-exploited CVEs are penalised hardest; compliance fails are *not* re-counted when they mirror
   an already-deducted header/TLS issue (no double-penalising one root cause).
10. Return JSON incl. `mode`, `posture`, `redirects`, `pagesScanned`,
    `discovery`. **Results are not persisted server-side** (retention = none). The UI shows a
    client-side 24h auto-delete countdown, an "Erase now" button, and a client-side **Download
    report** (self-contained HTML, built in `index.html` — no server round-trip).

### API endpoints
- `POST /api/scan` — UI scan. Needs `authorized:true`. Rate-limited 10/min/IP (`express-rate-limit`).
- `GET  /api/badge?url=&label=` — embeddable SVG grade badge (SSRF + 20/min + 1h cache, standard scan only).
- `GET  /api/v1/scan?url=&key=` — CI/CD API. Key via `?key=` or `x-api-key`; keys in env
  `SENTINELLOOK_API_KEYS` (comma list). No keys → 501. Rate-limited **60/hour per key**. Returns the
  scan JSON + `meta:{version,docs}`. Drop-in for the SecurityHeaders.com API. Docs: `public/api-docs.html`.
- `GET  /api/v1/scan/status` — `{ ok, kev_feed, timestamp }`. No auth.
- `POST /api/monitor` — schedule a re-scan job (beta, no email yet). Writes `data/rescans.json`.
- `GET  /api/health` — liveness.

`helmet()` hardens our own response headers (CSP disabled — the UI is one inline `<script>`; revisit
with nonces if the frontend is split out). Self-response findings (jsPDF, Tailwind, lucide) are vendored
under `public/vendor/` (no runtime CDN — `cdn.tailwindcss.com` is DNS-blocked in some environments).

## Safety rules — do not regress these

- **Authorization gate (server).** `/api/scan` rejects any request without `authorized: true`.
  The UI mirrors this: the **Run scan** button stays disabled until the consent checkbox is ticked
  (`syncGate()` in `index.html`). This is the product's core "authorized assessment only" promise.
- **SSRF protection (`lib/ssrf.js`).** `assertSafeUrl()` rejects non-http(s) schemes, `localhost`,
  and any host that resolves to private/loopback/link-local/CGNAT/multicast/reserved ranges
  (IPv4 + IPv6, incl. IPv4-mapped and `169.254.169.254` cloud metadata). It is re-run on **every
  redirect hop** in `fetchSite()` — never "optimize" that away. Malformed/unknown input is treated
  as unsafe by default.
- **Passive only.** One GET per hop, 2 MB body cap (8 MB after decompression), 10 s timeout,
  **honest identifying User-Agent**. No fuzzing, no auth bypass, no payloads, no port scanning. Do
  NOT spoof a browser UA to evade bot protection — that's detection-evasion. Instead, when a site
  serves an anti-bot challenge/interstitial, `detectInterstitial()` flags it as `contentWarning`
  and content-derived signals (privacy/cookie) are downgraded to inconclusive (not "fail").
- **Deep-scan crawl stays on-origin.** `crawl.js` only returns links whose scheme+host+port match
  the landing page, and every fetched URL still passes through `assertSafeUrl()` in `fetchSite()`.
  Keep the page cap (`DEEP_MAX_PAGES`) and concurrency cap (`DEEP_POOL`) — don't let deep mode turn
  into an unbounded crawler or a way to fan out requests to arbitrary hosts.
- **Badge endpoint caveat (`GET /api/badge`).** A badge is a plain `<img>` GET, so it *cannot*
  carry the `authorized` consent flag `/api/scan` requires. It stays safe via: SSRF (through
  `performScan`→`fetchSite`), a dedicated per-IP rate limit, and a 1h result cache (so README loads
  don't re-scan). It runs **standard** (single-page) scans only. Before a PUBLIC launch, gate it
  behind per-domain ownership verification (DNS TXT / file token) — see roadmap. Don't widen it to
  deep scans or remove the cache/limit.
- **No persistence of scan results.** Scan results are NEVER written to disk. The ONLY thing persisted
  is re-scan job metadata in `data/rescans.json` (via `scheduler.js`) — `data/` is git-ignored. Don't
  add server-side storage of scan results or targets without an explicit product + legal/privacy decision.
- **Indicative, not authoritative.** Compliance output is a signal, never a determination. Keep the
  "not legal advice / not a certification" framing in UI and responses.

## Frontend notes

- **No runtime CDN.** Tailwind (v4 browser/JIT build) and lucide are vendored under
  `public/vendor/` and referenced with local paths. This is deliberate: `cdn.tailwindcss.com`
  does not resolve in some environments (DNS-blocked), which previously left the page unstyled.
  To refresh: re-download `@tailwindcss/browser@4` and `lucide@latest` from unpkg into `public/vendor/`.
- **Tailwind v4 gotchas** if you add markup: gradients are `bg-linear-to-*` (not `bg-gradient-to-*`);
  the v4 JIT engine watches DOM mutations, so utility classes inside JS-injected `innerHTML` (the
  results) are picked up automatically.
- **Watch JS string escaping.** A `'Let\'s Encrypt'`-style mis-escape in the inline `<script>` will
  break the *entire* script (the consent listener included) and silently grey out the Run button.
  Prefer double-quoted strings for values containing apostrophes.

## Running locally

```bash
npm install
npm start           # http://localhost:3000   (npm run dev for --watch)
```

- **TLS-intercepting AV/proxy (e.g. Norton, corporate MITM):** outbound HTTPS may fail with
  `unable to verify the first certificate`. Start Node with the system trust store:
  `node --use-system-ca server.js`. The preview launch config (`.claude/launch.json`) already does
  this. It's environment-specific — not needed in clean environments or the Docker image.

## Roadmap (MVP → beyond)

- **Reliability:** swap in-memory rate limit for Redis; retry/backoff + circuit-breaker on OSV/KEV.
- **Coverage:** more fingerprints (CMS/framework versions), `.well-known/security.txt` parsing,
  mixed-content and cookie-scope checks. (Multi-page deep crawl shipped — see `crawl.js` / `deep` flag;
  could grow to depth>1, sitemap-driven crawling, per-page header diffing.)
- **Reporting:** exportable PDF/JSON report, shareable (signed, expiring) result links, severity scoring.
  (Posture score, downloadable HTML report, and embeddable SVG badge `/api/badge` shipped.)
- **Trust:** persisted audit log of *who authorized what* (privacy-reviewed), per-domain ownership
  verification (DNS TXT / file token) before scanning.
- **Product:** auth + saved targets, scheduled re-scans, diff between scans, webhook/email alerts on
  new exploited-in-wild CVEs.

## Conventions

- CommonJS (`require`/`module.exports`), no transpiler. Keep modules small and single-purpose.
- Network calls fail soft (return empty/stale rather than throwing the whole scan) — preserve that.
- Match the existing terse comment style: a short "what + why" header per module.
