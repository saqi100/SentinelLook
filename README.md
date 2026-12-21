# data-shield-mvp

Website vulnerability + **exploited-in-the-wild** + data-protection signal scanner.

You give it a URL you own or are authorized to assess. It runs **passive** checks server-side
and returns a structured report: TLS, security headers, cookie flags, detected software (mapped to
known CVEs via OSV and cross-referenced against the **CISA KEV** catalog), and indicative
GDPR / DPDP / CCPA signals.

## Why this needs a backend

A browser cannot read another site's response headers or body (CORS blocks it), and shouldn't hold
API keys. So all fetching and analysis happens in a small Node server. The browser only renders the
report it returns.

## Architecture

```
sentinellook/
├── server.js              Express: serves the UI + POST /api/scan, rate limiting, no result storage
├── lib/
│   ├── ssrf.js            URL validation; blocks private/reserved IPs and cloud metadata
│   ├── fetchSite.js       Safe fetch: timeout, 2MB cap, TLS cert, per-redirect SSRF re-check
│   ├── analyzeHeaders.js  Security header checks (HSTS, CSP, X-Frame-Options, ...)
│   ├── analyzeCookies.js  Secure / HttpOnly / SameSite flag checks
│   ├── fingerprint.js     Detects stack + versioned JS libs (→ npm ecosystem)
│   ├── compliance.js      Maps signals to GDPR/DPDP/CCPA controls (indicative only)
│   ├── cve.js             OSV lookup for detected components
│   └── kev.js             CISA KEV catalog fetch + 6h cache
└── public/
    ├── index.html         The UI (vanilla JS + Tailwind/lucide via CDN)
    └── legal/             Privacy, Terms, Acceptable Use, Fair Usage (DRAFTS — lawyer review needed)
```

## Run it

Requires **Node.js 18+** (uses the built-in `fetch`).

```bash
npm install
npm start
# open http://localhost:3000
```

Or with Docker:

```bash
docker build -t sentinellook .
docker run -p 3000:3000 sentinellook
```

In the UI, tick the authorization box, enter a URL, and **Run scan**. If outbound calls to OSV/CISA
are blocked on your network, **Load sample result** shows the full report UI offline.

> Note: this project was written to run on Node 18+ but was not executed in the environment it was
> generated in. If you hit an issue on first run, it'll almost certainly be a missing `npm install`
> or a Node version below 18.

## What it checks

- **TLS** — issuer, protocol, expiry (server-side certificate inspection).
- **Security headers** — HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
  Permissions-Policy; flags Server / X-Powered-By disclosure.
- **Cookies** — missing Secure / HttpOnly / SameSite.
- **Technologies** — server software, WordPress version, and versioned JS libraries (jQuery,
  Bootstrap, Angular, Vue, React, lodash).
- **Known CVEs** — detected versioned components are looked up in OSV; each CVE is checked against
  the CISA KEV catalog and flagged if **actively exploited**.
- **Data-protection signals** — HTTPS/HSTS, privacy-policy presence, cookie-consent heuristic,
  security.txt. Indicative, **not** a legal determination.

## Safety built in

- **Authorization gate** — `/api/scan` refuses requests without the `authorized` flag, mirroring the
  UI checkbox and the Acceptable Use Policy.
- **SSRF protection** — private, loopback, link-local and reserved IPs are refused, re-checked on
  every redirect, so the scanner can't be turned against internal infra or `169.254.169.254`.
- **No persistence** — scan results are returned and not stored server-side (retention = none in this
  MVP). The UI shows a 24h auto-delete countdown to model the production policy.
- **Rate limiting** — naive 10 scans/min per IP (replace with Redis in production).

## Limitations (be honest with users)

- Passive, single-page checks only. No crawling, no active exploitation, no authenticated scans.
- Fingerprinting covers a handful of common technologies; not a full Wappalyzer/WhatWeb.
- CVE coverage is as good as OSV for the detected components (strong for npm libraries; weaker for
  CMS core like WordPress, which lives mainly in NVD).
- Compliance output is **signals**, not certification or legal advice.

## Before you launch

1. Have a privacy/tech lawyer review the docs in `public/legal/` — especially the **Acceptable Use
   Policy** (it shifts authorization responsibility to the user) and the cross-border wording.
2. Move rate limiting and any storage to a real datastore; add accounts and quotas.
3. Add an NVD source (with API key) and a richer fingerprinter to widen CVE coverage.
4. Consider verifying domain ownership before allowing active checks.

## Roadmap

- Domain-ownership verification → unlock active/authenticated checks
- Uploaded-binary / APK analysis (MobSF, Grype/Trivy)
- Sandbox for active testing (gated behind ownership)
- Scheduled re-scans + email alerts when a new KEV affects your stack

## License

[MIT](LICENSE)
