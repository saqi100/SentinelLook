const express = require("express");
const path = require("path");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { fetchSite } = require("./lib/fetchSite");
const { analyzeHeaders } = require("./lib/analyzeHeaders");
const { analyzeCookies } = require("./lib/analyzeCookies");
const { fingerprint } = require("./lib/fingerprint");
const { compliance } = require("./lib/compliance");
const { findCves } = require("./lib/cve");
const { getKevSet } = require("./lib/kev");
const { extractLinks } = require("./lib/crawl");
const { scoreReport } = require("./lib/score");
const { postureBadge } = require("./lib/badge");
const { emailSecurity } = require("./lib/emailSecurity");
const { scheduleRescan } = require("./lib/scheduler");
const db = require("./lib/db");
const auth = require("./lib/auth");

const app = express();
app.set("trust proxy", 1); // accurate req.ip for rate limiting when behind a proxy

// helmet hardens SentinelLook's OWN responses. CSP is disabled because the UI is a
// single inline <script> + inline styles; helmet's default CSP would block it.
// (Revisit with nonces/hashes if the frontend is later split into external files.)
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(__dirname, "public")));

// UI scan rate limit: 10 / minute / IP (persistent limiter, replaces the old Map)
const scanLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Rate limit reached (10 scans/minute). Please slow down." },
});
app.use("/api/scan", scanLimiter);

app.get("/api/health", (_req, res) => res.json({ ok: true }));

// --- deep-scan tuning -------------------------------------------------------
const DEEP_MAX_PAGES = 5; // additional same-origin pages beyond the landing page
const DEEP_POOL = 3;      // max concurrent fetches (be polite to the target)

// run an async fn over items with bounded concurrency; failures resolve to null
async function pool(items, n, fn) {
  const results = new Array(items.length).fill(null);
  let i = 0;
  const worker = async () => {
    while (i < items.length) {
      const idx = i++;
      try { results[idx] = await fn(items[idx]); } catch { results[idx] = null; }
    }
  };
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, worker));
  return results;
}

// passive presence check for common well-known files (deep scan only)
async function probeWellKnown(origin) {
  const files = [
    { path: "/robots.txt", label: "robots.txt" },
    { path: "/sitemap.xml", label: "sitemap.xml" },
    { path: "/.well-known/security.txt", label: "security.txt" },
    { path: "/humans.txt", label: "humans.txt" },
  ];
  return pool(files, DEEP_POOL, async (f) => {
    try {
      const r = await fetchSite(origin + f.path, 1);
      return { label: f.label, path: f.path, found: r.status === 200 };
    } catch {
      return { label: f.label, path: f.path, found: null };
    }
  });
}

// Detect when the fetched page is an anti-bot challenge / interstitial / block page
// rather than the site's real content. Sites commonly serve these to non-browser
// User-Agents (we use an honest, identifying UA and do NOT spoof to evade them).
// Returns a short reason string, or null when the content looks genuine.
function detectInterstitial(html) {
  const h = html || "";
  const sigs = [
    [/bm-verify|botmanager|\b_abck\b|imperva|incapsula/i, "a bot-management challenge"],
    [/just a moment|cf-browser-verification|cf_chl|challenge-platform|attention required/i, "a Cloudflare challenge"],
    [/robot check|enter the characters you see|to discuss automated access/i, "an Amazon robot check"],
    [/access denied|you (?:have been|are) blocked|request unblock|permission to access/i, "an access-denied / block page"],
    [/\b(?:re)?captcha\b|hcaptcha|px-captcha|perimeterx|datadome/i, "a CAPTCHA challenge"],
    [/<meta[^>]+http-equiv=["']?refresh["']?[^>]*(?:verify|challenge|captcha|bm-verify)/i, "a verification redirect"],
  ];
  for (const [rx, reason] of sigs) if (rx.test(h)) return reason;
  // thin page: too little content to assess (interstitial, or a JS-only app shell)
  const links = (h.match(/<a\b/gi) || []).length;
  if (h.length < 1500 && links < 3) return "very little content (interstitial or a JS-only page)";
  return null;
}

function dedupeTech(techs) {
  const seen = new Set();
  return techs.filter((t) => {
    const k = `${t.name}|${t.version}|${t.source}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function normalizeTarget(url) {
  let target = String(url || "").trim();
  if (!/^https?:\/\//i.test(target)) target = "https://" + target;
  return target;
}

// Core scan pipeline shared by /api/scan and /api/badge. Returns the full report
// object (never writes the response). SSRF is enforced inside fetchSite() on every hop.
async function performScan(target, isDeep) {
  {
    const site = await fetchSite(target);
    const origin = new URL(site.finalUrl).origin;

    // Header / cookie / TLS / compliance signals come from the landing page (representative).
    const findings = analyzeHeaders(site.headers);
    const cookieResult = analyzeCookies(site.headers["set-cookie"]);
    let cookieFindings = cookieResult.findings;
    let cookieCount = cookieResult.count;
    let technologies = fingerprint(site.headers, site.body || "");
    const complianceSignals = compliance(site.headers, site.body || "", cookieCount, site.finalUrl);

    const pagesScanned = [{ url: site.finalUrl, status: 200 }];
    let discovery = null;

    // ---- deep scan: crawl a few same-origin pages + probe well-known files ----
    if (isDeep) {
      const links = extractLinks(site.body || "", site.finalUrl).slice(0, DEEP_MAX_PAGES);
      const [crawled, wellKnown] = await Promise.all([
        pool(links, DEEP_POOL, (u) => fetchSite(u)),
        probeWellKnown(origin),
      ]);

      const cookieSeen = new Set(cookieFindings.map((f) => f.title));
      links.forEach((linkUrl, idx) => {
        const page = crawled[idx];
        if (!page) return;
        pagesScanned.push({ url: page.finalUrl || linkUrl, status: page.status });
        // widen technology + CVE coverage across pages
        technologies.push(...fingerprint(page.headers, page.body || ""));
        // catch insecure cookies set on other pages
        const c = analyzeCookies(page.headers["set-cookie"]);
        cookieCount += c.count;
        for (const f of c.findings)
          if (!cookieSeen.has(f.title)) { cookieSeen.add(f.title); cookieFindings.push(f); }
      });

      technologies = dedupeTech(technologies);
      discovery = wellKnown;

      // HTTP→HTTPS redirect posture (securityheaders.com-style): does the plain
      // http:// origin force a redirect to https://? fetchSite follows the chain.
      try {
        const httpUrl = origin.replace(/^https:/i, "http:");
        const h = await fetchSite(httpUrl, 3);
        if (!String(h.finalUrl || "").startsWith("https:"))
          findings.push({
            type: "missing-header",
            title: "HTTP does not redirect to HTTPS",
            severity: "HIGH",
            detail: "Plain http:// is served without redirecting to https:// — force a 301 to HTTPS.",
          });
      } catch { /* http probe is best-effort */ }

      // If a privacy policy link appears on ANY crawled page, upgrade that signal.
      const privacyIdx = complianceSignals.findIndex((c) => /Privacy notice/i.test(c.control));
      if (privacyIdx >= 0 && complianceSignals[privacyIdx].status === "fail") {
        const anyPrivacy = crawled.some(
          (p) => p && /href=["'][^"']*privacy[^"']*["']|privacy policy/i.test(p.body || "")
        );
        if (anyPrivacy)
          complianceSignals[privacyIdx] = {
            control: complianceSignals[privacyIdx].control,
            status: "pass",
            detail: "A privacy policy link was found on another page of the site.",
          };
      }
    }

    // security.txt probe (best effort) — single point so it isn't duplicated by deep discovery
    try {
      const st = await fetchSite(origin + "/.well-known/security.txt", 1);
      complianceSignals.push({
        control: "Vulnerability disclosure (security.txt)",
        status: st.status === 200 ? "pass" : "warn",
        detail: st.status === 200 ? "security.txt found." : "No security.txt found — consider publishing one.",
      });
    } catch {
      complianceSignals.push({
        control: "Vulnerability disclosure (security.txt)",
        status: "warn",
        detail: "Could not check security.txt.",
      });
    }

    // If the landing page is an anti-bot challenge / interstitial, content-derived
    // signals (privacy notice, cookie consent, tech fingerprint) are unreliable —
    // downgrade misleading "fail"s to inconclusive and flag it for the UI.
    const contentWarning = detectInterstitial(site.body || "");
    if (contentWarning) {
      for (const c of complianceSignals) {
        if (/Privacy notice|Cookie consent/i.test(c.control) && c.status === "fail") {
          c.status = "warn";
          c.detail = `Inconclusive — the site returned ${contentWarning}, so page content could not be assessed.`;
        }
      }
    }

    const cves = await findCves(technologies);
    const kev = await getKevSet();
    const vulnerabilities = cves
      .map((v) => ({ ...v, exploited: kev ? v.cves.some((c) => kev.has(c)) : null }))
      .sort((a, b) => (b.exploited === true) - (a.exploited === true));

    // Email authentication posture (SPF/DKIM/DMARC) for the scanned domain.
    let host = "";
    try { host = new URL(site.finalUrl).hostname; } catch { /* ignore */ }
    const email = await emailSecurity(host);

    const cookies = { count: cookieCount, findings: cookieFindings };
    const posture = scoreReport({
      target: site.finalUrl,
      tls: site.cert,
      findings,
      cookies,
      vulnerabilities,
      compliance: complianceSignals,
      email,
    });

    // redirect chain followed for the primary URL (securityheaders-style)
    const redirects = (site.hops || []).map((h) => ({ url: h.url, status: h.status }));

    // Results are returned and NOT persisted server-side (retention = none).
    return {
      mode: isDeep ? "deep" : "standard",
      target: site.finalUrl,
      requestedUrl: target,
      contentWarning,
      posture,
      email,
      tls: site.cert,
      hops: site.hops,
      redirects,
      pagesScanned,
      discovery,
      findings,
      cookies,
      technologies,
      compliance: complianceSignals,
      vulnerabilities,
      kevAvailable: !!kev,
      scannedAt: new Date().toISOString(),
      note: isDeep
        ? `Deep scan: crawled ${pagesScanned.length} same-origin page(s) and aggregated detected components. Passive checks only — not a certification.`
        : "Passive checks on a single page. Not a certification — verify findings before acting.",
    };
  }
}

app.post("/api/scan", async (req, res) => {
  const { url, authorized, deep } = req.body || {};
  if (!authorized)
    return res.status(400).json({
      error: "Authorization required: confirm you own or are permitted to assess this site.",
    });
  if (!url || typeof url !== "string") return res.status(400).json({ error: "Provide a url." });

  try {
    const report = await performScan(normalizeTarget(url), !!deep);
    res.json(report);
  } catch (e) {
    res.status(400).json({ error: (e && e.message) || "Scan failed." });
  }
});

// --- Embeddable posture badge -----------------------------------------------
// GET /api/badge?url=example.com[&label=security]  →  shields-style SVG of the grade.
//
// A badge is a plain <img> GET, so it cannot carry the consent checkbox /api/scan
// requires. We keep it safe by: (1) SSRF protection (via performScan→fetchSite),
// (2) a dedicated per-IP rate limit, and (3) a result cache so README loads don't
// re-scan. For a PUBLIC launch, gate this behind domain-ownership verification
// (DNS TXT / file token) — see roadmap. Standard (single-page) scan only.
const BADGE_TTL = 60 * 60 * 1000; // 1h
const badgeCache = new Map();     // target -> { posture, ts }
const badgeHits = new Map();      // ip -> timestamps

function sendBadge(res, svg, maxAgeSec) {
  res.set("Content-Type", "image/svg+xml; charset=utf-8");
  res.set("Cache-Control", `max-age=${maxAgeSec}`);
  res.send(svg);
}

app.get("/api/badge", async (req, res) => {
  const label = typeof req.query.label === "string" && req.query.label ? req.query.label : "SentinelLook";

  // per-IP rate limit (20/min) — lenient because most hits are cached
  const ip = req.ip || "x";
  const now = Date.now();
  const recent = (badgeHits.get(ip) || []).filter((t) => now - t < 60000);
  if (recent.length >= 20) return sendBadge(res, postureBadge(null, label), 30);
  recent.push(now);
  badgeHits.set(ip, recent);

  const url = req.query.url;
  if (!url || typeof url !== "string")
    return sendBadge(res, postureBadge({ grade: null }, label), 30);

  const target = normalizeTarget(url);
  try {
    const cached = badgeCache.get(target);
    let posture;
    if (cached && now - cached.ts < BADGE_TTL) {
      posture = cached.posture;
    } else {
      const report = await performScan(target, false);
      posture = report.posture;
      badgeCache.set(target, { posture, ts: now });
    }
    sendBadge(res, postureBadge(posture, label), 3600);
  } catch {
    // scan failed (unreachable / SSRF-refused / invalid) — render a neutral badge
    sendBadge(res, postureBadge(null, label), 120);
  }
});

// --- CI/CD API v1 (SecurityHeaders.com drop-in) -----------------------------
function apiKeys() {
  return (process.env.SENTINELLOOK_API_KEYS || "").split(",").map((s) => s.trim()).filter(Boolean);
}
// DB-backed keys (per-user, plan-aware) first; env keys are an admin fallback.
async function apiAuth(req, res, next) {
  const key = req.get("x-api-key") || req.query.key;
  const envKeys = apiKeys();
  if (!key) {
    if (!db.dbEnabled && !envKeys.length) return res.status(501).json({ error: "API key auth not configured" });
    return res.status(401).json({ error: "Invalid or missing API key" });
  }
  if (db.dbEnabled) {
    const found = await db.findApiKey(String(key));
    if (found) { req._apiKey = String(key); req._userId = found.userId; req._plan = found.plan; return next(); }
  }
  if (envKeys.includes(String(key))) { req._apiKey = String(key); req._plan = "admin"; return next(); }
  if (!db.dbEnabled && !envKeys.length) return res.status(501).json({ error: "API key auth not configured" });
  return res.status(401).json({ error: "Invalid or missing API key" });
}
// Per-key hourly limit, varying by plan. Keyed per API key (separate from UI limiter).
const PLAN_HOURLY = { free: 60, pro: 1000, business: 10000, admin: 100000 };
const apiLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: (req) => PLAN_HOURLY[req._plan] || 60,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => req._apiKey || req.ip,
  message: { error: "Rate limit reached for your plan. Upgrade for a higher quota." },
});

app.get("/api/v1/scan/status", async (_req, res) => {
  const kev = await getKevSet();
  res.json({ ok: true, kev_feed: !!kev, timestamp: new Date().toISOString() });
});

app.get("/api/v1/scan", apiAuth, apiLimiter, async (req, res) => {
  const url = req.query.url;
  if (!url || typeof url !== "string") return res.status(400).json({ error: "Provide ?url=" });
  try {
    const deep = req.query.deep === "true" || req.query.deep === "1";
    const report = await performScan(normalizeTarget(url), deep);
    res.json({ ...report, meta: { version: "1.0", docs: "https://yourdomain/api-docs" } });
  } catch (e) {
    res.status(400).json({ error: (e && e.message) || "Scan failed." });
  }
});

// --- Scheduled re-scan jobs (beta; schema only — no email sending yet) -------
app.use("/api/monitor", rateLimit({ windowMs: 60 * 1000, max: 10, standardHeaders: true, legacyHeaders: false }));
app.post("/api/monitor", (req, res) => {
  const { url, email, frequencyDays } = req.body || {};
  if (!url || typeof url !== "string") return res.status(400).json({ error: "Provide a url." });
  if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(String(email)))
    return res.status(400).json({ error: "Provide a valid email." });
  try {
    const job = scheduleRescan(normalizeTarget(url), String(email), Number(frequencyDays) || 7);
    res.json({ ok: true, job, note: "Beta — re-scan scheduled. No emails are sent yet; alerts coming soon." });
  } catch {
    res.status(500).json({ error: "Could not schedule re-scan." });
  }
});

// --- Dashboard API (Supabase-Auth protected) -------------------------------
// Public frontend config (safe to expose: project URL + publishable/anon key).
app.get("/api/config", (_req, res) =>
  res.json({ supabaseUrl: auth.SUPABASE_URL, supabaseKey: auth.SUPABASE_ANON_KEY, authEnabled: auth.authEnabled })
);

const acctLimiter = rateLimit({ windowMs: 60 * 1000, max: 30, standardHeaders: true, legacyHeaders: false });
app.use("/api/me", acctLimiter);
app.use("/api/keys", acctLimiter);
app.use("/api/monitors", acctLimiter);

app.get("/api/me", auth.requireAuth, async (req, res) => {
  try {
    const profile = await db.ensureProfile(req.user.id, req.user.email);
    res.json({ id: req.user.id, email: req.user.email, plan: (profile && profile.plan) || "free" });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get("/api/keys", auth.requireAuth, async (req, res) => {
  try { res.json({ keys: await db.listApiKeys(req.user.id) }); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

app.post("/api/keys", auth.requireAuth, async (req, res) => {
  try {
    await db.ensureProfile(req.user.id, req.user.email);
    const { raw, ...meta } = await db.createApiKey(req.user.id, (req.body && req.body.name) || "key");
    res.json({ ok: true, key: raw, meta, note: "Copy this key now — it is shown only once." });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post("/api/keys/:id/revoke", auth.requireAuth, async (req, res) => {
  try { res.json({ ok: await db.revokeApiKey(req.user.id, req.params.id) }); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

app.get("/api/monitors", auth.requireAuth, async (req, res) => {
  try { res.json({ monitors: await db.listMonitors(req.user.id) }); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

app.post("/api/monitors", auth.requireAuth, async (req, res) => {
  const { url, frequencyDays } = req.body || {};
  if (!url || typeof url !== "string") return res.status(400).json({ error: "Provide a url." });
  try {
    await db.ensureProfile(req.user.id, req.user.email);
    res.json({ ok: true, monitor: await db.addMonitor(req.user.id, normalizeTarget(url), frequencyDays) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete("/api/monitors/:id", auth.requireAuth, async (req, res) => {
  try { res.json({ ok: await db.removeMonitor(req.user.id, req.params.id) }); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`SentinelLook running on http://localhost:${PORT}`));
