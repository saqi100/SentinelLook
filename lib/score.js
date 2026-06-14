// Defensible heuristic posture indicator.
//
// "Defensible"  — every point deducted traces to a specific, user-visible finding (no black box).
// "Heuristic"   — informed inference over observable signals, not a proof or a pentest.
// "Posture"     — the aggregate security standing of the target at scan time.
// "Indicator"   — one score / grade / label communicating that posture at a glance.
//
// Weights and caps are a deliberate policy choice (CISA-KEV exploitation is penalised hardest).
// This reflects PASSIVE, known-issues-only checks — a perfect score does NOT mean the site is
// secure or legally compliant. Keep that framing in the UI; never present it as an audit.

const BANDS = [
  { min: 90, grade: "A", label: "STRONG" },
  { min: 75, grade: "B", label: "ADEQUATE" },
  { min: 50, grade: "C", label: "WEAK" },
  { min: 25, grade: "D", label: "AT RISK" },
  { min: 0,  grade: "F", label: "CRITICAL" },
];

function bandFor(score) {
  for (const b of BANDS) if (score >= b.min) return b;
  return BANDS[BANDS.length - 1];
}

function headerWeight(title) {
  if (/HSTS|Strict-Transport-Security/i.test(title)) return 10;
  if (/Content-Security-Policy/i.test(title)) return 10;
  if (/HTTP does not redirect/i.test(title)) return 5;
  if (/X-Frame-Options/i.test(title)) return 5;
  if (/X-Content-Type-Options/i.test(title)) return 3;
  if (/Referrer-Policy/i.test(title)) return 2;
  if (/Permissions-Policy/i.test(title)) return 2;
  return 4;
}

function vulnReason(v) {
  const id = (v.cves && v.cves[0]) || v.id || "vulnerability";
  if (v.exploited === true) return `${id} actively exploited in the wild (CISA KEV)`;
  return `${id} — ${String(v.severity || "unknown").toLowerCase()} severity CVE`;
}

// Apply a category up to a total cap; only the points that actually land are recorded,
// so the listed deductions always sum exactly to the score (fully traceable).
function applyCapped(items, weightOf, reasonOf, findingOf, cap, out) {
  let used = 0;
  for (const it of items) {
    if (used >= cap) break;
    const w = weightOf(it);
    if (w <= 0) continue;
    const applied = Math.min(w, cap - used);
    used += applied;
    const finding = findingOf ? findingOf(it) : null;
    out.push({ reason: reasonOf(it), points: -applied, ...(finding ? { finding } : {}) });
  }
}

function scoreReport({ target, tls, findings, cookies, vulnerabilities, compliance, email } = {}) {
  const deductions = [];
  const isHttps = String(target || "").startsWith("https:");

  // --- transport security ---
  if (!isHttps) deductions.push({ reason: "Not served over HTTPS", points: -20 });
  if (isHttps && tls && tls.protocol) {
    const m = tls.protocol.match(/TLSv?(\d+(?:\.\d+)?)/i);
    const ver = m ? parseFloat(m[1]) : null;
    if (ver !== null && ver < 1.2) deductions.push({ reason: `Weak TLS protocol (${tls.protocol})`, points: -10 });
  }

  // --- known vulnerabilities, bucketed & capped (KEV-exploited penalised hardest) ---
  const vulns = vulnerabilities || [];
  const isExpl = (v) => v.exploited === true;
  const sevIs = (v, s) => !isExpl(v) && v.severity === s;
  const fnd = (v) => v.component || (v.cves && v.cves[0]) || v.id;

  applyCapped(vulns.filter(isExpl),               () => 25, vulnReason, fnd, 50, deductions);
  applyCapped(vulns.filter((v) => sevIs(v, "CRITICAL")), () => 15, vulnReason, fnd, 30, deductions);
  applyCapped(vulns.filter((v) => sevIs(v, "HIGH")),     () => 10, vulnReason, fnd, 20, deductions);
  applyCapped(vulns.filter((v) => sevIs(v, "MEDIUM")),   () => 5,  vulnReason, fnd, 10, deductions);
  applyCapped(
    vulns.filter((v) => !isExpl(v) && !["CRITICAL", "HIGH", "MEDIUM"].includes(v.severity)),
    (v) => (v.severity === "LOW" ? 2 : 4), vulnReason, fnd, 8, deductions
  );

  // --- security headers (individual) + info disclosure (capped) ---
  const fs = findings || [];
  fs.filter((f) => f.type === "missing-header").forEach((f) =>
    deductions.push({ reason: f.title, points: -headerWeight(f.title) })
  );
  applyCapped(fs.filter((f) => f.type === "info-disclosure"), () => 3, (f) => f.title, null, 6, deductions);

  // --- cookie hygiene (capped) ---
  applyCapped((cookies && cookies.findings) || [], () => 5, (f) => f.title, null, 15, deductions);

  // --- compliance: ONLY the privacy-notice signal. The encryption/transport compliance fails
  //     (PCI/HIPAA/GDPR/SOC2) are downstream of the No-HTTPS / Missing-HSTS deductions already
  //     applied above — counting them again would double-penalise one root cause (not defensible).
  (compliance || []).forEach((c) => {
    if (c.status === "fail" && /Privacy notice/i.test(c.control))
      deductions.push({ reason: "No privacy policy / notice detected", points: -5 });
  });

  // --- email authentication (only when the DNS resolver actually answered) ---
  if (email && email.available) {
    if (!email.spf.present) deductions.push({ reason: "No SPF record (email spoofing risk)", points: -5, finding: email.domain });
    if (!email.dmarc.present) deductions.push({ reason: "No DMARC record (email spoofing risk)", points: -5, finding: email.domain });
  }

  const total = deductions.reduce((s, d) => s + d.points, 0);
  const score = Math.max(0, Math.min(100, 100 + total));
  const band = bandFor(score);
  deductions.sort((a, b) => a.points - b.points); // biggest deductions first

  return {
    score,
    grade: band.grade,
    label: band.label,
    deductions,
    rationale:
      "Defensible heuristic posture indicator: starts at 100, deducts for each observable finding " +
      "(CVEs weighted by CISA-KEV exploitation, transport security, OWASP secure-headers, cookie flags). " +
      "Passive and known-issues-only — not a pentest, audit, or legal-compliance certification.",
  };
}

module.exports = { scoreReport, bandFor, BANDS };
