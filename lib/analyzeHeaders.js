// Checks for the presence and quality of common security headers.
const CHECKS = [
  { key: "strict-transport-security", name: "HSTS (Strict-Transport-Security)", sev: "HIGH",
    rec: "Add Strict-Transport-Security with a long max-age to force HTTPS." },
  { key: "content-security-policy", name: "Content-Security-Policy", sev: "HIGH",
    rec: "Define a CSP to reduce XSS and injection risk." },
  { key: "x-frame-options", name: "X-Frame-Options", sev: "MEDIUM",
    rec: "Set X-Frame-Options (or CSP frame-ancestors) to prevent clickjacking." },
  { key: "x-content-type-options", name: "X-Content-Type-Options", sev: "LOW",
    rec: "Set X-Content-Type-Options: nosniff." },
  { key: "referrer-policy", name: "Referrer-Policy", sev: "LOW",
    rec: "Set a Referrer-Policy to limit referrer leakage." },
  { key: "permissions-policy", name: "Permissions-Policy", sev: "LOW",
    rec: "Set a Permissions-Policy to restrict powerful browser features." },
];

function analyzeHeaders(headers) {
  const findings = [];
  for (const c of CHECKS) {
    if (!headers[c.key])
      findings.push({ type: "missing-header", title: `Missing ${c.name}`, severity: c.sev, detail: c.rec });
  }
  if (headers["server"])
    findings.push({ type: "info-disclosure", title: "Server header reveals software", severity: "LOW",
      detail: `Server: ${headers["server"]} — consider removing version details.` });
  if (headers["x-powered-by"])
    findings.push({ type: "info-disclosure", title: "X-Powered-By reveals software", severity: "LOW",
      detail: `X-Powered-By: ${headers["x-powered-by"]} — consider removing this header.` });

  // CORS: a wildcard or over-broad credentialed policy lets other origins read responses.
  const acao = headers["access-control-allow-origin"];
  const acac = String(headers["access-control-allow-credentials"] || "").toLowerCase() === "true";
  if (acao === "*") {
    findings.push({ type: "cors", title: "Wildcard CORS policy — any origin can read responses", severity: "HIGH",
      detail: "Access-Control-Allow-Origin: * lets any website read responses from this origin. Restrict it to trusted origins." });
  } else if (acao) {
    findings.push({ type: "cors", title: `CORS allows origin: ${acao}`, severity: "LOW",
      detail: "Confirm this Access-Control-Allow-Origin value is intended and trusted." });
    if (acac)
      findings.push({ type: "cors", title: "Credentialed CORS with broad origin trust", severity: "HIGH",
        detail: "Access-Control-Allow-Credentials: true with a non-wildcard origin — credentials are shared cross-origin; ensure the allowed origin is strictly trusted." });
  }
  return findings;
}

module.exports = { analyzeHeaders };
