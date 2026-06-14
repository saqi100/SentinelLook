// Maps observable technical signals to data-protection controls.
// These are INDICATIVE signals, not a legal compliance determination.
function compliance(headers, html, cookieCount, finalUrl) {
  const low = html.toLowerCase();
  const items = [];
  const push = (control, status, detail) => items.push({ control, status, detail }); // pass | warn | fail

  // Encryption in transit
  const isHttps = finalUrl.startsWith("https:");
  if (isHttps && headers["strict-transport-security"])
    push("Encryption in transit (GDPR Art.32 / DPDP §8)", "pass", "HTTPS with HSTS enabled.");
  else if (isHttps)
    push("Encryption in transit (GDPR Art.32 / DPDP §8)", "warn", "HTTPS present but HSTS header missing.");
  else
    push("Encryption in transit (GDPR Art.32 / DPDP §8)", "fail", "Site is not served over HTTPS.");

  // Privacy notice — broadened: many sites use "Privacy Notice/Statement/Center" and link to a
  // URL that doesn't contain the word "privacy" (e.g. Amazon's nodeId help page). Match the href,
  // common phrasings, or any anchor whose visible text mentions "privacy".
  const hasPrivacy =
    /href=["'][^"']*privac/i.test(html) ||
    /privacy\s*(policy|notice|statement|cent(er|re)|preferences|choices|&amp;|&|and)/i.test(low) ||
    /<a\b[^>]*>[^<]*privacy[^<]*<\/a>/i.test(html);
  push(
    "Privacy notice present (GDPR Art.13 / CCPA / DPDP §5)",
    hasPrivacy ? "pass" : "fail",
    hasPrivacy ? "A privacy policy link or reference was found." : "No privacy policy link detected."
  );

  // Cookie consent — broadened: real consent-manager (CMP) vendors + common banner phrasing.
  const banner =
    (/cookie/.test(low) &&
      /(consent|accept|manage|preferences|settings|cookie policy|we use cookies|allow cookies|reject)/.test(low)) ||
    /onetrust|cookiebot|osano|didomi|quantcast|trustarc|usercentrics|termly|cookieyes|iubenda|cky-consent|cookie-?law|cmplz|borlabs/.test(low);

  if (cookieCount > 0 && !banner)
    push("Cookie consent before non-essential cookies (GDPR / ePrivacy)", "warn",
      "Non-essential cookies appear to be set on load with no consent banner detected — get opt-in consent before setting them, or verify lawful basis.");
  else if (cookieCount > 0 && banner)
    push("Cookie consent for non-essential cookies (GDPR / ePrivacy)", "pass",
      "Cookies set on load and a consent / cookie banner was detected.");
  else if (banner)
    push("Cookie consent mechanism (GDPR / ePrivacy)", "pass", "A consent / cookie banner was detected.");
  else
    push("Cookie consent (GDPR / ePrivacy)", "pass", "No cookies observed on initial load.");

  // --- Security-framework signals (indicative only — observable transport/header posture) ---
  const hasHsts = !!headers["strict-transport-security"];
  const strongTransport = isHttps && hasHsts;
  const protectiveHeaders = ["content-security-policy", "x-frame-options", "x-content-type-options"]
    .filter((h) => headers[h]).length;

  // PCI DSS — encryption of data in transit (Req 4) + don't expose system info (Req 6.x hardening)
  push(
    "Encrypt transmission of sensitive data (PCI DSS v4.0 Req 4)",
    isHttps ? (strongTransport ? "pass" : "warn") : "fail",
    isHttps
      ? (strongTransport ? "Strong transport: HTTPS with HSTS." : "HTTPS present but HSTS missing — enforce encrypted transport.")
      : "Cardholder data would not be encrypted in transit (no HTTPS)."
  );

  // SOC 2 — Security (Common Criteria) protective controls / system hardening
  push(
    "Protective controls & hardening (SOC 2 CC6.1 / CC6.6)",
    protectiveHeaders >= 2 ? "pass" : protectiveHeaders === 1 ? "warn" : "fail",
    `${protectiveHeaders}/3 core protective headers present (CSP, X-Frame-Options, X-Content-Type-Options).`
  );

  // HIPAA — Transmission security for ePHI (Security Rule §164.312(e)(1))
  push(
    "Transmission security for ePHI (HIPAA §164.312(e)(1))",
    isHttps ? (strongTransport ? "pass" : "warn") : "fail",
    isHttps
      ? (strongTransport ? "ePHI would be encrypted in transit (TLS + HSTS)." : "TLS present; add HSTS to enforce encrypted transmission.")
      : "No TLS — any ePHI in transit would be unencrypted."
  );

  return items;
}

module.exports = { compliance };
