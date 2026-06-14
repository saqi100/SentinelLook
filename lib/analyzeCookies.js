// Flags cookies missing Secure / HttpOnly / SameSite.
function analyzeCookies(setCookie) {
  const arr = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  const findings = [];
  for (const c of arr) {
    const name = c.split("=")[0].trim();
    const low = c.toLowerCase();
    const missing = [];
    if (!low.includes("secure")) missing.push("Secure");
    if (!low.includes("httponly")) missing.push("HttpOnly");
    if (!low.includes("samesite")) missing.push("SameSite");
    if (missing.length)
      findings.push({
        type: "cookie",
        title: `Cookie "${name}" missing ${missing.join(", ")}`,
        severity: "MEDIUM",
        detail: "Set Secure, HttpOnly and SameSite to protect session and tracking cookies.",
      });
  }
  return { count: arr.length, findings };
}

module.exports = { analyzeCookies };
