// Builds a shields.io-style SVG badge for the posture grade, so site owners can
// embed a live "SentinelLook: A" badge in a README/footer. Pure string builder —
// no dependencies. The endpoint that serves this stays SSRF-gated + rate-limited
// + cached (see server.js); the badge itself is just rendering.

// grade → colour (greens → reds), matching the in-app gauge palette
function gradeColor(grade) {
  return ({
    "A+": "#2ea44f", A: "#2ea44f",
    B: "#a3c14a", C: "#dfb317", D: "#fe7d37", F: "#e05d44",
  })[grade] || "#9f9f9f";
}

function escXml(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" }[c])
  );
}

// crude but reliable text-width estimate for Verdana 11px (shields uses a font table;
// this average keeps the badge readable without bundling one)
function textWidth(s) {
  return Math.ceil(String(s).length * 6.5);
}

function badgeSvg({ label = "SentinelLook", message = "?", color = "#9f9f9f" } = {}) {
  label = String(label).slice(0, 40);
  message = String(message).slice(0, 40);
  const PAD = 7;
  const lw = textWidth(label) + PAD * 2;
  const mw = textWidth(message) + PAD * 2;
  const W = lw + mw;
  const lx = lw / 2;
  const mx = lw + mw / 2;
  const aria = `${label}: ${message}`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="20" role="img" aria-label="${escXml(aria)}">
  <title>${escXml(aria)}</title>
  <linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
  <clipPath id="r"><rect width="${W}" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${lw}" height="20" fill="#555"/>
    <rect x="${lw}" width="${mw}" height="20" fill="${escXml(color)}"/>
    <rect width="${W}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="${lx}" y="15" fill="#010101" fill-opacity=".3">${escXml(label)}</text>
    <text x="${lx}" y="14">${escXml(label)}</text>
    <text x="${mx}" y="15" fill="#010101" fill-opacity=".3">${escXml(message)}</text>
    <text x="${mx}" y="14">${escXml(message)}</text>
  </g>
</svg>`;
}

// posture → grade badge
function postureBadge(posture, label) {
  if (!posture || posture.grade == null)
    return badgeSvg({ label, message: "unavailable", color: "#9f9f9f" });
  const msg = posture.score != null ? `${posture.grade} (${posture.score})` : String(posture.grade);
  return badgeSvg({ label, message: msg, color: gradeColor(posture.grade) });
}

module.exports = { badgeSvg, postureBadge, gradeColor };
