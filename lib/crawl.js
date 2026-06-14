// Same-origin link extraction for the deep (multi-page) scan.
// SAFETY: only links on the exact same origin (protocol + host + port) as the
// page are returned, so the crawler can never wander onto a third-party site.
// Every URL is still re-validated by assertSafeUrl() inside fetchSite() before
// it is fetched — this module only decides *which* same-origin pages to consider.

// asset/binary extensions we never bother crawling (no useful fingerprint there)
const SKIP_EXT = /\.(zip|gz|tgz|rar|7z|pdf|docx?|xlsx?|pptx?|csv|png|jpe?g|gif|svg|webp|ico|bmp|css|js|mjs|map|mp4|webm|mp3|wav|woff2?|ttf|eot|otf)(\?.*)?$/i;

function sameOrigin(a, b) {
  // URL.host includes the port, so this compares scheme + host + port
  return a.protocol === b.protocol && a.host === b.host;
}

function extractLinks(html, baseUrl) {
  let base;
  try { base = new URL(baseUrl); } catch { return []; }

  const out = [];
  const seen = new Set([base.toString().replace(/#.*$/, "")]);
  const rx = /<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']/gi;

  let m;
  while ((m = rx.exec(html))) {
    const raw = (m[1] || "").trim();
    if (!raw || raw.startsWith("#")) continue;
    if (/^(mailto:|tel:|javascript:|data:|blob:)/i.test(raw)) continue;

    let u;
    try { u = new URL(raw, base); } catch { continue; }
    if (u.protocol !== "http:" && u.protocol !== "https:") continue;
    if (!sameOrigin(u, base)) continue;
    if (SKIP_EXT.test(u.pathname)) continue;

    u.hash = "";
    const key = u.toString();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(key);
  }
  return out;
}

module.exports = { extractLinks, sameOrigin };
