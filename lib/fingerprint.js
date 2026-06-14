// Best-effort detection of the site's stack and versioned components.
// Versioned JS libraries are mapped to the npm ecosystem so they can be
// cross-referenced against OSV for known CVEs.
function fingerprint(headers, html) {
  const tech = [];
  const add = (name, version, ecosystem, source) =>
    tech.push({ name, version: version || null, ecosystem: ecosystem || null, source });

  if (headers["server"]) add("Server software", null, null, headers["server"]);
  if (headers["x-powered-by"]) add("X-Powered-By", null, null, headers["x-powered-by"]);

  // <meta name="generator" content="WordPress 5.8">
  const gen = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i);
  if (gen) {
    const wp = gen[1].match(/WordPress\s+([\d.]+)/i);
    if (wp) add("WordPress", wp[1], null, "meta generator");
    else add("Generator", null, null, gen[1]);
  }

  // versioned libraries from <script src="...">
  const scripts = [...html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => m[1]);
  const libs = [
    ["jquery", /jquery[-.]?(\d+\.\d+\.\d+)(?:\.min)?\.js/i],
    ["bootstrap", /bootstrap[-.]?(\d+\.\d+\.\d+)(?:\.min)?\.js/i],
    ["angular", /angular[-.]?(\d+\.\d+\.\d+)(?:\.min)?\.js/i],
    ["lodash", /lodash[-.]?(\d+\.\d+\.\d+)(?:\.min)?\.js/i],
    ["vue", /vue[@-]?(\d+\.\d+\.\d+)(?:\.min)?\.js/i],
    ["react", /react[@-]?(\d+\.\d+\.\d+)(?:\.min)?\.js/i],
  ];
  for (const s of scripts)
    for (const [name, rx] of libs) {
      const m = s.match(rx);
      if (m) add(name, m[1], "npm", s);
    }

  // dedupe
  const seen = new Set();
  return tech.filter((t) => {
    const k = `${t.name}|${t.version}|${t.source}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

module.exports = { fingerprint };
