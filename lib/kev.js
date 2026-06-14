// Fetches and caches the CISA Known Exploited Vulnerabilities catalog,
// used to flag which CVEs are being actively exploited in the wild.
let cache = { set: null, ts: 0 };
const TTL = 6 * 60 * 60 * 1000; // 6h

async function getKevSet() {
  if (cache.set && Date.now() - cache.ts < TTL) return cache.set;
  try {
    const res = await fetch(
      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    );
    if (!res.ok) return cache.set; // serve stale on failure
    const data = await res.json();
    cache = { set: new Set((data.vulnerabilities || []).map((v) => v.cveID)), ts: Date.now() };
    return cache.set;
  } catch {
    return cache.set;
  }
}

module.exports = { getKevSet };
