// Looks up known CVEs for fingerprinted components via the OSV database.
async function osvQuery(name, version, ecosystem) {
  try {
    const res = await fetch("https://api.osv.dev/v1/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ package: { name, ecosystem }, ...(version ? { version } : {}) }),
    });
    if (!res.ok) return [];
    const data = await res.json();
    return data.vulns || [];
  } catch {
    return [];
  }
}

function normalize(v) {
  const cves = (v.aliases || []).filter((a) => a.startsWith("CVE-"));
  if (v.id && v.id.startsWith("CVE-") && !cves.includes(v.id)) cves.unshift(v.id);

  const dbSev =
    v.database_specific &&
    (v.database_specific.severity || (v.database_specific.cvss && v.database_specific.cvss.severity));
  let severity = dbSev ? String(dbSev).toUpperCase() : "UNKNOWN";
  if (severity === "MODERATE") severity = "MEDIUM";
  if (!["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(severity)) severity = "UNKNOWN";

  const fixed = [];
  (v.affected || []).forEach((a) =>
    (a.ranges || []).forEach((r) =>
      (r.events || []).forEach((e) => { if (e.fixed) fixed.push(e.fixed); })
    )
  );

  let summary = v.summary || (v.details ? v.details.slice(0, 200) : "") || "Known vulnerability.";
  return {
    id: v.id,
    cves,
    severity,
    fixed: [...new Set(fixed)],
    summary,
    refs: (v.references || []).map((r) => r.url).slice(0, 3),
  };
}

async function findCves(components) {
  const results = [];
  for (const c of components) {
    if (!c.ecosystem || !c.version) continue;
    const vulns = await osvQuery(c.name, c.version, c.ecosystem);
    for (const v of vulns) results.push({ component: `${c.name}@${c.version}`, ...normalize(v) });
  }
  return results;
}

module.exports = { findCves, normalize, osvQuery };
