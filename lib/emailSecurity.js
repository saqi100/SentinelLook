// Passive email-auth posture for a domain: SPF, DMARC, DKIM via DNS TXT lookups
// (Node core dns.promises — no extra packages). All lookups fail soft. `available`
// distinguishes "resolver unreachable" (don't penalise) from "record genuinely
// missing" (penalise) — ENOTFOUND/ENODATA = reachable+empty; ECONNREFUSED/timeout = down.
const dns = require("dns").promises;

const SOFT = new Set(["ENOTFOUND", "ENODATA", "ENOTIMP"]); // domain reachable, no record

function txt(name) {
  let timer;
  const timeout = new Promise((r) => { timer = setTimeout(() => r({ ok: false, recs: [] }), 4000); });
  const query = dns
    .resolveTxt(name)
    .then((recs) => ({ ok: true, recs }))
    .catch((e) => ({ ok: SOFT.has(e && e.code), recs: [] })); // soft error = resolver answered "none"
  return Promise.race([query, timeout]).then((res) => {
    clearTimeout(timer);
    return { ok: res.ok, records: (res.recs || []).map((chunks) => chunks.join("")) };
  });
}

async function emailSecurity(domain) {
  domain = String(domain || "").replace(/^www\./i, "").toLowerCase().trim();
  const out = {
    domain,
    available: false, // did the DNS resolver respond at all?
    spf: { present: false, record: null },
    dmarc: { present: false, record: null },
    dkim: { checked: [], found: [] },
  };
  if (!domain) return out;

  const [root, dmarc] = await Promise.all([txt(domain), txt("_dmarc." + domain)]);
  out.available = root.ok || dmarc.ok;

  const spfRec = root.records.find((r) => /^v=spf1\b/i.test(r));
  if (spfRec) out.spf = { present: true, record: spfRec };

  const dmRec = dmarc.records.find((r) => /^v=DMARC1\b/i.test(r));
  if (dmRec) out.dmarc = { present: true, record: dmRec };

  const selectors = [
    "default._domainkey." + domain,
    "google._domainkey." + domain,
    "k1._domainkey." + domain,
  ];
  out.dkim.checked = selectors;
  const hits = await Promise.all(
    selectors.map(async (s) => {
      const t = await txt(s);
      if (t.ok) out.available = true;
      const has = t.records.some((r) => /v=DKIM1|k=rsa|p=[A-Za-z0-9]/i.test(r)) || t.records.length > 0;
      return has ? s : null;
    })
  );
  out.dkim.found = hits.filter(Boolean);
  return out;
}

module.exports = { emailSecurity };
