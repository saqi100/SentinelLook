// Blocks requests to private, loopback, link-local and reserved addresses
// so the scanner can't be pointed at internal infra or cloud metadata.
const dns = require("dns").promises;
const net = require("net");

function isPrivateIPv4(ip) {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => Number.isNaN(n))) return true; // malformed = unsafe
  const [a, b] = p;
  if (a === 10) return true;                        // 10.0.0.0/8
  if (a === 127) return true;                       // loopback
  if (a === 0) return true;                         // 0.0.0.0/8
  if (a === 169 && b === 254) return true;          // link-local incl. 169.254.169.254 metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true;          // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true;// CGNAT 100.64.0.0/10
  if (a >= 224) return true;                        // multicast / reserved
  return false;
}

function isPrivateIPv6(ip) {
  const low = ip.toLowerCase();
  if (low === "::1" || low === "::") return true;
  if (low.startsWith("fc") || low.startsWith("fd")) return true; // unique local fc00::/7
  if (low.startsWith("fe80")) return true;                       // link-local
  const m = low.match(/::ffff:(\d+\.\d+\.\d+\.\d+)/);            // IPv4-mapped
  if (m) return isPrivateIPv4(m[1]);
  const h = low.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);  // IPv4-mapped, hex form (::ffff:7f00:1)
  if (h) {
    const hi = parseInt(h[1], 16), lo = parseInt(h[2], 16);
    return isPrivateIPv4(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  }
  return false;
}

function isPrivateIP(ip) {
  if (net.isIPv4(ip)) return isPrivateIPv4(ip);
  if (net.isIPv6(ip)) return isPrivateIPv6(ip);
  return true; // unknown format = unsafe
}

async function assertSafeUrl(rawUrl) {
  let u;
  try { u = new URL(rawUrl); } catch { throw new Error("Invalid URL."); }
  if (!/^https?:$/.test(u.protocol)) throw new Error("Only http and https URLs are allowed.");
  const host = u.hostname.replace(/^\[(.*)\]$/, "$1"); // URL keeps [] around IPv6 literals
  if (!host || host === "localhost" || host.endsWith(".localhost"))
    throw new Error("Refusing to scan local addresses.");

  if (net.isIP(host)) {
    if (isPrivateIP(host)) throw new Error("Refusing to scan private or reserved IP ranges.");
    return { url: u, addresses: [host] };
  }

  let addrs;
  try { addrs = await dns.lookup(host, { all: true }); }
  catch { throw new Error("Could not resolve host."); }
  if (!addrs.length) throw new Error("Could not resolve host.");
  for (const a of addrs)
    if (isPrivateIP(a.address))
      throw new Error("Host resolves to a private or reserved IP — refused.");

  return { url: u, addresses: addrs.map((a) => a.address) };
}

module.exports = { assertSafeUrl, isPrivateIP };
