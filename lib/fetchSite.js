// Fetches a page server-side (no CORS limits), capturing headers, body and the
// TLS certificate. Re-validates SSRF on every redirect hop, caps body size, and
// times out. Used instead of global fetch because we need the peer certificate.
const http = require("http");
const https = require("https");
const zlib = require("zlib");
const { assertSafeUrl } = require("./ssrf");

const MAX_BYTES = 2 * 1024 * 1024;      // 2 MB cap on the (compressed) download
const MAX_DECODED = 8 * 1024 * 1024;    // 8 MB cap after decompression (anti-zip-bomb)
const TIMEOUT = 10000;                  // 10s
const UA = "SentinelLook-Scanner/0.1 (+authorized assessment only)";

// Decompress a response body by Content-Encoding. Most real sites gzip/brotli their
// HTML; without this the body is binary garbage and every content check silently fails.
function decodeBody(buf, encoding) {
  const enc = String(encoding || "").toLowerCase();
  const opts = { maxOutputLength: MAX_DECODED };
  try {
    if (enc.includes("br")) return zlib.brotliDecompressSync(buf, { maxOutputLength: MAX_DECODED });
    if (enc.includes("gzip") || enc.includes("x-gzip")) return zlib.gunzipSync(buf, opts);
    if (enc.includes("deflate")) {
      try { return zlib.inflateSync(buf, opts); } catch { return zlib.inflateRawSync(buf, opts); }
    }
  } catch { /* fall through — return raw bytes if decompression fails */ }
  return buf;
}

function requestOnce(urlStr) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(urlStr); } catch { return reject(new Error("Invalid URL.")); }
    const lib = u.protocol === "https:" ? https : http;
    const req = lib.request(
      u,
      {
        method: "GET",
        headers: { "User-Agent": UA, Accept: "text/html,*/*", "Accept-Encoding": "gzip, deflate, br" },
        timeout: TIMEOUT,
        servername: u.hostname,
      },
      (res) => {
        let cert = null;
        try {
          if (u.protocol === "https:" && res.socket && res.socket.getPeerCertificate) {
            const c = res.socket.getPeerCertificate();
            if (c && Object.keys(c).length) {
              cert = {
                subject: c.subject && c.subject.CN,
                issuer: c.issuer && (c.issuer.O || c.issuer.CN),
                validFrom: c.valid_from,
                validTo: c.valid_to,
                protocol: res.socket.getProtocol ? res.socket.getProtocol() : null,
              };
            }
          }
        } catch { /* cert optional */ }

        const chunks = [];
        let size = 0, truncated = false;
        res.on("data", (d) => {
          size += d.length;
          if (size <= MAX_BYTES) chunks.push(d);
          else { truncated = true; req.destroy(); }
        });
        res.on("end", () => {
          const decoded = decodeBody(Buffer.concat(chunks), res.headers["content-encoding"]);
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: decoded.toString("utf8"),
            cert,
            truncated,
            location: res.headers.location,
          });
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error("Request timed out.")));
    req.on("error", reject);
    req.end();
  });
}

async function fetchSite(startUrl, maxRedirects = 3) {
  let current = startUrl;
  const hops = [];
  for (let i = 0; i <= maxRedirects; i++) {
    await assertSafeUrl(current); // redirects can bypass SSRF — re-check each hop
    const r = await requestOnce(current);
    hops.push({ url: current, status: r.status });
    if ([301, 302, 303, 307, 308].includes(r.status) && r.location) {
      current = new URL(r.location, current).toString();
      continue;
    }
    return { ...r, finalUrl: current, hops };
  }
  throw new Error("Too many redirects.");
}

module.exports = { fetchSite };
