// SSRF guard tests. Run: npm test  (node:test, no deps, no network for IP-literal cases)
const test = require("node:test");
const assert = require("node:assert/strict");
const { assertSafeUrl, isPrivateIP } = require("../lib/ssrf");

test("isPrivateIP blocks private, loopback, link-local and reserved ranges", () => {
  for (const ip of [
    "10.0.0.1", "127.0.0.1", "0.0.0.0", "169.254.169.254", "172.16.0.1", "172.31.255.255",
    "192.168.1.1", "100.64.0.1", "224.0.0.1", "255.255.255.255",
    "::1", "::", "fc00::1", "fd12:3456::1", "fe80::1",
    "::ffff:127.0.0.1", "::ffff:169.254.169.254",
    "::ffff:7f00:1", "::ffff:a9fe:a9fe", // IPv4-mapped in hex form (how URL() normalises it)
    "not-an-ip",
  ]) assert.equal(isPrivateIP(ip), true, ip);
});

test("isPrivateIP allows public addresses", () => {
  for (const ip of ["8.8.8.8", "1.1.1.1", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"])
    assert.equal(isPrivateIP(ip), false, ip);
});

test("assertSafeUrl rejects non-http(s) schemes and junk", async () => {
  for (const u of ["file:///etc/passwd", "ftp://example.com", "gopher://example.com", "not a url"])
    await assert.rejects(assertSafeUrl(u), u);
});

test("assertSafeUrl rejects localhost names", async () => {
  for (const u of ["http://localhost", "http://LOCALHOST:8080", "http://foo.localhost/"])
    await assert.rejects(assertSafeUrl(u), u);
});

test("assertSafeUrl rejects private IP literals, including obfuscated forms", async () => {
  for (const u of [
    "http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://10.1.2.3:8080/",
    "http://2130706433/", "http://0x7f.1/", "http://0177.0.0.1/", // URL() normalises these to 127.0.0.1
    "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://[fd00::1]/",
  ]) await assert.rejects(assertSafeUrl(u), u);
});

test("assertSafeUrl accepts public IP literals", async () => {
  const r = await assertSafeUrl("https://1.1.1.1/");
  assert.deepEqual(r.addresses, ["1.1.1.1"]);
  const r6 = await assertSafeUrl("https://[2606:4700:4700::1111]/");
  assert.deepEqual(r6.addresses, ["2606:4700:4700::1111"]);
});
