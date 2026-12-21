// Re-scan job store (schema only — NO email sending yet). This is the ONLY thing
// SentinelLook writes to disk; scan *results* are not persisted by default. Jobs live in
// data/rescans.json so the design stays otherwise stateless.
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const DIR = path.join(__dirname, "..", "data");
const FILE = path.join(DIR, "rescans.json");
const DAY = 24 * 60 * 60 * 1000;

function load() {
  try { return JSON.parse(fs.readFileSync(FILE, "utf8")); } catch { return []; }
}
function save(jobs) {
  fs.mkdirSync(DIR, { recursive: true });
  fs.writeFileSync(FILE, JSON.stringify(jobs, null, 2));
}

function scheduleRescan(url, email, frequencyDays) {
  const jobs = load();
  const now = Date.now();
  const freq = Math.max(1, Number(frequencyDays) || 7);
  const job = {
    id: crypto.randomUUID(),
    url,
    email,
    frequencyDays: freq,
    createdAt: new Date(now).toISOString(),
    lastScanned: null,
    nextScan: new Date(now + freq * DAY).toISOString(),
  };
  jobs.push(job);
  save(jobs);
  return job;
}

function listRescans() {
  return load();
}

function markScanned(id) {
  const jobs = load();
  const job = jobs.find((j) => j.id === id);
  if (!job) return null;
  const now = Date.now();
  job.lastScanned = new Date(now).toISOString();
  job.nextScan = new Date(now + (job.frequencyDays || 7) * DAY).toISOString();
  save(jobs);
  return job;
}

module.exports = { scheduleRescan, listRescans, markScanned };
