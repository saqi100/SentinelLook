// Postgres (Supabase) access layer. Activates only when DATABASE_URL is set —
// otherwise the app runs DB-less and falls back to env API keys (backward-safe).
// All DB calls fail soft: on error we return null so a DB outage degrades to the
// env-key path instead of breaking scans.
const crypto = require("crypto");

let pool = null;
const url = process.env.DATABASE_URL;
if (url) {
  const { Pool } = require("pg");
  pool = new Pool({
    connectionString: url,
    ssl: { rejectUnauthorized: false }, // Supabase pooler uses TLS
    max: 5,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 8000,
  });
  pool.on("error", (e) => console.error("pg pool error:", e.message));
}

const dbEnabled = !!pool;

function hashKey(raw) {
  return crypto.createHash("sha256").update(String(raw)).digest("hex");
}

async function query(text, params) {
  if (!pool) throw new Error("DB not configured");
  return pool.query(text, params);
}

// Look up a raw API key by its SHA-256 hash. Returns { userId, plan } or null.
async function findApiKey(rawKey) {
  if (!pool || !rawKey) return null;
  try {
    const r = await pool.query(
      `select k.id, k.user_id, p.plan
         from api_keys k join profiles p on p.id = k.user_id
        where k.key_hash = $1 and k.revoked = false
        limit 1`,
      [hashKey(rawKey)]
    );
    if (!r.rows.length) return null;
    pool.query(`update api_keys set last_used_at = now() where id = $1`, [r.rows[0].id]).catch(() => {});
    return { userId: r.rows[0].user_id, plan: r.rows[0].plan || "free" };
  } catch (e) {
    console.error("findApiKey error:", e.message);
    return null;
  }
}

// ensure a profile row exists for a logged-in user (idempotent)
async function ensureProfile(userId, email) {
  if (!pool) return null;
  const r = await pool.query(
    `insert into profiles (id, email) values ($1, $2)
       on conflict (id) do update set email = coalesce(profiles.email, excluded.email)
     returning id, email, plan, stripe_customer_id`,
    [userId, email || null]
  );
  return r.rows[0];
}

async function getProfile(userId) {
  if (!pool) return null;
  const r = await pool.query(`select id, email, plan, stripe_customer_id from profiles where id = $1`, [userId]);
  return r.rows[0] || null;
}

// create a key: returns the RAW key once (only the hash is stored)
async function createApiKey(userId, name) {
  if (!pool) throw new Error("DB not configured");
  const raw = "key_" + crypto.randomBytes(24).toString("hex");
  const r = await pool.query(
    `insert into api_keys (user_id, key_hash, key_prefix, name) values ($1,$2,$3,$4)
     returning id, key_prefix, name, created_at`,
    [userId, hashKey(raw), raw.slice(0, 8), (name || "key").slice(0, 60)]
  );
  return { raw, ...r.rows[0] };
}

async function listApiKeys(userId) {
  if (!pool) return [];
  const r = await pool.query(
    `select id, key_prefix, name, last_used_at, revoked, created_at
       from api_keys where user_id = $1 order by created_at desc`,
    [userId]
  );
  return r.rows;
}

async function revokeApiKey(userId, id) {
  if (!pool) return false;
  const r = await pool.query(`update api_keys set revoked = true where id = $1 and user_id = $2`, [id, userId]);
  return r.rowCount > 0;
}

async function listMonitors(userId) {
  if (!pool) return [];
  const r = await pool.query(
    `select id, url, frequency_days, active, last_scanned, next_scan, created_at
       from monitors where user_id = $1 order by created_at desc`,
    [userId]
  );
  return r.rows;
}

async function addMonitor(userId, url, frequencyDays) {
  if (!pool) throw new Error("DB not configured");
  const freq = Math.max(1, Number(frequencyDays) || 7);
  const r = await pool.query(
    `insert into monitors (user_id, url, frequency_days, next_scan)
     values ($1,$2,$3, now() + ($3 || ' days')::interval) returning *`,
    [userId, url, freq]
  );
  return r.rows[0];
}

async function removeMonitor(userId, id) {
  if (!pool) return false;
  const r = await pool.query(`delete from monitors where id = $1 and user_id = $2`, [id, userId]);
  return r.rowCount > 0;
}

module.exports = {
  pool, dbEnabled, query, findApiKey, hashKey,
  ensureProfile, getProfile, createApiKey, listApiKeys, revokeApiKey,
  listMonitors, addMonitor, removeMonitor,
};
