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

module.exports = { pool, dbEnabled, query, findApiKey, hashKey };
