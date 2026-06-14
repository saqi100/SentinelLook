// Verify a Supabase user session server-side by calling the Auth API
// (GET /auth/v1/user) with the user's access token. No JWT secret needed.
// Tokens cached briefly to avoid a round-trip on every request.
const SUPABASE_URL = process.env.SUPABASE_URL || "";
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY || "";
const authEnabled = !!(SUPABASE_URL && SUPABASE_ANON_KEY);

const cache = new Map(); // token -> { user, exp }
const TTL = 60 * 1000;

async function verifyToken(token) {
  if (!authEnabled || !token) return null;
  const hit = cache.get(token);
  if (hit && Date.now() < hit.exp) return hit.user;
  try {
    const r = await fetch(SUPABASE_URL.replace(/\/$/, "") + "/auth/v1/user", {
      headers: { apikey: SUPABASE_ANON_KEY, Authorization: "Bearer " + token },
    });
    if (!r.ok) return null;
    const u = await r.json();
    if (!u || !u.id) return null;
    const user = { id: u.id, email: u.email };
    cache.set(token, { user, exp: Date.now() + TTL });
    return user;
  } catch {
    return null;
  }
}

// Express middleware: require a valid Supabase session (Authorization: Bearer <token>).
function requireAuth(req, res, next) {
  if (!authEnabled) return res.status(501).json({ error: "Auth not configured" });
  const h = req.get("authorization") || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  verifyToken(token).then((user) => {
    if (!user) return res.status(401).json({ error: "Not authenticated" });
    req.user = user;
    next();
  });
}

module.exports = { requireAuth, verifyToken, authEnabled, SUPABASE_URL, SUPABASE_ANON_KEY };
