// Generate a DB API key for a user (manual issuance until the dashboard ships).
// Usage:  node scripts/genkey.js <USER_ID>
// USER_ID = the auth.users id (Supabase → Authentication → Users → copy UID).
// Prints the raw key ONCE (store it now) + the SQL to insert the hash.
const crypto = require("crypto");

const uid = process.argv[2] || "<USER_ID>";
const raw = "key_" + crypto.randomBytes(24).toString("hex");
const hash = crypto.createHash("sha256").update(raw).digest("hex");

console.log("\nRAW KEY (give to the user — shown once):\n  " + raw);
console.log("\nSHA-256 hash (stored in DB):\n  " + hash);
console.log("\nRun this in Supabase SQL Editor:");
console.log(
  `  insert into api_keys (user_id, key_hash, key_prefix, name)\n` +
  `  values ('${uid}', '${hash}', '${raw.slice(0, 8)}', 'cli');\n`
);
