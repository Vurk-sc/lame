import crypto from "node:crypto";

const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no I,O,0,1 (matches client/server)
const LICENSE_RE = /^LAME-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/;

function usage() {
  console.log(`Usage: node tools/make-key.mjs [options]

Options:
  --count <n>        Number of keys to generate (default: 1)
  --note <text>      Note to include in SQL (default: empty)
  --days <n>         Expiry in days from now (default: never expires)
  --expires <iso>    Explicit expiry ISO timestamp (overrides --days)
  --inactive         Mark license inactive in SQL
  --json             Output JSON array
  --help             Show this help
`);
}

function parseArgs(argv) {
  const out = { count: 1, note: "", days: null, expires: null, active: true, json: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--help" || a === "-h") out.help = true;
    else if (a === "--json") out.json = true;
    else if (a === "--inactive") out.active = false;
    else if (a === "--count") out.count = Number(argv[++i] ?? "1");
    else if (a === "--note") out.note = String(argv[++i] ?? "");
    else if (a === "--days") out.days = Number(argv[++i] ?? "");
    else if (a === "--expires") out.expires = String(argv[++i] ?? "");
    else { console.error(`Unknown argument: ${a}`); usage(); process.exit(2); }
  }
  return out;
}

function randChar() {
  // rejection sampling to avoid modulo bias
  const max = 256 - (256 % ALPHABET.length);
  while (true) {
    const b = crypto.randomBytes(1)[0];
    if (b < max) return ALPHABET[b % ALPHABET.length];
  }
}

function genKey() {
  const g = (n) => Array.from({ length: n }, randChar).join("");
  const key = `LAME-${g(4)}-${g(4)}-${g(4)}`;
  if (!LICENSE_RE.test(key)) throw new Error("generated invalid key");
  return key;
}

function hashKey(key) {
  return crypto.createHash("sha256").update(key.toUpperCase()).digest("hex");
}

function sqlString(value) {
  return `'${String(value).replace(/'/g, "''")}'`;
}

function isoExpiry(opts) {
  if (opts.expires) {
    const d = new Date(opts.expires);
    if (Number.isNaN(d.getTime())) throw new Error("Invalid --expires value (use ISO timestamp)");
    return d.toISOString();
  }
  if (opts.days !== null && opts.days !== undefined && opts.days !== "") {
    const days = Number(opts.days);
    if (!Number.isFinite(days) || days <= 0) throw new Error("Invalid --days value");
    return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
  }
  return null;
}

const opts = parseArgs(process.argv.slice(2));
if (opts.help) { usage(); process.exit(0); }
if (!Number.isInteger(opts.count) || opts.count < 1 || opts.count > 500) {
  console.error("--count must be an integer between 1 and 500");
  process.exit(2);
}

const expiresAt = isoExpiry(opts);
const items = [];
for (let i = 0; i < opts.count; i++) {
  const license = genKey();
  items.push({ license, key_hash: hashKey(license), active: opts.active, expires_at: expiresAt, note: opts.note || null });
}

if (opts.json) {
  console.log(JSON.stringify(items, null, 2));
  process.exit(0);
}

for (let i = 0; i < items.length; i++) {
  const it = items[i];
  console.log(`Key ${i + 1}`);
  console.log(`  License:   ${it.license}`);
  console.log(`  SHA256:    ${it.key_hash}`);
  console.log(`  Active:    ${it.active}`);
  console.log(`  Expires:   ${it.expires_at ?? "never"}`);
  if (it.note) console.log(`  Note:      ${it.note}`);
  console.log("");
}

console.log("-- Supabase SQL (run in SQL editor) --");
console.log("insert into public.licenses (key_hash, active, expires_at, note)");
console.log("values");
console.log(items.map((it) => {
  const exp = it.expires_at ? `${sqlString(it.expires_at)}::timestamptz` : "null";
  const note = it.note ? sqlString(it.note) : "null";
  return `  (${sqlString(it.key_hash)}, ${it.active ? "true" : "false"}, ${exp}, ${note})`;
}).join(",\n") + ";");
