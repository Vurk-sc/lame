import crypto from "node:crypto";
import { createClient } from "@supabase/supabase-js";

export const LICENSE_RE = /^lame-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/i;
export const SESSION_TTL_SECONDS = 60 * 60 * 24;
export const MAX_SESSION_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000;
export const TS_SKEW_MS = 5 * 60 * 1000;

function getSecret() {
  const secret = process.env.AUTH_SECRET;
  if (!secret || secret.length < 32) throw new Error("AUTH_SECRET missing or too short");
  return secret;
}

function getSupabase() {
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) throw new Error("Supabase env missing");
  return createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } });
}

function normalizeLicense(key) { return String(key || "").trim().toUpperCase(); }
function normalizeHwid(hwid) { return String(hwid || "").trim().toLowerCase(); }
export function timingSafeEqualStr(a, b) {
  const aa = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  if (aa.length !== bb.length) return false;
  return crypto.timingSafeEqual(aa, bb);
}
export function hashLicense(licenseKey) {
  return crypto.createHash("sha256").update(normalizeLicense(licenseKey)).digest("hex");
}

export function normalizeLicenseRecord(row, keyHash) {
  return {
    keyHash: String(row?.key_hash || keyHash || "").toLowerCase(),
    active: row?.active !== false,
    expiresAt: row?.expires_at || null,
  };
}

export function validateLicenseRecord(lic) {
  if (!lic) return { ok: false, reason: "invalid_license" };
  if (!lic.active) return { ok: false, reason: "license_disabled" };
  if (lic.expiresAt) {
    const exp = Date.parse(lic.expiresAt);
    if (Number.isNaN(exp)) return { ok: false, reason: "license_config" };
    if (Date.now() > exp) return { ok: false, reason: "license_expired" };
  }
  return { ok: true };
}

export async function getLicenseByHash(hash) {
  const supabase = getSupabase();
  const keyHash = String(hash || "").toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(keyHash)) return null;
  const { data, error } = await supabase
    .from("licenses")
    .select("key_hash,active,expires_at")
    .eq("key_hash", keyHash)
    .maybeSingle();
  if (error) throw error;
  return data ? normalizeLicenseRecord(data, keyHash) : null;
}

export async function getLicenseByKey(key) {
  const normalized = normalizeLicense(key);
  if (!LICENSE_RE.test(normalized)) return { ok: false, reason: "invalid_license_format" };
  const keyHash = hashLicense(normalized);
  const lic = await getLicenseByHash(keyHash);
  if (!lic) return { ok: false, reason: "invalid_license" };
  return { ok: true, license: lic, keyHash };
}

function b64url(input) { const buf = Buffer.isBuffer(input) ? input : Buffer.from(input); return buf.toString("base64url"); }
function unb64url(input) { return Buffer.from(String(input), "base64url"); }

export function signToken(payload) {
  const body = b64url(JSON.stringify(payload));
  const sig = crypto.createHmac("sha256", getSecret()).update(body).digest("base64url");
  return `${body}.${sig}`;
}

export function verifyToken(token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 2) return { ok: false, reason: "token_malformed" };
  const [body, sig] = parts;
  const expected = crypto.createHmac("sha256", getSecret()).update(body).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return { ok: false, reason: "token_signature" };
  }
  let payload;
  try { payload = JSON.parse(unb64url(body).toString("utf8")); } catch { return { ok: false, reason: "token_payload" }; }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return { ok: false, reason: "token_payload" };
  if (payload.v !== 1) return { ok: false, reason: "token_version" };
  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) return { ok: false, reason: "token_exp" };
  if (Date.now() > payload.exp) return { ok: false, reason: "token_expired" };
  if (typeof payload.iat !== "number" || !Number.isFinite(payload.iat)) return { ok: false, reason: "token_iat" };
  if (typeof payload.iat0 !== "number" || !Number.isFinite(payload.iat0)) return { ok: false, reason: "token_iat0" };
  if (typeof payload.sub !== "string" || !/^[a-f0-9]{64}$/i.test(payload.sub)) return { ok: false, reason: "token_sub" };
  if (typeof payload.hwid !== "string" || !/^[a-f0-9]{32,128}$/i.test(payload.hwid)) return { ok: false, reason: "token_hwid" };
  if (typeof payload.jti !== "string" || payload.jti.length < 8) return { ok: false, reason: "token_jti" };
  return { ok: true, payload };
}

async function bindHwidOnce(licenseHash, hwid) {
  const supabase = getSupabase();
  const { data: existing, error: selErr } = await supabase
    .from("license_hwids")
    .select("license_hash,hwid")
    .eq("license_hash", licenseHash)
    .maybeSingle();
  if (selErr) throw selErr;

  if (!existing) {
    const { error: insErr } = await supabase
      .from("license_hwids")
      .insert({ license_hash: licenseHash, hwid, bound_at: new Date().toISOString(), last_seen_at: new Date().toISOString() });
    if (insErr) {
      if (insErr.code === "23505") return { conflict: true };
      throw insErr;
    }
    return { ok: true, created: true };
  }

  const existingHwid = normalizeHwid(existing.hwid || "");
  if (!timingSafeEqualStr(existingHwid, hwid)) return { ok: false, reason: "hwid_mismatch" };
  const { error: updErr } = await supabase.from("license_hwids").update({ last_seen_at: new Date().toISOString() }).eq("license_hash", licenseHash);
  if (updErr) console.error("last_seen_at update failed", updErr.code);
  return { ok: true, created: false };
}

export async function bindHwidOrCheck(licenseKey, hwid) {
  const licenseHash = hashLicense(licenseKey);
  const normalizedHwid = normalizeHwid(hwid);
  let res = await bindHwidOnce(licenseHash, normalizedHwid);
  if (res.conflict) res = await bindHwidOnce(licenseHash, normalizedHwid);
  if (res.conflict) return { ok: false, reason: "hwid_conflict" };
  return res;
}

export async function checkHwidBinding(licenseHash, hwid) {
  const supabase = getSupabase();
  const normalizedHwid = normalizeHwid(hwid);
  const { data, error } = await supabase
    .from("license_hwids")
    .select("hwid")
    .eq("license_hash", licenseHash)
    .maybeSingle();
  if (error) throw error;
  if (!data) return { ok: false, reason: "hwid_not_bound" };
  if (!timingSafeEqualStr(normalizeHwid(data.hwid || ""), normalizedHwid)) return { ok: false, reason: "hwid_mismatch" };
  const { error: updErr } = await supabase.from("license_hwids").update({ last_seen_at: new Date().toISOString() }).eq("license_hash", licenseHash);
  if (updErr) console.error("last_seen_at update failed", updErr.code);
  return { ok: true };
}

export function json(res, status, body) {
  res.status(status).setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(body));
}
export function genericError(res, status = 401) {
  return json(res, status, { ok: false, error: "Authentication failed" });
}
export function assertMethod(req, res, methods) {
  if (methods.includes(req.method)) return true;
  res.setHeader("Allow", methods.join(", "));
  json(res, 405, { ok: false, error: "Method not allowed" });
  return false;
}
export async function readJsonBody(req, limit = 8192) {
  let body = req.body;
  if (typeof body === "string") {
    if (Buffer.byteLength(body, "utf8") > limit) throw new Error("body_too_large");
    try { body = JSON.parse(body); } catch { throw new Error("invalid_json"); }
  } else if (body === undefined) {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > limit) throw new Error("body_too_large");
      chunks.push(chunk);
    }
    const raw = Buffer.concat(chunks).toString("utf8").trim();
    if (!raw) body = {};
    else { try { body = JSON.parse(raw); } catch { throw new Error("invalid_json"); } }
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("invalid_body");
  return body;
}
