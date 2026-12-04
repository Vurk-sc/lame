import crypto from "node:crypto";
import { MAX_SESSION_LIFETIME_MS, SESSION_TTL_SECONDS, TS_SKEW_MS, assertMethod, checkHwidBinding, genericError, getLicenseByHash, json, readJsonBody, signToken, validateLicenseRecord, verifyToken } from "../lib/auth.js";

export default async function handler(req, res) {
  if (!assertMethod(req, res, ["POST"])) return;
  try {
    const body = await readJsonBody(req);
    const token = String(body.token || "").trim();
    const hwid = String(body.hwid || "").trim().toLowerCase();
    const ts = Number(body.ts || 0);

    if (!token || !/^[a-f0-9]{32,128}$/i.test(hwid) || !Number.isFinite(ts) || Math.abs(Date.now() - ts) > TS_SKEW_MS) {
      return genericError(res, 401);
    }

    const verified = verifyToken(token);
    if (!verified.ok) {
      console.warn("session token rejected", { reason: verified.reason });
      return genericError(res, 401);
    }
    const p = verified.payload;
    if (String(p.hwid || "").toLowerCase() !== hwid) return genericError(res, 401);

    const now = Date.now();
    const iat0 = typeof p.iat0 === "number" ? p.iat0 : p.iat;
    if (now - iat0 > MAX_SESSION_LIFETIME_MS) {
      console.warn("session absolute lifetime exceeded", { sub: p.sub });
      return genericError(res, 401);
    }

    const lic = await getLicenseByHash(p.sub);
    const valid = validateLicenseRecord(lic);
    if (!valid.ok) {
      console.warn("session license invalid", { reason: valid.reason, sub: p.sub });
      return genericError(res, 401);
    }

    const bind = await checkHwidBinding(p.sub, hwid);
    if (!bind.ok) {
      console.warn("session hwid invalid", { reason: bind.reason, sub: p.sub });
      return genericError(res, 401);
    }

    const next = { ...p, iat0, iat: now, exp: now + SESSION_TTL_SECONDS * 1000, jti: crypto.randomUUID() };
    const nextToken = signToken(next);
    return json(res, 200, { ok: true, token: nextToken, expiresAt: new Date(next.exp).toISOString() });
  } catch (err) {
    if (err?.message === "invalid_json" || err?.message === "invalid_body" || err?.message === "body_too_large") {
      return json(res, 400, { ok: false, error: "Bad request" });
    }
    console.error("session error", err?.message || err);
    return json(res, 500, { ok: false, error: "Server error" });
  }
}
