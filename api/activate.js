import crypto from "node:crypto";
import { LICENSE_RE, SESSION_TTL_SECONDS, TS_SKEW_MS, assertMethod, bindHwidOrCheck, genericError, getLicenseByKey, hashLicense, json, readJsonBody, signToken, validateLicenseRecord } from "../lib/auth.js";

export default async function handler(req, res) {
  if (!assertMethod(req, res, ["POST"])) return;
  try {
    const body = await readJsonBody(req);
    const license = String(body.license || "").trim().toUpperCase();
    const hwid = String(body.hwid || "").trim().toLowerCase();
    const ts = Number(body.ts || 0);

    if (!LICENSE_RE.test(license) || !/^[a-f0-9]{32,128}$/i.test(hwid) || !Number.isFinite(ts) || Math.abs(Date.now() - ts) > TS_SKEW_MS) {
      return genericError(res, 401);
    }

    const found = await getLicenseByKey(license);
    if (!found.ok) {
      console.warn("activate rejected", { reason: found.reason });
      return genericError(res, 401);
    }
    const lic = found.license;
    const valid = validateLicenseRecord(lic);
    if (!valid.ok) {
      console.warn("activate rejected", { reason: valid.reason, sub: lic.keyHash });
      return genericError(res, 401);
    }

    const bind = await bindHwidOrCheck(license, hwid);
    if (!bind.ok) {
      console.warn("activate hwid rejected", { reason: bind.reason, sub: lic.keyHash });
      return genericError(res, 401);
    }

    const now = Date.now();
    const payload = {
      v: 1,
      sub: lic.keyHash,
      hwid,
      iat0: now,
      iat: now,
      exp: now + SESSION_TTL_SECONDS * 1000,
      jti: crypto.randomUUID(),
    };
    const token = signToken(payload);
    return json(res, 200, { ok: true, token, expiresAt: new Date(payload.exp).toISOString() });
  } catch (err) {
    if (err?.message === "invalid_json" || err?.message === "invalid_body" || err?.message === "body_too_large") {
      return json(res, 400, { ok: false, error: "Bad request" });
    }
    console.error("activate error", err?.message || err);
    return json(res, 500, { ok: false, error: "Server error" });
  }
}
