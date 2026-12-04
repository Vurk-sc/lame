# lame Vercel Auth (Supabase)

Simple license-key auth for the `lame` client. Uses Vercel serverless functions + Supabase for license storage and HWID binding.

## License format
- `lame-A1B2-C3D4-E5F6` (uppercase, validated server/client).

## Endpoints
- `POST /api/activate` - validates license in Supabase, binds/checks HWID, returns signed session token.
- `POST /api/session` - revalidates license + HWID binding, refreshes rolling session token.

Request body (JSON):
```json
{
  "license": "lame-A1B2-C3D4-E5F6",
  "hwid": "<hex sha256>",
  "ts": 1710000000000,
  "token": "<session token for /api/session>"
}
```

## Security notes
- HTTPS on Vercel. HMAC-SHA256 signed session tokens (`AUTH_SECRET`, >=32 chars; generate with `openssl rand -base64 48`).
- Licenses stored in Supabase `licenses` table as `key_hash` (SHA-256 of uppercase key), not raw keys and not in Vercel env.
- `/api/session` re-checks license active/expiry and Supabase HWID binding, so disabled/expired/unbound licenses stop on next heartbeat. Sessions also have a 30-day absolute lifetime cap.
- HWID binding stored as `license_hash` in Supabase `license_hwids`; service role key stays server-side. RLS enabled + anon/authenticated revoked in `supabase.sql`.
- Generic auth failures returned to clients; specific reasons logged server-side.
- Timestamp window (5 min) rejects stale requests. Not strong replay protection without request signing/device keys.
- Client-reported HWID is not a secret; a patched client can spoof it. For stronger binding, add device keypair signing / TPM-DPAPI key storage.
- No rate limiting in code; add Vercel WAF/rate-limit rules by IP/license.

## Setup
1. In Supabase SQL editor, run `vercel auth/supabase.sql`.
2. Insert licenses (store hash only). Example:
   ```sql
   insert into public.licenses (key_hash, active, expires_at, note)
   values (encode(digest(upper('lame-ABCD-EFGH-IJKL'), 'sha256'), 'hex'), true, null, 'user1');
   ```
3. `cd "vercel auth" && npm i`
4. Set Vercel env vars from `.env.example`: `AUTH_SECRET`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`.
5. Deploy: `vercel --prod`
6. Set `kAuthBaseUrl` in `src/auth/vercel_auth.h`.

## Key generator

From ercel auth:
```powershell
.\make-key.cmd --count 1 --note "user1" --days 30
```
Options: --count, --note, --days, --expires <iso>, --inactive, --json. The command prints the license key and Supabase SQL (stores only SHA-256 hash).

## Managing
- Revoke/disable: `update public.licenses set active=false where key_hash=encode(digest(upper('lame-...'), 'sha256'),'hex');`
- Reset HWID: `delete from public.license_hwids where license_hash=encode(digest(upper('lame-...'), 'sha256'),'hex');`
- Rotating `AUTH_SECRET` invalidates sessions.
