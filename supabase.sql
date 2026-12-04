-- Run in Supabase SQL editor
create table if not exists public.license_hwids (
  license_hash text primary key,
  hwid text not null,
  bound_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now()
);

create index if not exists license_hwids_hwid_idx on public.license_hwids (hwid);

alter table public.license_hwids enable row level security;

-- Defense in depth: service role bypasses RLS; block anon/authenticated roles.
revoke all on public.license_hwids from anon, authenticated;

-- Licenses stored in Supabase (no raw key in env). key_hash is SHA-256(UPPERCASE key).
create table if not exists public.licenses (
  key_hash text primary key,
  active boolean not null default true,
  expires_at timestamptz null,
  note text null,
  created_at timestamptz not null default now()
);

alter table public.licenses enable row level security;
revoke all on public.licenses from anon, authenticated;

-- Add a license (replace the key; keep only hash in DB):
-- insert into public.licenses (key_hash, active, expires_at, note)
-- values (encode(digest(upper('lame-ABCD-EFGH-IJKL'), 'sha256'), 'hex'), true, null, 'user1');
