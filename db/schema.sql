-- SentinelLook — Supabase/Postgres schema.
-- Run in Supabase → SQL Editor → New query → paste → Run.
-- Safe to re-run (IF NOT EXISTS / idempotent).
--
-- Notes:
--  * profiles mirrors auth.users (Supabase Auth) 1:1 and holds the plan + Stripe id.
--  * api_keys stores a SHA-256 HASH of the key, never the raw key.
--  * scan results are NOT persisted by default — scan_history is opt-in (paid monitoring only).

create extension if not exists pgcrypto;

-- ---------- profiles (one row per auth user) ----------
create table if not exists public.profiles (
  id                  uuid primary key references auth.users(id) on delete cascade,
  email               text,
  plan                text not null default 'free',     -- free | pro | business
  stripe_customer_id  text,
  created_at          timestamptz not null default now()
);

-- auto-create a profile when a new auth user signs up
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer as $$
begin
  insert into public.profiles (id, email) values (new.id, new.email)
  on conflict (id) do nothing;
  return new;
end; $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- ---------- api_keys (hashed) ----------
create table if not exists public.api_keys (
  id           uuid primary key default gen_random_uuid(),
  user_id      uuid not null references public.profiles(id) on delete cascade,
  key_hash     text not null unique,                    -- sha256 hex of the raw key
  key_prefix   text not null,                           -- e.g. "key_3f9a" for display only
  name         text,
  last_used_at timestamptz,
  revoked      boolean not null default false,
  created_at   timestamptz not null default now()
);
create index if not exists api_keys_user_idx on public.api_keys(user_id);

-- ---------- monitors (scheduled re-scans) ----------
create table if not exists public.monitors (
  id              uuid primary key default gen_random_uuid(),
  user_id         uuid not null references public.profiles(id) on delete cascade,
  url             text not null,
  frequency_days  int  not null default 7,
  active          boolean not null default true,
  last_scanned    timestamptz,
  next_scan       timestamptz,
  created_at      timestamptz not null default now()
);
create index if not exists monitors_due_idx on public.monitors(next_scan) where active;

-- ---------- scan_history (opt-in; paid monitoring) ----------
create table if not exists public.scan_history (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null references public.profiles(id) on delete cascade,
  monitor_id  uuid references public.monitors(id) on delete set null,
  target      text not null,
  mode        text,
  score       int,
  grade       text,
  summary     jsonb,                                    -- counts only, not the full report
  scanned_at  timestamptz not null default now()
);
create index if not exists scan_history_monitor_idx on public.scan_history(monitor_id, scanned_at desc);

-- ---------- subscriptions (Stripe mirror) ----------
create table if not exists public.subscriptions (
  id                     uuid primary key default gen_random_uuid(),
  user_id                uuid not null references public.profiles(id) on delete cascade,
  stripe_subscription_id text unique,
  plan                   text,
  status                 text,                          -- active | past_due | canceled ...
  current_period_end     timestamptz,
  created_at             timestamptz not null default now()
);
create index if not exists subscriptions_user_idx on public.subscriptions(user_id);

-- ---------- RLS (server uses service-role / direct pg = bypasses RLS; these protect the Data API) ----------
alter table public.profiles      enable row level security;
alter table public.api_keys      enable row level security;
alter table public.monitors      enable row level security;
alter table public.scan_history  enable row level security;
alter table public.subscriptions enable row level security;

-- owner-only read policies (idempotent-ish: drop+create)
drop policy if exists own_profile      on public.profiles;
drop policy if exists own_api_keys     on public.api_keys;
drop policy if exists own_monitors     on public.monitors;
drop policy if exists own_history      on public.scan_history;
drop policy if exists own_subs         on public.subscriptions;

create policy own_profile  on public.profiles      for select using (auth.uid() = id);
create policy own_api_keys on public.api_keys      for select using (auth.uid() = user_id);
create policy own_monitors on public.monitors      for all    using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy own_history  on public.scan_history  for select using (auth.uid() = user_id);
create policy own_subs     on public.subscriptions for select using (auth.uid() = user_id);
