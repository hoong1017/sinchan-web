-- Run in Supabase SQL editor once. Restricted table, never exposed to public API clients.
create table if not exists public.gmail_tokens (
  account_id uuid primary key references public.gmail_accounts(id) on delete cascade,
  access_token_enc text not null,
  refresh_token_enc text not null,
  expires_at bigint not null,
  created_at timestamptz not null default now()
);
alter table public.gmail_tokens enable row level security;
revoke all on public.gmail_tokens from anon, authenticated;
revoke all on public.gmail_accounts from anon, authenticated;
revoke all on public.gmail_aliases from anon, authenticated;
-- No RLS policies: only trusted server-side secret key may access these tables.
