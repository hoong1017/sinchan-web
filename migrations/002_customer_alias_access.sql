-- Gmail aliases remain private. Customer verification uses a 24-byte random
-- access password; the plaintext password is NEVER stored in this table.
-- Run once in Supabase SQL Editor before deploying the unified Code Center.
CREATE TABLE IF NOT EXISTS public.gmail_alias_access (
  alias_id uuid PRIMARY KEY REFERENCES public.gmail_aliases(id) ON DELETE CASCADE,
  key_salt text NOT NULL,
  key_hash text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT gmail_alias_key_salt_format CHECK (key_salt ~ '^[a-f0-9]{32}$'),
  CONSTRAINT gmail_alias_key_hash_format CHECK (key_hash ~ '^[a-f0-9]{64}$')
);
ALTER TABLE public.gmail_alias_access ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.gmail_alias_access FROM anon, authenticated;
GRANT USAGE ON SCHEMA public TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.gmail_alias_access TO service_role;
NOTIFY pgrst, 'reload schema';
