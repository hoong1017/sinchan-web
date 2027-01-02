# Gmail Manager — Simplified (Google sign-in)

**No new password or separately generated encryption/session key.** Existing Google OAuth and Supabase credentials are used for private, domain-separated encryption and stable session signing (when the existing `SINCHAN_SESSION_SECRET` or `FOURK_APP_SECRET` is absent).

## Required setup (only ONE new variable)

In Vercel → Project → Settings → Environment Variables set:

- `GMAIL_ADMIN_EMAIL` = the exact Google address YOU will use to sign in as administrator (for example: `yourname@gmail.com`). Choose an address you control. This is an **allowlist**, not a password.

The five values already configured must stay:

- `SUPABASE_URL` (base project URL)
- `SUPABASE_SERVICE_ROLE_KEY` (private backend key, never in frontend)
- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET`
- `GOOGLE_REDIRECT_URI=https://sinchan-web.vercel.app/gmail/callback`

Keep any existing `SINCHAN_SESSION_SECRET` or `FOURK_APP_SECRET` unchanged. `GMAIL_ADMIN_PASSWORD` and `GMAIL_TOKEN_ENCRYPTION_KEY` are **not required** in this edition.

## Database

You already ran `migrations/001_gmail_oauth.sql` in Supabase. Do not rerun or reset the database.

## Deploy

Publish the new ZIP code to the SAME Vercel project after making a backup. Redeploy after environment changes. Navigate to `/admin/gmail/login`, click **Sign in with Google** and select the account matching `GMAIL_ADMIN_EMAIL`. When prompted, grant permission to see your basic email identity. Then from the admin page click **Connect Gmail** and grant read-only Gmail access. This is a separate Google authorization step.

The Google OAuth client must still have `https://sinchan-web.vercel.app/gmail/callback` in its authorized redirect URIs.

## Security and limitations

- Google identity is checked server-side against Google's token verification endpoint and the admin email allowlist. Customers cannot sign in just by knowing an alias.
- Gmail refresh/access tokens are encrypted with a stable key derived from existing private backend credentials. **Changing either `GOOGLE_CLIENT_SECRET` or `SUPABASE_SERVICE_ROLE_KEY` will make saved Gmail tokens unreadable until reconnected**; keep them stable and never expose them publicly.
- All management operations require authenticated administrator sessions and CSRF checks. Access to the Gmail mailbox is limited to email metadata, not email body or OTP extraction.
- Existing customer pages are not modified to retrieve Gmail verification codes. Public arbitrary-alias code retrieval is not enabled.
- The login relies on Google OAuth; an OAuth app in Testing requires the administrator added as a test user. Production may require app verification for Gmail read-only scope.
- Admin sessions follow Flask signed-cookie semantics; use Vercel WAF/rate limiting for production hardening.
