# Gmail Manager — real Gmail, one-step Google authorization

No simulated mail and no separate administrator login form. Google OAuth is still required, because real Gmail access cannot be safely provided without authenticating the account owner.

## Environment variables (already configured)

- `GMAIL_ADMIN_EMAIL`: exact Google address allowed to administer the system
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`
- `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`

Google callback: `https://sinchan-web.vercel.app/gmail/callback`. Use the existing secret key environment variable if present; otherwise app code derives a signing key from existing private server secrets. Never expose server secrets to users.

## Getting started

1. Deploy this ZIP (back up the previous code). The Supabase migration was already run earlier.
2. Open `https://sinchan-web.vercel.app/admin/gmail`. The site redirects directly to Google's official sign-in and Gmail read-only authorization, without a second login form.
3. Sign in with the exact address set in `GMAIL_ADMIN_EMAIL`, then approve. This also connects the first Gmail inbox for real use.
4. On the management page, click `Connect Gmail` to connect more Gmail inboxes. Generate aliases and search authorized mail metadata.
5. If you see `Access blocked: app not verified`, confirm the Google Cloud OAuth Audience contains the Gmail as Test User. Google Gmail readonly is a restricted scope; external production use may require verification.

## Security

The admin address is verified using Google's signed identity token via its token verification endpoint. All Gmail tokens remain encrypted on the server and only selected authorized Gmail accounts can be queried. Access to email contents and login codes is NOT available in this release; only header metadata. Do not deploy a no-authorization version of the real mailbox manager publicly.

## Troubleshooting

If authorization fails, make sure the callback URI is exact and the admin email matches. If the app sends you through the Google login again after consent, check the cookie signing configuration and Vercel environment variables.
