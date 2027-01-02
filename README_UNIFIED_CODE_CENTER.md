# Sinchan Code Center — unified legacy + Gmail alias reader

This is a **patch** for the existing Sinchan Web project, not a new website. Keep your existing files and replace/add only the files in this ZIP.

## What the customer sees

The **same** `/get-code` page, with **the same** three tabs:

- Verification → latest authorized 6-digit code.
- Sign-in → latest authorized 4-digit code.
- Household → try to resolve the official Netflix email link into a 4-digit code.

There is **no Gmail/old-provider selector**, extra Gmail account screen, or separate customer login. The existing `Account Email` and `Account Password` fields are still used. The source is selected on the server:

- An alias that is registered in `gmail_aliases` and has a customer password issued in Gmail Management → Gmail API, reading only mail addressed to that exact alias.
- An address not registered as a managed Gmail alias → unchanged existing provider logic.

Customers **cannot** retrieve email codes by guessing an alias; a registered Gmail alias requires the matching issued customer password. This password is independent of the main Gmail password and is never stored in plaintext. It is entered in the *existing* password box, not in a new form.

## Deployment

1. **Back up** your current GitHub branch before replacing files.
2. In Supabase SQL Editor, run **`migrations/002_customer_alias_access.sql`** **once**. Keep `gmail_accounts`, `gmail_aliases`, and `gmail_tokens` as they are.
3. Replace/add the files from this patch at the same paths in the GitHub `sinchan-web` repository. Do **not** remove other existing files.
4. Commit to GitHub, then allow Vercel to redeploy. Existing `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, Google OAuth settings and old-provider environment variables remain unchanged. No new Vercel variable is needed.
5. Go to `/admin/gmail` and click a connected Gmail to see its aliases. Click **Customer access** next to an alias, then **Issue / Reset customer password**. Copy the password shown **once**. Alternatively, select up to 50 aliases and click **Issue selected customer passwords (CSV)** to get passwords in one file.
6. For a registered Gmail alias, share **the alias email and the issued customer password** with its authorized customer. They enter these in the existing Code Center; no Google sign-in needed.
7. Open `/get-code`, switch between the three existing tabs and verify both sources. For Gmail use a fresh real test email delivered to the exact alias. Also test one original non-Gmail account to confirm the legacy path.

### Important notes

- **Issuing/Resetting a password invalidates the previous password** for that alias. Copy it before leaving; the system stores only a salted PBKDF2 hash. The downloaded CSV contains passwords in plaintext; keep it private, and delete unused copies. Never post keys into public chats.
- Gmail's `+12345` address is an *alias of the parent mailbox*, not an independent Gmail account. Deleting an alias from the manager does not stop mail delivery in Gmail.
- Only matching messages from `info@account.netflix.com` addressed to the exact alias, received within the last 15 minutes, are eligible for a code.
- Netflix Household links are sometimes interactive or require a browser/session. When that happens, the page tells the customer to request a new code or retry rather than fabricating a 4-digit code. The admin can still view the original mail and links in Gmail Management.
- The previous legacy provider logic and its configured retries/timing remain intact. Gmail handling is a new branch in the same `/get-code` POST.
- All customer requests must use HTTPS. No Gmail API tokens or full email contents are returned to unauthenticated customers. Production abuse prevention should include Vercel firewall/rate-limit rules for repeated requests, in addition to the existing 5-second signed-session cooldown and high-entropy alias passwords.

## Changed/added files

- `api_test_app.py` — one dispatch path for original provider or registered Gmail alias, with existing response rendering.
- `app.py` — keeps Gmail Management connected; no longer inserts an admin-only Gmail panel into the customer Code Center.
- `templates/code_center.html` — original Code Center layout and three tabs, no additional Gmail controls.
- `gmail_customer_code.py` — credential checks, recent real Gmail reads, multilingual extraction, Household link resolution.
- `gmail_manager.py` — administrator-only one-time alias password issuance and batch CSV generation.
- `templates/gmail_admin.html` — issue customer access from the existing manager.
- `templates/gmail_access_issued.html` — one-time admin password display.
- `public/static/gmail_admin_browser_v3.js` — bulk issue and alias shortcut controls.
- `public/static/gmail_admin.css` — access screen styling.
- `migrations/002_customer_alias_access.sql` — private salted verifiers with RLS and `service_role` permissions.
- `tests/test_gmail_customer_code.py` — offline unit tests (9 passing at build time).
- `gmail_mail_content.py` and `gmail_household_page.py` — compatible existing utilities included for convenience.

## Local testing

```
python -m unittest discover -s tests -p 'test_gmail_customer_code.py' -v
node --check public/static/gmail_admin_browser_v3.js
```

Offline tests use fake Gmail messages. This patch has **not** been tested on your deployed Vercel site or with your actual live inbox. Do not deploy to production without first testing a preview deployment if possible.
