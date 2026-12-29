# Sinchan Shop Customer Hub — Integrated Flask / Vercel project

This project combines the Sinchan Shop customer dashboard with the supplied Code Center backend.

## Pages

- `/` redirects to `/help`.
- `/help` is the new customer dashboard. The old LOGIN METHOD / TELEGRAM two-tab layout has been removed.
- `/get-code` opens Code Center. **Verification Code is the default tab.** The three in-page tabs are Verification Code, Sign-In Code and Household Code.
- Each code tab has a matching tutorial button that opens `/tutorial/verification`, `/tutorial/signin` or `/tutorial/household`.
- `/help#community` contains Telegram community and support links.
- `/verify` and `/household` remain as compatibility redirects to Code Center.
- `/api-test` remains as a compatibility alias for `/get-code`.

## Vercel setup

1. Replace the contents of the existing GitHub repository with the contents of this folder.
2. Keep the project configured for the Flask framework. The supplied `vercel.json` sets the Flask framework and a 60-second function duration.
3. Configure these Vercel Environment Variables in the Production environment:
   - `FOURK_APP_KEY`
   - `FOURK_APP_SECRET`
   - `SINCHAN_SESSION_SECRET` (recommended: a separate random value of at least 32 characters; if omitted, the app derives the session signing key from `FOURK_APP_SECRET`)
4. Redeploy and test `/help`, `/get-code?type=verification`, `/get-code?type=signin` and `/get-code?type=2`.

Never put API keys or secrets in HTML, JavaScript, static files or GitHub.

## Important access-control note before public release

The supplied backend accepts an account email and password and requests a Sign-In / Verification / Household result from the upstream provider. The project does not contain customer order ownership checks, customer login, per-order access tokens or distributed rate limiting. The original code project's README described it as a private operator tool, not a public anonymous code lookup service. The visual integration is complete, but before exposing code retrieval to every visitor, add an authorization check that proves the customer is entitled to use the specific account and configure Vercel WAF rate limiting. A five-second per-session cooldown is not a substitute for distributed rate limiting.

The backend also uses a short-lived SQLite cache under `/tmp`. Vercel instances may not share `/tmp` between invocations; do not treat it as durable or globally shared storage.

## Local run

```bash
pip install -r requirements.txt
set FOURK_APP_KEY=your_key
set FOURK_APP_SECRET=your_secret
python app.py
```

Open `http://127.0.0.1:5056/help`.

## Tests

```bash
python -m unittest discover -s tests -v
node tests/test_browser_ui.cjs
node tests/test_signin_display_delay.cjs
node tests/test_verification_wait.cjs
node tests/test_wait_cancel.cjs
```

Tests use mocked provider responses and do not call the live upstream service.
