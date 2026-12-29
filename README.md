# Sinchan Shop Customer Portal — Updated Flask / Vercel project

This project combines the Sinchan Shop customer portal with the Code Center backend.

## Pages

- `/` redirects to `/help`.
- `/help` is the simplified dashboard. The old LOGIN METHOD / TELEGRAM tabs are removed.
- The welcome promotion popup is kept and appears once per browser session on the dashboard. Its Join Telegram button opens `/telegram`.
- `/get-code` opens Code Center. Verification Code is selected by default. Sign-In Code and Household Code are available in the same tab switcher.
- The account password is visible by default as requested. Passwords are not written to localStorage or sessionStorage.
- Each code type has its own tutorial page: `/tutorial/verification`, `/tutorial/signin`, `/tutorial/household`.
- `/telegram` is a standalone Telegram page with the original join link, copy button, QR code, Malay instruction text, support contact and Shared vs Private comparison.
- `/community` redirects to `/telegram`.
- `/verify` and `/household` remain as compatibility redirects to Code Center.
- `/api-test` remains as a compatibility alias for `/get-code`.

## Lower-bandwidth images

Large artwork has been converted to WebP while preserving the original QR code as PNG:

- Popup poster: `popup_poster.webp` (original square `sinchan_poster3.png`, optimized to WebP)
- Profile comparison: `profile_compare.webp`
- Sign-In tutorial image: `tutorial.webp`
- Telegram QR: `telegram_qr.png` (unchanged to preserve scan quality)

Only the poster is requested when the welcome popup is shown. Telegram QR and comparison artwork load only on the Telegram page, and the comparison image is lazy-loaded.

Approximate total image assets shipped: 439 KB, including two responsive banner sizes. A dashboard visit requests only one banner size, plus the popup poster when shown. Actual transfer depends on which pages customers visit and browser caching.

## Final dashboard update

- Replaced the old welcome hero with the approved purple/red wide banner. The entire banner, including its printed Buy Now button, links to `/telegram`. A larger tap target also appears below the banner on small screens.
- Kept the simplified Get an Account Code card and its updated wording.
- Verification and Household tutorials use click-to-load YouTube embeds with a direct YouTube fallback. Sign-In retains the original image until a video link is supplied.
- Existing API and environment configuration are unchanged. No live code requests were tested.

## Vercel setup

1. Replace the contents of the existing GitHub repository with the contents of this folder.
2. Keep the project configured for the Flask framework. The supplied `vercel.json` sets the Flask framework and a 60-second function duration.
3. Configure these Vercel Environment Variables in the Production environment:
   - `FOURK_APP_KEY`
   - `FOURK_APP_SECRET`
   - `SINCHAN_SESSION_SECRET` (recommended: a separate random value of at least 32 characters; if omitted, the app derives the session signing key from `FOURK_APP_SECRET`)
4. Redeploy and test `/help`, `/telegram`, `/get-code?type=verification`, `/get-code?type=signin` and `/get-code?type=2`.

Never put API keys or secrets in HTML, JavaScript, static files or GitHub.

## Important access-control note before public release

The supplied backend accepts an account email and password and requests a Sign-In / Verification / Household result from the upstream provider. The project does not contain customer order ownership checks, customer login, per-order access tokens or distributed rate limiting. The original code project's README described it as a private operator tool, not a public anonymous code lookup service. Before exposing code retrieval to every visitor, add an authorization check that proves the customer is entitled to use the specific account and configure Vercel WAF rate limiting. A five-second per-session cooldown is not a substitute for distributed rate limiting.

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


## Tutorial update
Sign-in and Verification use the supplied YouTube video IDs and thumbnails; the iframe is created only after Play is clicked. Household uses `public/static/assets/household-guide.webp` and links to the full-size image. Tutorial steps use the supplied customer instructions. No code-lookup backend changes.
