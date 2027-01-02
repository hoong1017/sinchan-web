"""Customer code lookup for *registered* Gmail aliases in the existing Code Center.

Never grants mailbox access on the basis of an address alone. The existing
email/password fields double as a per-alias access credential. Secrets are
issued in the administrator's Gmail Management screen, verified with PBKDF2,
and never persisted in plaintext. Unknown addresses use the existing legacy
provider (handled by api_test_app), with no new tabs or source choices.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import time
from email.utils import getaddresses, parseaddr

import requests
from cryptography.fernet import InvalidToken

from gmail_manager import GMAIL_API, db, get_token, google_get
from gmail_mail_content import find_email_code, household_action, message_kind, parse_mime_payload
from gmail_household_page import fetch_official_household_code, permitted_netflix_url

# One-time random alias passphrases provide high entropy without users having
# to sign into Google. The existing page's password input is already present.
KDF_ITERATIONS = 260_000
KDF_NAME = 'sha256'
ALIAS_EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$')
VALID_KINDS = {'signin', 'verification', '2'}


def issue_access_key() -> tuple[str, str, str]:
    """Return (one-time customer key, random salt, PBKDF2 verifier)."""
    secret = 'S' + secrets.token_urlsafe(24)
    salt = secrets.token_hex(16)
    return secret, salt, hash_access_key(secret, salt)


def hash_access_key(value: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(KDF_NAME, value.encode('utf-8'),
                              bytes.fromhex(salt), KDF_ITERATIONS).hex()


def verify_access_key(candidate: str, salt: str, expected: str) -> bool:
    try:
        if len(candidate) > 1024 or not candidate or len(salt) != 32 or len(expected) != 64:
            return False
        actual = hash_access_key(candidate, salt)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def is_potential_gmail_alias(email: str) -> bool:
    # Skip a Supabase request entirely for all existing non-Gmail providers.
    email = (email or '').strip().lower()
    return email.rsplit('@', 1)[-1] in ('gmail.com', 'googlemail.com') and '+' in email.split('@', 1)[0]


def _exact_recipient(message: dict, address: str) -> bool:
    """Do not trust Gmail's search index alone for multi-alias mailboxes."""
    headers = {
        str(h.get('name', '')).casefold(): str(h.get('value', ''))
        for h in message.get('payload', {}).get('headers', [])
    }
    candidate_headers = ('to', 'delivered-to', 'x-original-to', 'envelope-to')
    destinations = [email.lower() for _, email in getaddresses([
        headers[k] for k in candidate_headers if k in headers
    ])]
    return address in destinations


def _latest_gmail_code(account_id: str, alias: str, kind: str):
    now = time.time()
    token = get_token(account_id)
    listing = google_get(GMAIL_API + '/messages', token, {
        'maxResults': 12,
        'q': 'to:' + alias + ' from:info@account.netflix.com newer_than:1d',
    })
    if not isinstance(listing, dict):
        return None, 'Gmail returned an unexpected response.'

    candidates = []
    # Bound work: API searches may return unrelated threads or recipients.
    for item in (listing.get('messages') or [])[:12]:
        msgid = str(item.get('id', ''))
        if not re.fullmatch(r'[A-Za-z0-9_-]{5,160}', msgid):
            continue
        message = google_get(GMAIL_API + '/messages/' + msgid, token, {'format': 'full'})
        try:
            timestamp = int(message.get('internalDate', '0')) / 1000.0
        except (TypeError, ValueError):
            continue
        if timestamp > now + 60 or not (0 <= now - timestamp <= 15 * 60):
            continue
        headers = {str(h.get('name', '')).casefold(): str(h.get('value', ''))
                   for h in message.get('payload', {}).get('headers', [])}
        if parseaddr(headers.get('from', ''))[1].lower() != 'info@account.netflix.com':
            continue
        if not _exact_recipient(message, alias):
            continue
        mail_kind = message_kind(headers.get('subject', ''))
        candidates.append((timestamp, mail_kind, message))

    candidates.sort(key=lambda item: item[0], reverse=True)
    desired_kind = 'household' if kind == '2' else kind
    for _timestamp, mail_kind, message in candidates:
        if mail_kind != desired_kind:
            continue
        body = parse_mime_payload(message.get('payload', {}))
        if desired_kind == 'household':
            action = household_action(body['links'], 'household')
            if not action or not permitted_netflix_url(action.get('url', '')):
                continue
            code, reason = fetch_official_household_code(action['url'])
            if code and re.fullmatch(r'\d{4}', code):
                return code, None
            return None, 'Netflix could not provide the temporary code automatically. Please request a new Household email and retry.'
        code = find_email_code(desired_kind, body.get('html_text') or body['text'])
        expected = 6 if desired_kind == 'verification' else 4
        if code and re.fullmatch(r'\d{' + str(expected) + r'}', code):
            return code, None

    return None, 'No matching recent code was found. Request a new code and try again.'


def resolve_for_customer(email: str, password: str, kind: str):
    """Return (handled_by_gmail, code_or_None, message_or_None).

    Never fall back to the legacy reader for a registered Gmail alias with
    an invalid credential. Neither presence nor access status is disclosed
    beyond the same standard incorrect-credentials wording.
    """
    address = (email or '').strip().lower()
    if kind not in VALID_KINDS or not is_potential_gmail_alias(address) or not ALIAS_EMAIL_RE.fullmatch(address):
        return False, None, None
    if not os.getenv('SUPABASE_URL') or not os.getenv('SUPABASE_SERVICE_ROLE_KEY'):
        return False, None, None
    try:
        rows = db('GET', 'gmail_aliases', params={
            'alias_email': 'eq.' + address, 'select': 'id,account_id', 'limit': 1,
        })
        if not rows:
            return False, None, None
        alias = rows[0]
        secrets_rows = db('GET', 'gmail_alias_access', params={
            'alias_id': 'eq.' + alias['id'],
            'select': 'key_salt,key_hash', 'limit': 1,
        })
        if not secrets_rows or not verify_access_key(password, secrets_rows[0]['key_salt'],
                                                     secrets_rows[0]['key_hash']):
            return True, None, 'Incorrect email or password. Please check your account details.'
        code, message = _latest_gmail_code(alias['account_id'], address, kind)
        return True, code, message
    except (requests.RequestException, RuntimeError, InvalidToken, ValueError, TypeError, KeyError):
        # Fail closed: never send a registered alias to another source after an
        # intermittent backend failure or authorization error.
        return True, None, 'Gmail is temporarily unavailable. Please try again later.'
