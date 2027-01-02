"""Customer code lookup, verifying the actual Netflix password for each
registered Gmail destination against a server-side salted hash set by the administrator
for each registered Gmail address.

Gmail / Google cannot verify a Netflix password. No Gmail code is released for
an email that has not been explicitly linked with a trusted Netflix password
verifier. Original non-managed accounts retain their existing provider path.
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

# The original password input is the Netflix account password. The backend
# compares it with an admin-configured salted verifier.
# NEVER trust an arbitrary non-empty password as proof of account ownership.
KDF_ITERATIONS = 260_000
KDF_NAME = 'sha256'
ALIAS_EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$')
VALID_KINDS = {'signin', 'verification', '2'}


def derive_password_key(value: str, salt: str) -> bytes:
    """One slow KDF per saved password/group, never store raw passwords."""
    if not 1 <= len(value) <= 128 or len(salt) != 32:
        raise ValueError('Invalid password parameters')
    return hashlib.pbkdf2_hmac(KDF_NAME, value.encode('utf-8'),
                               bytes.fromhex(salt), KDF_ITERATIONS)


def hash_with_key(key: bytes, address: str) -> str:
    """Bind the verifier to an exact mailbox recipient (prevents row swapping)."""
    return hmac.new(key, address.encode('utf-8'), hashlib.sha256).hexdigest()


def hash_access_key(value: str, salt: str, address: str) -> str:
    return hash_with_key(derive_password_key(value, salt), address)


def make_access_verifier(password: str, address: str, *, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt, hash_access_key(password, salt, address)


def verify_access_key(candidate: str, salt: str, expected: str, address: str) -> bool:
    try:
        if not 1 <= len(candidate) <= 128 or len(expected) != 64:
            return False
        return hmac.compare_digest(hash_access_key(candidate, salt, address), expected)
    except (ValueError, TypeError):
        return False


def is_potential_gmail_alias(email: str) -> bool:
    # Parent Gmail addresses can be a Netflix account too; the owner must
    # explicitly sync the Netflix password verifier for that exact address.
    email = (email or '').strip().lower()
    return email.rsplit('@', 1)[-1] in ('gmail.com', 'googlemail.com')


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
    """Return (handled_by_managed_gmail, code_or_None, error_or_None).

    Google does not validate Netflix passwords. Only administrator-set hashes
    may authorize a customer lookup. Unconfigured managed Gmail addresses
    fail closed and never fall back to the old provider.
    """
    address = (email or '').strip().lower()
    if kind not in VALID_KINDS or not is_potential_gmail_alias(address) or not ALIAS_EMAIL_RE.fullmatch(address):
        return False, None, None
    if not os.getenv('SUPABASE_URL') or not os.getenv('SUPABASE_SERVICE_ROLE_KEY'):
        return False, None, None
    try:
        account = None
        alias = None
        # Main Gmail can also be an exact Netflix recipient.
        parents = db('GET', 'gmail_accounts', params={
            'email': 'eq.' + address, 'select': 'id,email', 'limit': 1,
        })
        if parents:
            account = parents[0]
        else:
            aliases = db('GET', 'gmail_aliases', params={
                'alias_email': 'eq.' + address, 'select': 'id,account_id', 'limit': 1,
            })
            if aliases:
                alias = aliases[0]
            else:
                # A +tag of a connected Gmail must not be routed to the legacy
                # provider simply because it was never registered here.
                local, sep, domain = address.partition('@')
                if '+' in local:
                    base = local.split('+', 1)[0] + '@' + domain
                    connected = db('GET', 'gmail_accounts', params={
                        'email': 'eq.' + base, 'select': 'id', 'limit': 1,
                    })
                    if connected:
                        return True, None, 'Incorrect email or password, or account not configured.'
                return False, None, None

        credential = db('GET', 'gmail_netflix_credentials', params={
            'email': 'eq.' + address,
            'select': 'id,account_id,alias_id,key_salt,key_hash', 'limit': 1,
        })
        if not credential:
            return True, None, 'Incorrect email or password, or account not configured.'
        record = credential[0]
        account_id = account['id'] if account else alias['account_id']
        if record['account_id'] != account_id:
            return True, None, 'Incorrect email or password, or account not configured.'
        if alias and record.get('alias_id') != alias['id']:
            return True, None, 'Incorrect email or password, or account not configured.'
        if account and record.get('alias_id') is not None:
            return True, None, 'Incorrect email or password, or account not configured.'

        correct = verify_access_key(password, record['key_salt'],
                                    record['key_hash'], address)
        allowed = db('POST', 'rpc/gmail_netflix_password_gate', payload={
            'p_credential_id': record['id'], 'p_password_correct': correct,
        })
        if allowed is not True:
            return True, None, 'Incorrect email or password, or temporarily locked. Please retry later.'
        code, message = _latest_gmail_code(account_id, address, kind)
        return True, code, message
    except (requests.RequestException, RuntimeError, InvalidToken, ValueError, TypeError, KeyError):
        # No email access when the database is unavailable. No fallback route.
        return True, None, 'Gmail is temporarily unavailable. Please try again later.'
