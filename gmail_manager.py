"""Gmail management for Sinchan: private OAuth, alias and mailbox metadata."""
import base64
import csv
import io
import hashlib
import hmac
import os
import re
import secrets
import time
from datetime import datetime, timezone
from email.utils import parseaddr
from urllib.parse import urlencode, urlsplit

import requests
from cryptography.fernet import Fernet, InvalidToken
from flask import Blueprint, abort, current_app, jsonify, redirect, render_template, request, session, url_for, make_response
from gmail_mail_content import (MESSAGE_ID_RE, message_kind, parse_mime_payload,
                                find_email_code, household_action, copyable_message)
from gmail_household_page import fetch_official_household_code, permitted_netflix_url

bp = Blueprint('gmail_manager', __name__)
GOOGLE_AUTH = 'https://accounts.google.com/o/oauth2/v2/auth'
GOOGLE_TOKEN = 'https://oauth2.googleapis.com/token'
GMAIL_API = 'https://gmail.googleapis.com/gmail/v1/users/me'
SCOPE = 'https://www.googleapis.com/auth/gmail.readonly'
ADMIN_SCOPE = 'openid email'
GOOGLE_TOKENINFO = 'https://oauth2.googleapis.com/tokeninfo'
EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$')


def config(name):
    return os.environ.get(name, '').strip()


def db(method, table, *, params=None, payload=None, prefer=None):
    base = config('SUPABASE_URL').rstrip('/')
    key = config('SUPABASE_SERVICE_ROLE_KEY')
    if not base or not key:
        raise RuntimeError('Supabase is not configured')
    # Supabase's modern sb_secret_* keys are API keys, not JWTs.
    # Passing them as Authorization: Bearer causes authorization failures.
    headers = {'apikey': key}
    if not key.startswith('sb_secret_'):
        # Legacy service_role keys are JWTs and can be supplied as Bearer tokens.
        headers['Authorization'] = 'Bearer ' + key
    if payload is not None:
        headers['Content-Type'] = 'application/json'
    if prefer:
        headers['Prefer'] = prefer
    res = requests.request(method, base + '/rest/v1/' + table, headers=headers,
                           params=params, json=payload, timeout=12)
    if not res.ok:
        # Supabase may include sensitive SQL internals: never echo raw errors.
        raise RuntimeError('Database operation failed (%d)' % res.status_code)
    return res.json() if res.content else []


def cipher():
    # No additional encryption key is required: derive a separate, stable Fernet
    # key from two already-configured PRIVATE server credentials. Do not expose
    # these credentials to frontend code or change them without a token migration.
    client = config('GOOGLE_CLIENT_SECRET')
    database = config('SUPABASE_SERVICE_ROLE_KEY')
    if not client or not database:
        raise RuntimeError('Google and Supabase server credentials are required')
    material = ('sinchan-gmail-token-v2\0' + client + '\0' + database).encode()
    derived = base64.urlsafe_b64encode(hashlib.sha256(material).digest())
    return Fernet(derived)

def seal(value):
    return cipher().encrypt(value.encode()).decode()


def unseal(value):
    return cipher().decrypt(value.encode()).decode()



def password_display_cipher():
    """Separate encryption domain for admin-viewable Netflix passwords.

    Deliberately uses existing private server credentials so no new Vercel
    variable is necessary. Changing either secret requires migrating encrypted
    passwords (password verifiers still work, but plaintext cannot be shown).
    """
    material = ("sinchan-netflix-admin-display-v7\0" +
                config('GOOGLE_CLIENT_SECRET') + "\0" +
                config('SUPABASE_SERVICE_ROLE_KEY')).encode('utf-8')
    if not config('GOOGLE_CLIENT_SECRET') or not config('SUPABASE_SERVICE_ROLE_KEY'):
        raise RuntimeError('Server credentials required for Netflix password encryption')
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(material).digest()))


def encrypt_display_password(value):
    return password_display_cipher().encrypt(value.encode('utf-8')).decode('ascii')


def display_password_from_row(record):
    """Use only on authenticated administrator GETs, never in customer responses."""
    token = record.get('password_ciphertext')
    if not token:
        return None
    try:
        return password_display_cipher().decrypt(token.encode('ascii')).decode('utf-8')
    except (InvalidToken, ValueError, UnicodeError):
        return None


def display_password_status(record):
    if record is None:
        return 'not_set'
    if not record.get('password_ciphertext'):
        return 'reset_required'
    return 'stored' if display_password_from_row(record) is not None else 'reset_required'


def admin_ok():
    # Password remains server-only; no default password, no bypass.
    return bool(config('GMAIL_ADMIN_EMAIL') and session.get('gmail_admin_email') == config('GMAIL_ADMIN_EMAIL').lower())


def csrf():
    if not session.get('gmail_csrf'):
        session['gmail_csrf'] = secrets.token_urlsafe(32)
    return session['gmail_csrf']


def secure_post():
    """Require an unpredictable CSRF token tied to the signed admin session.

    On Vercel, the browser Origin header can differ from the configured OAuth
    redirect origin (e.g., due to redirects or reverse proxy behavior).  An
    Origin header should not prevent legitimate form posts.  CSRF verification
    remains mandatory for all state-changing admin actions.
    """
    provided = request.form.get('csrf_token', '') or request.headers.get('X-CSRF-Token', '')
    expected = csrf()
    if not provided or not hmac.compare_digest(provided, expected):
        current_app.logger.warning('Gmail form denied: session CSRF mismatch (%s)', request.endpoint)
        abort(403)


def admin_required():
    if not admin_ok():
        current_app.logger.warning('Gmail form denied: admin session missing (%s)', request.endpoint)
        abort(403)


@bp.errorhandler(403)
def denied(err):
    return render_template('gmail_error.html',
        error='Permission check failed (403). Open Gmail Management again and retry; if it continues, check Vercel function logs for the Gmail form denied reason.'), 403


def account_row(identifier):
    if not re.fullmatch(r'[0-9a-f\-]{36}', identifier or ''):
        abort(400)
    rows = db('GET', 'gmail_accounts', params={'id':'eq.'+identifier, 'select':'id,email,status'})
    if not rows:
        abort(404)
    return rows[0]


def get_token(account_id):
    rows = db('GET', 'gmail_tokens', params={'account_id':'eq.'+account_id,
                                            'select':'access_token_enc,refresh_token_enc,expires_at'})
    if not rows:
        raise RuntimeError('Mailbox authorization missing; reconnect required')
    record = rows[0]
    now = int(time.time())
    if record.get('access_token_enc') and int(record.get('expires_at') or 0) > now + 60:
        return unseal(record['access_token_enc'])
    refresh = unseal(record['refresh_token_enc'])
    response = requests.post(GOOGLE_TOKEN, data={
        'client_id':config('GOOGLE_CLIENT_ID'), 'client_secret':config('GOOGLE_CLIENT_SECRET'),
        'refresh_token':refresh, 'grant_type':'refresh_token'
    }, timeout=12)
    if not response.ok:
        db('PATCH','gmail_accounts',params={'id':'eq.'+account_id},payload={'status':'reconnect_required'})
        raise RuntimeError('Authorization expired; reconnect this Gmail')
    data = response.json()
    new_data = {'access_token_enc':seal(data['access_token']),
                'expires_at':now+int(data.get('expires_in',3600))}
    if data.get('refresh_token'):
        new_data['refresh_token_enc'] = seal(data['refresh_token'])
    db('PATCH','gmail_tokens',params={'account_id':'eq.'+account_id},payload=new_data)
    return data['access_token']


def google_get(url, token, params=None):
    r = requests.get(url, headers={'Authorization':'Bearer '+token}, params=params,timeout=15)
    if not r.ok:
        raise RuntimeError('Gmail API error (%d). Try reconnect.' % r.status_code)
    return r.json()


def do_oauth_start(account_id=None, purpose='mail'):
    if not all(config(k) for k in ('GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GOOGLE_REDIRECT_URI')):
        raise RuntimeError('Google OAuth environment variables missing')
    state = secrets.token_urlsafe(36)
    verifier = secrets.token_urlsafe(48)
    session['gmail_oauth_state'] = state
    session['gmail_oauth_verifier'] = verifier
    session['gmail_oauth_for'] = account_id or ''
    session['gmail_oauth_purpose'] = purpose
    session['gmail_oauth_when'] = int(time.time())
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    query = {
        'client_id':config('GOOGLE_CLIENT_ID'), 'redirect_uri':config('GOOGLE_REDIRECT_URI'),
        'response_type':'code', 'scope':((ADMIN_SCOPE + ' ' + SCOPE) if purpose == 'bootstrap' else (ADMIN_SCOPE if purpose == 'admin' else SCOPE)),
        'access_type':('online' if purpose == 'admin' else 'offline'),
        'prompt':('select_account' if purpose == 'admin' else 'select_account consent'), 'state':state, 'code_challenge':challenge,
        'code_challenge_method':'S256', 'include_granted_scopes':'false',
    }
    return redirect(GOOGLE_AUTH+'?'+urlencode(query))


@bp.route('/admin/gmail/login', methods=['GET'])
def login():
    """Direct Google authorization; no separate admin password or sign-in form."""
    if admin_ok():
        return redirect(url_for('gmail_manager.dashboard'))
    if not config('GMAIL_ADMIN_EMAIL'):
        return render_template('gmail_error.html',error='GMAIL_ADMIN_EMAIL is missing from Vercel.'),503
    try:
        # First approval signs in the administrator AND connects their own Gmail.
        # Google OAuth is required: there is no unauthenticated real mailbox access.
        return do_oauth_start(purpose='bootstrap')
    except RuntimeError as exc:
        return render_template('gmail_error.html',error=str(exc)),503


@bp.route('/admin/gmail/logout',methods=['POST'])
def logout():
    admin_required(); secure_post(); session.clear()
    return redirect('/help')


@bp.route('/admin/gmail')
def dashboard():
    if not admin_ok():
        return redirect(url_for('gmail_manager.login'))
    error = None
    accounts = []
    try:
        accounts = db('GET', 'gmail_accounts', params={
            'select': 'id,email,status,created_at',
            'order': 'created_at.desc',
            'limit': '100',
        })
    except (RuntimeError, requests.RequestException) as exc:
        error = str(exc)
    # Old V6 password hashes cannot be reversed. Only values explicitly
    # entered / reset after migration 005 can be decrypted for admin display.
    if accounts and error is None:
        try:
            main_records = db('GET', 'gmail_netflix_credentials', params={
                'alias_id': 'is.null',
                'select': 'email,password_ciphertext', 'limit': 100,
            })
            lookup = {r['email']: r for r in main_records}
            for account in accounts:
                row = lookup.get(account['email'].lower())
                account['netflix_password_display'] = display_password_from_row(row) if row else None
                account['netflix_password_status'] = display_password_status(row)
        except (RuntimeError, requests.RequestException, KeyError):
            error = 'Could not load saved Netflix passwords. Run migration 005 first.'
    # Admin pages must not be stored by proxies or browser caches.
    response = make_response(render_template('gmail_admin.html', accounts=accounts,
                           csrf_token=csrf(), error=error))
    response.headers['Cache-Control'] = 'private, no-store, max-age=0'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response


@bp.route('/admin/gmail/aliases/list', methods=['GET'])
def list_aliases():
    """Paginated, authorized alias browser for one parent Gmail or all parents.

    Read only. Accounts/alias records are never disclosed to public visitors.
    The optional `limit=0` allows efficient count-only requests.
    """
    admin_required()
    account_id = request.args.get('account_id', '').strip()
    if account_id and not re.fullmatch(r'[0-9a-f\-]{36}', account_id):
        abort(400)
    query = request.args.get('q', '').strip()
    # Keep PostgREST filter syntax out of user-controlled query fragments.
    if len(query) > 120 or (query and not re.fullmatch(r'[a-zA-Z0-9@+._\-]+', query)):
        abort(400)
    sort = request.args.get('sort', 'newest')
    orders = {'newest': 'created_at.desc', 'oldest': 'created_at.asc', 'az': 'alias_email.asc'}
    if sort not in orders:
        abort(400)
    try:
        limit = int(request.args.get('limit', '50'))
        offset = int(request.args.get('offset', '0'))
    except ValueError:
        abort(400)
    if not 0 <= limit <= 100 or not 0 <= offset <= 100000:
        abort(400)
    base = config('SUPABASE_URL').rstrip('/')
    key = config('SUPABASE_SERVICE_ROLE_KEY')
    if not base or not key:
        return jsonify({'error': 'Supabase is not configured'}), 503
    headers = {'apikey': key, 'Prefer': 'count=exact'}
    if not key.startswith('sb_secret_'):
        headers['Authorization'] = 'Bearer ' + key
    params = {
        'select': 'id,account_id,alias_email,label,created_at',
        'order': orders[sort], 'limit': limit, 'offset': offset,
    }
    if account_id:
        params['account_id'] = 'eq.' + account_id
    if query:
        params['alias_email'] = 'ilike.*' + query + '*'
    try:
        response = requests.get(base + '/rest/v1/gmail_aliases',
                                headers=headers, params=params, timeout=12)
        if not response.ok:
            current_app.logger.warning('Gmail aliases list failed with status %s', response.status_code)
            raise RuntimeError('Could not load aliases (%d)' % response.status_code)
        rows = response.json()
        # Attach admin-only decrypted Netflix passwords for the visible page.
        # Never include this data in public Code Center endpoints.
        if rows:
            addresses = [str(r.get('alias_email', '')).lower() for r in rows]
            records = db('GET', 'gmail_netflix_credentials', params={
                'email': 'in.(' + ','.join(addresses) + ')',
                'select': 'email,password_ciphertext', 'limit': 100,
            })
            lookup = {record['email']: record for record in records}
            for alias in rows:
                record = lookup.get(alias['alias_email'].lower())
                alias['netflix_password'] = display_password_from_row(record) if record else None
                alias['password_status'] = display_password_status(record)
        # Prefer count=exact returns Content-Range: 0-49/123 or */0.
        range_text = response.headers.get('Content-Range', '')
        count_text = range_text.rsplit('/', 1)[-1] if '/' in range_text else ''
        total = int(count_text) if count_text.isdigit() else len(rows)
        result = jsonify({'aliases': rows, 'total': total, 'limit': limit, 'offset': offset})
        result.headers['Cache-Control'] = 'private, no-store'
        return result
    except (RuntimeError, requests.RequestException, ValueError) as exc:
        return jsonify({'error': str(exc)}), 502


@bp.route('/admin/gmail/aliases/recent', methods=['GET'])
def recent_aliases():
    """Private 30-minute creation history for the alias browser.

    This never deletes an alias. Older rows simply stop appearing in the
    Recent section. The list is fetched fresh (no cached credentials).
    """
    admin_required()
    aid = request.args.get('account_id', '').strip()
    if aid:
        account_row(aid)
    since = datetime.fromtimestamp(time.time() - 30 * 60, timezone.utc)
    params = {
        'select': 'alias_email,account_id,created_at',
        'created_at': 'gte.' + since.isoformat(),
        'order': 'created_at.desc',
        'limit': '101',
    }
    if aid:
        params['account_id'] = 'eq.' + aid
    try:
        rows = db('GET', 'gmail_aliases', params=params)
        response = jsonify({'aliases': rows[:100], 'truncated': len(rows) > 100})
        response.headers['Cache-Control'] = 'private, no-store, max-age=0'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response
    except (RuntimeError, requests.RequestException, ValueError):
        return jsonify({'error': 'Unable to fetch recent aliases.'}), 502


@bp.route('/admin/gmail/aliases/options', methods=['GET'])
def alias_options():
    """Lightweight choices for the private Read emails recipient dropdown.

    Unlike the Alias & Passwords page this response contains only recipient
    addresses, never password ciphertext or admin-visible passwords.
    """
    admin_required()
    account_id = request.args.get('account_id', '').strip()
    account_row(account_id)
    try:
        offset = int(request.args.get('offset', '0'))
    except ValueError:
        abort(400)
    if offset < 0 or offset > 100000:
        abort(400)
    try:
        rows = db('GET', 'gmail_aliases', params={
            'account_id': 'eq.' + account_id,
            'select': 'alias_email',
            'order': 'alias_email.asc',
            'limit': '500',
            'offset': str(offset),
        })
        result = jsonify({'aliases': [row['alias_email'] for row in rows],
                          'has_more': len(rows) == 500})
        result.headers['Cache-Control'] = 'private, no-store, max-age=0'
        return result
    except (RuntimeError, requests.RequestException, KeyError):
        return jsonify({'error': 'Unable to load aliases for this Gmail.'}), 502


@bp.route('/admin/gmail/connect', methods=['GET', 'POST'])
def connect():
    # Starting OAuth only creates a server-signed state and sends the browser
    # to Google. It does not grant access or modify stored mailboxes.
    # A direct GET link avoids redirecting a cross-site login from a POST form.
    admin_required()
    if request.method == 'POST':
        secure_post()  # retain protection for older cached HTML forms
    current_app.logger.info('Gmail Connect requested (%s)', request.method)
    response = do_oauth_start(purpose='mail')
    response.headers['Cache-Control'] = 'no-store, private'
    return response


@bp.route('/admin/gmail/reconnect/<account_id>', methods=['GET', 'POST'])
def reconnect(account_id):
    """Start Google OAuth for this *existing* mailbox.

    This route supports a direct GET navigation like Connect Gmail. Some
    browsers / proxies block or mis-handle a POST -> external OAuth redirect.
    GET only creates signed OAuth state in the administrator's session; the
    mailbox record itself is not changed until Google callback succeeds.
    Existing POST forms are accepted with the original CSRF protection.
    """
    admin_required()
    if request.method == 'POST':
        secure_post()
    account_row(account_id)  # do not allow arbitrary/unregistered targets
    current_app.logger.info('Gmail Reconnect OAuth requested (%s)', request.method)
    response = do_oauth_start(account_id)
    response.headers['Cache-Control'] = 'no-store, private'
    return response



@bp.route('/admin/gmail/accounts/delete', methods=['POST'])
def delete_gmail_account():
    """Remove a connected mailbox and *its own* manager records only.

    Explicit owner-email confirmation is required. The Supabase database
    FK constraints cascade deletion to Gmail tokens, aliases, access records,
    and saved Netflix-password verifier records. Actual Google inbox/messages
    and +address delivery are not modified.
    """
    admin_required()
    secure_post()
    account_id = request.form.get('account_id', '').strip()
    confirmation = request.form.get('confirm_email', '').strip().lower()
    account = account_row(account_id)
    if not confirmation or not hmac.compare_digest(confirmation, account['email'].lower()):
        return render_template('gmail_error.html', error='Confirmation email does not match the Gmail being removed.'), 400
    try:
        deleted = db('DELETE', 'gmail_accounts', params={
            'id': 'eq.' + account_id,
            'email': 'eq.' + account['email'],
        }, prefer='return=representation')
        if len(deleted) != 1:
            raise RuntimeError('Gmail was not removed. Please refresh and try again.')
    except (RuntimeError, requests.RequestException) as exc:
        current_app.logger.warning('Gmail account deletion failed (account id %s)', account_id)
        return render_template('gmail_error.html', error=str(exc)), 503
    return redirect(url_for('gmail_manager.dashboard', account_deleted='1', tab='accounts'))


def _save_mailbox(email, tokens):
    """Persist an authorized Gmail account using encrypted server-side tokens."""
    old=db('GET','gmail_accounts',params={'email':'eq.'+email,'select':'id'})
    if old:
        aid=old[0]['id']
        db('PATCH','gmail_accounts',params={'id':'eq.'+aid},payload={'status':'connected'})
    else:
        created=db('POST','gmail_accounts',payload={'email':email,'status':'connected'},prefer='return=representation')
        aid=created[0]['id']
    stored={'account_id':aid,'access_token_enc':seal(tokens['access_token']),
            'refresh_token_enc':seal(tokens['refresh_token']),
            'expires_at':int(time.time())+int(tokens.get('expires_in',3600))}
    db('POST','gmail_tokens',payload=stored,prefer='resolution=merge-duplicates')

@bp.route('/gmail/callback')
def callback():
    received = request.args.get('state','')
    expected = session.pop('gmail_oauth_state','')
    verifier = session.pop('gmail_oauth_verifier','')
    started = session.pop('gmail_oauth_when',0)
    replacement = session.pop('gmail_oauth_for','')
    purpose = session.pop('gmail_oauth_purpose','')
    if not received or not expected or not hmac.compare_digest(received,expected) or not verifier or time.time()-started > 600:
        abort(403)
    if purpose not in ('admin', 'mail', 'bootstrap'):
        abort(403)
    if purpose == 'mail':
        admin_required()
    if request.args.get('error'):
        return render_template('gmail_error.html',error='Google authorization was cancelled. Open /admin/gmail to try again.'),400
    code = request.args.get('code','')
    if not code:
        abort(400)
    try:
        response = requests.post(GOOGLE_TOKEN,data={
            'code':code,'client_id':config('GOOGLE_CLIENT_ID'),
            'client_secret':config('GOOGLE_CLIENT_SECRET'),
            'redirect_uri':config('GOOGLE_REDIRECT_URI'),
            'code_verifier':verifier,'grant_type':'authorization_code'
        },timeout=15)
        if not response.ok:
            raise RuntimeError('OAuth code exchange failed')
        tokens=response.json()
        if purpose in ('admin', 'bootstrap'):
            id_token = tokens.get('id_token','')
            if not id_token:
                raise RuntimeError('Google did not return an identity token')
            verified = requests.get(GOOGLE_TOKENINFO,params={'id_token':id_token},timeout=12)
            if not verified.ok:
                raise RuntimeError('Google identity verification failed')
            identity = verified.json()
            email = identity.get('email','').lower()
            if (identity.get('aud') != config('GOOGLE_CLIENT_ID') or
                identity.get('email_verified') not in (True,'true') or
                not hmac.compare_digest(email, config('GMAIL_ADMIN_EMAIL').lower())):
                raise RuntimeError('This Google account is not an authorized administrator')
            # For bootstrap, validate the email allowlist BEFORE saving tokens or
            # granting session access. Reuse the same OAuth consent for Gmail.
            if purpose == 'admin':
                session.clear()
                session['gmail_admin_email'] = email
                csrf()
                return redirect(url_for('gmail_manager.dashboard'))
            if not tokens.get('refresh_token'):
                raise RuntimeError('Google did not issue a refresh token. Revoke this app access and retry.')
            if SCOPE not in tokens.get('scope','').split():
                raise RuntimeError('Gmail read permission not granted')
            profile=google_get(GMAIL_API+'/profile',tokens['access_token'])
            if profile['emailAddress'].lower() != email:
                raise RuntimeError('Google identity and Gmail mailbox do not match')
            _save_mailbox(email,tokens)
            session.clear()
            session['gmail_admin_email'] = email
            csrf()
            return redirect(url_for('gmail_manager.dashboard',connected='1'))
        if not tokens.get('refresh_token'):
            raise RuntimeError('No refresh token returned; revoke access and reconnect')
        if SCOPE not in tokens.get('scope',SCOPE).split():
            raise RuntimeError('Gmail read-only scope was not granted')
        profile=google_get(GMAIL_API+'/profile',tokens['access_token'])
        email=profile['emailAddress'].lower()
        if replacement and account_row(replacement)['email'].lower() != email:
            raise RuntimeError('Reconnected Gmail must match the original address')
        _save_mailbox(email,tokens)
        return redirect(url_for('gmail_manager.dashboard',connected='1'))
    except (RuntimeError, KeyError, requests.RequestException, InvalidToken) as exc:
        return render_template('gmail_error.html',error=str(exc)),400


# Netflix code access is distinct from Gmail / Google credentials. Admins
# register hashes for exact recipients; the customer-facing endpoint verifies
# these hashes before reading a code. No plaintext passwords are stored.
MANUAL_TAG_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._-]{0,39}$')


def _netflix_verifier_records(rows, password):
    """Efficiently derive one KDF key per same-password batch.

    Each unique destination gets a separate address-bound HMAC verifier.
    If any alias gets an individual password later, it gets a fresh salt.
    """
    from gmail_customer_code import derive_password_key, hash_with_key
    salt = secrets.token_hex(16)
    key = derive_password_key(password, salt)
    now = datetime.now(timezone.utc).isoformat()
    # These rows contain both the salted verifier used by customer login and
    # a separately encrypted copy for explicit admin-visible password display.
    # Never return password_ciphertext in customer-access endpoints.
    encrypted = encrypt_display_password(password)
    return [{
        'account_id': r['account_id'], 'alias_id': r.get('alias_id'),
        'email': r['email'].lower(), 'key_salt': salt,
        'key_hash': hash_with_key(key, r['email'].lower()),
        'password_ciphertext': encrypted,
        'failed_attempts': 0, 'locked_until': None, 'updated_at': now,
    } for r in rows]


def _netflix_password_input():
    value = request.form.get('netflix_password', '')
    if not 1 <= len(value) <= 128 or any(c in value for c in '\r\n'):
        abort(400, description='Enter a Netflix password between 1 and 128 characters.')
    return value


def _save_netflix_credentials(records):
    if not records:
        return
    db('POST', 'gmail_netflix_credentials', params={'on_conflict': 'email'},
       payload=records, prefer='resolution=merge-duplicates')


@bp.route('/admin/gmail/netflix-password', methods=['POST'])
def save_netflix_password():
    """Set/change the Netflix password for either a main Gmail or an alias."""
    admin_required(); secure_post()
    aid = request.form.get('account_id', '').strip()
    account = account_row(aid)
    target = request.form.get('recipient', '').strip().lower()
    if not EMAIL_RE.fullmatch(target) or len(target) > 254:
        abort(400)
    alias_id = None
    if target != account['email'].lower():
        aliases = db('GET', 'gmail_aliases', params={
            'alias_email': 'eq.' + target, 'account_id': 'eq.' + aid,
            'select': 'id', 'limit': 1,
        })
        if not aliases:
            abort(404)
        alias_id = aliases[0]['id']
    password = _netflix_password_input()
    records = _netflix_verifier_records([{
        'account_id': aid, 'alias_id': alias_id, 'email': target,
    }], password)
    try:
        _save_netflix_credentials(records)
    except (RuntimeError, requests.RequestException):
        return render_template('gmail_error.html', error='Could not save Netflix password. Run migration 004 first.'), 503
    return redirect(url_for('gmail_manager.dashboard', password_saved='1', view=aid))


@bp.route('/admin/gmail/aliases/manual', methods=['POST'])
def add_manual_alias():
    """Register an owner-chosen +tag, rather than a random five-digit one."""
    admin_required(); secure_post()
    aid = request.form.get('account_id', '').strip()
    account = account_row(aid)
    raw = request.form.get('alias_tag', '').strip()
    local, domain = account['email'].lower().split('@', 1)
    if raw.lower().startswith(local + '+') and raw.lower().endswith('@' + domain):
        tag = raw[len(local) + 1:-(len(domain) + 1)]
    else:
        tag = raw.lstrip('+')
    if not MANUAL_TAG_RE.fullmatch(tag):
        return render_template('gmail_error.html',
            error='Enter a valid +tag (letters, numbers, dot, hyphen, underscore; max 40 characters).'), 400
    address = f'{local}+{tag}@{domain}'.lower()
    password = _netflix_password_input()
    existing = db('GET', 'gmail_aliases', params={
        'alias_email': 'eq.' + address, 'select': 'id', 'limit': 1,
    })
    if existing:
        return render_template('gmail_error.html',
            error='This alias is already registered. Open its row and use Set Password.'), 409
    inserted = []
    try:
        inserted = db('POST', 'gmail_aliases', payload={
            'account_id': aid, 'alias_email': address,
        }, prefer='return=representation')
        _save_netflix_credentials(_netflix_verifier_records([{
            'account_id': aid, 'email': address,
            'alias_id': inserted[0]['id'],
        }], password))
    except (RuntimeError, requests.RequestException, IndexError, KeyError):
        if inserted:
            try:
                db('DELETE', 'gmail_aliases', params={'id': 'eq.' + inserted[0]['id']})
            except (RuntimeError, requests.RequestException):
                current_app.logger.error('Could not rollback manual alias record')
        return render_template('gmail_error.html', error='Alias registration failed. Check migration 004 and retry.'), 503
    return redirect(url_for('gmail_manager.dashboard', manually_added='1', view=aid))


@bp.route('/admin/gmail/aliases', methods=['POST'])
def add_aliases():
    """Register random five-digit plus aliases with an admin-set Netflix password."""
    admin_required(); secure_post()
    aid = request.form.get('account_id', '')
    account = account_row(aid)
    password = _netflix_password_input()
    try:
        count = int(request.form.get('count', '0'))
    except ValueError:
        abort(400)
    if not 1 <= count <= 200:
        abort(400)
    local, domain = account['email'].rsplit('@', 1)
    attempted = set()
    created_rows = []
    try:
        for _ in range(12):
            needed = count - len(created_rows)
            if needed <= 0:
                break
            entries = []
            while len(entries) < needed:
                number = secrets.randbelow(90000) + 10000
                address = f'{local}+{number}@{domain}'.lower()
                if address in attempted:
                    continue
                attempted.add(address)
                entries.append({'account_id': aid, 'alias_email': address})
            # Ignore duplicates already registered, return actual inserts only.
            inserted = db('POST', 'gmail_aliases',
                params={'on_conflict': 'alias_email'}, payload=entries,
                prefer='resolution=ignore-duplicates,return=representation,missing=default')
            created_rows.extend(inserted)
        if len(created_rows) != count:
            raise RuntimeError('Could not generate requested number of aliases.')
        _save_netflix_credentials(_netflix_verifier_records([{
            'account_id': aid, 'email': row['alias_email'],
            'alias_id': row['id'],
        } for row in created_rows], password))
    except (RuntimeError, requests.RequestException, ValueError, KeyError):
        # Avoid orphan aliases with no customer password if the verifier write
        # failed; this operation only deletes aliases created in this request.
        if created_rows:
            try:
                ids = [r['id'] for r in created_rows]
                for n in range(0, len(ids), 100):
                    db('DELETE', 'gmail_aliases', params={
                        'id': 'in.(' + ','.join(ids[n:n+100]) + ')'
                    })
            except (RuntimeError, requests.RequestException):
                current_app.logger.error('Could not rollback aliases after credential failure')
        return render_template('gmail_error.html', error='Could not generate aliases. Check migration 004.'), 503
    return redirect(url_for('gmail_manager.dashboard', generated=len(created_rows), view=aid))


@bp.route('/admin/gmail/aliases/password/batch', methods=['POST'])
def assign_existing_alias_passwords():
    """Give older aliases a Netflix password without regenerating them.

    Default mode only fills addresses that have no verifier. Explicit overwrite
    is required to rotate passwords for all aliases in this Gmail account.
    """
    admin_required(); secure_post()
    aid = request.form.get('account_id', '').strip()
    account_row(aid)
    password = _netflix_password_input()
    overwrite = request.form.get('overwrite_existing') == '1'
    changed = 0
    try:
        offset = 0
        # Maximum 2,000 aliases in one synchronous admin operation. The
        # operation is idempotent and can be run again for larger inboxes.
        while offset < 2000:
            aliases = db('GET', 'gmail_aliases', params={
                'account_id': 'eq.' + aid, 'select': 'id,alias_email',
                'order': 'created_at.asc', 'limit': 200, 'offset': offset,
            })
            if not aliases:
                break
            offset += len(aliases)
            selected = aliases
            if not overwrite:
                email_filter = 'in.(' + ','.join(a['alias_email'] for a in aliases) + ')'
                current = db('GET', 'gmail_netflix_credentials', params={
                    'email': email_filter, 'select': 'email', 'limit': 200,
                })
                already = {r['email'] for r in current}
                selected = [a for a in aliases if a['alias_email'] not in already]
            records = _netflix_verifier_records([{
                'account_id': aid, 'email': a['alias_email'], 'alias_id': a['id'],
            } for a in selected], password)
            _save_netflix_credentials(records)
            changed += len(selected)
            if len(aliases) < 200:
                break
    except (RuntimeError, requests.RequestException, KeyError, ValueError):
        return render_template('gmail_error.html',
            error='Could not finish the batch password update. Check migration 004.'), 503
    return redirect(url_for('gmail_manager.dashboard', passwords_assigned=changed, view=aid))


@bp.route('/admin/gmail/aliases/delete', methods=['POST'])
def delete_aliases():
    """Delete selected alias records, not Gmail messages or the parent inbox."""
    admin_required(); secure_post()
    ids = list(dict.fromkeys(request.form.getlist('alias_ids')))
    if not ids or len(ids) > 1000 or any(
        not re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', i)
        for i in ids
    ):
        abort(400)
    try:
        deleted = 0
        for offset in range(0, len(ids), 100):
            chunk = ids[offset:offset + 100]
            rows = db('DELETE', 'gmail_aliases',
                      params={'id': 'in.(' + ','.join(chunk) + ')'},
                      prefer='return=representation')
            deleted += len(rows)
    except (RuntimeError, requests.RequestException) as exc:
        return render_template('gmail_error.html', error=str(exc)), 400
    view = request.form.get('return_view', '').strip()
    if view != 'all' and not re.fullmatch(r'[0-9a-f\-]{36}', view):
        view = ''
    return redirect(url_for('gmail_manager.dashboard', deleted=deleted, view=view))


@bp.route('/admin/gmail/search', methods=['GET'])
def search():
    """Private mailbox search by complete main Gmail address or saved alias.

    The administrator types one address; its parent connected Gmail is resolved
    server-side. A previous account_id/alias request format remains accepted.
    Return at most the ten newest Gmail messages, in true received-time order.
    """
    admin_required()
    typed = request.args.get('email', '').strip().lower()
    aid = request.args.get('account_id', '').strip()
    address = typed or request.args.get('alias', '').strip().lower()
    if address and (not EMAIL_RE.fullmatch(address) or len(address) > 254):
        return jsonify({'error': 'Enter a valid complete Gmail or alias address.'}), 400
    if typed:
        # Resolve an exact main Gmail first; otherwise resolve a saved alias.
        matched = db('GET', 'gmail_accounts', params={
            'email': 'eq.' + typed, 'select': 'id,email,status', 'limit': 1,
        })
        if matched:
            account = matched[0]
        else:
            aliases = db('GET', 'gmail_aliases', params={
                'alias_email': 'eq.' + typed, 'select': 'account_id', 'limit': 1,
            })
            if not aliases:
                return jsonify({'error': 'This email is not a connected main Gmail or registered alias.'}), 404
            account = account_row(aliases[0]['account_id'])
        aid = account['id']
    else:
        if not aid:
            return jsonify({'error': 'Type a main Gmail or alias address.'}), 400
        account = account_row(aid)
        if address and address != account['email']:
            registered = db('GET', 'gmail_aliases', params={
                'account_id': 'eq.' + aid,
                'alias_email': 'eq.' + address, 'select': 'id', 'limit': 1,
            })
            if not registered:
                return jsonify({'error': 'Alias not registered under this Gmail.'}), 403
    try:
        token = get_token(aid)
        # A literal recipient uses Gmail's to: query. Admin-only, not public.
        query = {'maxResults': 10, 'q': 'to:' + address if address else 'newer_than:7d'}
        listing = google_get(GMAIL_API + '/messages', token, query)
        output = []
        for item in listing.get('messages', [])[:10]:
            info = google_get(GMAIL_API + '/messages/' + item['id'], token, {
                'format': 'metadata',
                'metadataHeaders': ['From', 'To', 'Subject', 'Date'],
            })
            heads = {h['name'].lower(): h['value'] for h in info.get('payload', {}).get('headers', [])}
            try:
                received_ms = int(info.get('internalDate') or 0)
            except (TypeError, ValueError):
                received_ms = 0
            output.append({
                'id': item['id'], 'kind': message_kind(heads.get('subject', '')),
                'date': heads.get('date', ''), 'from': heads.get('from', ''),
                'to': heads.get('to', ''), 'subject': heads.get('subject', ''),
                'received_at_ms': received_ms,
            })
        # No sorting by code type. Newest actual email always comes first.
        output.sort(key=lambda r: r['received_at_ms'], reverse=True)
        response = jsonify({'messages': output[:10], 'account': account['email'],
                            'account_id': aid, 'recipient': address})
        response.headers['Cache-Control'] = 'private, no-store, max-age=0'
        return response
    except (RuntimeError, requests.RequestException, InvalidToken) as exc:
        return jsonify({'error': str(exc)}), 502


@bp.route('/admin/gmail/message', methods=['GET'])
def read_message():
    """Read one authorized Gmail message. Admin-only; never a public code API.

    The browser gets a safe HTML preview plus each original clickable HTTP(S)
    link (including Household Get Code). An optional separate, CSRF-protected
    administrator action can resolve *only* genuine Netflix HTTPS URLs.
    """
    admin_required()
    aid = request.args.get('account_id', '').strip()
    message_id = request.args.get('message_id', '').strip()
    if not MESSAGE_ID_RE.fullmatch(message_id):
        abort(400)
    account_row(aid)
    try:
        token = get_token(aid)
        info = google_get(GMAIL_API + '/messages/' + message_id, token, {'format': 'full'})
        payload = info.get('payload', {})
        headers = {h['name'].lower(): h['value'] for h in payload.get('headers', [])}
        subject = headers.get('subject', '')
        kind = message_kind(subject)
        content = parse_mime_payload(payload)
        # Prefer the real HTML email body if present. Gmail's auto-generated
        # preview can differ from the latest code inside the actual message.
        code = find_email_code(kind, content.get('html_text') or content['text'])
        action = household_action(content['links'], kind)
        result = jsonify({
            'account': aid, 'id': message_id,
            'subject': subject, 'kind': kind,
            'from': headers.get('from', ''),
            'to': headers.get('to', ''),
            'date': headers.get('date', ''),
            'body_text': content['text'], 'safe_html': content['html'],
            'links': content['links'], 'code': code,
            'household_action': action,
            'copy_text': copyable_message(subject, headers.get('from', ''),
                             headers.get('to', ''), headers.get('date', ''),
                             content['text'], content['links']),
        })
        result.headers['Cache-Control'] = 'private, no-store, max-age=0'
        result.headers['X-Content-Type-Options'] = 'nosniff'
        return result
    except (RuntimeError, requests.RequestException, InvalidToken, KeyError) as exc:
        # Do not expose OAuth tokens or link-query secrets in server logs.
        return jsonify({'error': str(exc)}), 502


@bp.route('/admin/gmail/household-code', methods=['POST'])
def read_household_code():
    """Resolve the latest Netflix temporary code on a deliberate admin action.

    The URL is never accepted from the browser. Instead, the server obtains the
    authorized Gmail email, extracts its Netflix Get Code link, then validates
    the HTTPS destination and all redirects before reading the response.
    """
    admin_required()
    secure_post()
    aid = request.form.get('account_id', '').strip()
    message_id = request.form.get('message_id', '').strip()
    if not MESSAGE_ID_RE.fullmatch(message_id):
        abort(400)
    account_row(aid)
    try:
        token = get_token(aid)
        mail = google_get(GMAIL_API + '/messages/' + message_id, token,
                          {'format': 'full'})
        payload = mail.get('payload', {})
        headers = {str(h.get('name','')).casefold():h.get('value','')
                   for h in payload.get('headers', [])}
        if message_kind(headers.get('subject', '')) != 'household':
            return jsonify({'code': None, 'reason': 'Not a Household email.'}),400
        sender = parseaddr(headers.get('from', ''))[1].lower()
        sender_domain = sender.rsplit('@', 1)[-1]
        if sender_domain != 'netflix.com' and not sender_domain.endswith('.netflix.com'):
            return jsonify({'code': None, 'reason': 'Sender was not recognized as Netflix.'}),400
        body = parse_mime_payload(payload)
        action = household_action(body['links'], 'household')
        if not action:
            return jsonify({'code':None, 'reason':'No Get Code link was found.'})
        code, reason = fetch_official_household_code(action['url'])
        result = jsonify({'code':code, 'reason':reason})
        result.headers['Cache-Control'] = 'private, no-store, max-age=0'
        result.headers['X-Content-Type-Options'] = 'nosniff'
        return result
    except (RuntimeError, requests.RequestException, InvalidToken, KeyError):
        # Never include authorization credentials or message-link tokens.
        return jsonify({'code':None, 'reason':'Unable to read the linked code page.'}),502


@bp.route('/admin/gmail/code-center/accounts', methods=['GET'])
def code_center_accounts():
    """Account choices for the existing Code Center, available to administrators only."""
    admin_required()
    try:
        rows = db('GET', 'gmail_accounts', params={
            'select': 'id,email,status', 'order': 'email.asc', 'limit': '100'
        })
        response = jsonify({'accounts': [
            {'id': row['id'], 'email': row['email'], 'status': row['status']}
            for row in rows
        ]})
        response.headers['Cache-Control'] = 'private, no-store'
        return response
    except (RuntimeError, requests.RequestException, KeyError):
        return jsonify({'error': 'Unable to load Gmail accounts.'}), 502


@bp.route('/admin/gmail/code-center/latest', methods=['POST'])
def code_center_latest():
    """Resolve a single fresh code inside the original Code Center (admin-only).

    Enforces an authorized Google session, session CSRF, a registered alias,
    a recognized Netflix sender, a matching language/type, and message freshness.
    No arbitrary email input alone can authorize mailbox access.
    """
    admin_required()
    secure_post()
    kind = request.form.get('kind', '').strip()
    aid = request.form.get('account_id', '').strip()
    recipient = request.form.get('alias', '').strip().lower()
    if kind not in ('signin', 'verification', 'household'):
        return jsonify({'error': 'Choose a valid code type.'}), 400
    if not EMAIL_RE.fullmatch(recipient) or len(recipient) > 254:
        return jsonify({'error': 'Enter a valid registered Gmail alias.'}), 400
    account = account_row(aid)
    if recipient != account['email'].lower():
        registered = db('GET', 'gmail_aliases', params={
            'account_id': 'eq.' + aid,
            'alias_email': 'eq.' + recipient,
            'select': 'id', 'limit': '1'
        })
        if not registered:
            return jsonify({'error': 'This alias is not registered under that Gmail.'}), 403

    # Minimum interval limits repeated access; applied per admin session.
    last = session.get('gmail_code_last_check', 0)
    now = time.time()
    if isinstance(last, (int, float)) and now - last < 3:
        return jsonify({'error': 'Wait a few seconds and try again.'}), 429
    session['gmail_code_last_check'] = now

    try:
        access_token = get_token(aid)
        results = google_get(GMAIL_API + '/messages', access_token, {
            'maxResults': 20,
            'q': 'to:' + recipient + ' from:info@account.netflix.com newer_than:1d',
        })
        # Gmail returns newest messages first; still compare internalDate
        # to avoid showing an expired code or a stale subject-language match.
        checked = 0
        for item in results.get('messages', [])[:20]:
            checked += 1
            message = google_get(GMAIL_API + '/messages/' + item['id'],
                                 access_token, {'format': 'full'})
            try:
                received_at = int(message.get('internalDate', '0')) / 1000
            except (ValueError, TypeError):
                continue
            if received_at > now + 60 or now - received_at > 15 * 60:
                continue
            header = {str(h.get('name', '')).lower(): h.get('value', '')
                      for h in message.get('payload', {}).get('headers', [])}
            sender = parseaddr(header.get('from', ''))[1].lower()
            if sender != 'info@account.netflix.com':
                continue
            if message_kind(header.get('subject', '')) != kind:
                continue
            body = parse_mime_payload(message.get('payload', {}))
            response_data = {
                'kind': kind, 'subject': header.get('subject', ''),
                'received_at': int(received_at),
                'message_id': item['id'],
                'account_id': aid,
            }
            if kind == 'household':
                action = household_action(body['links'], kind)
                if not action or not permitted_netflix_url(action.get('url', '')):
                    continue
                code, reason = fetch_official_household_code(action['url'])
                response_data.update({
                    'code': code,
                    'household_link': action['url'] if not code else None,
                    'notice': '' if code else reason,
                })
            else:
                code = find_email_code(kind, body.get('html_text') or body['text'])
                if not code:
                    continue
                response_data['code'] = code
            result = jsonify(response_data)
            result.headers['Cache-Control'] = 'private, no-store, max-age=0'
            return result
        return jsonify({'code': None,
            'notice': 'No recent matching code (within 15 minutes) was found for this alias.'})
    except (RuntimeError, requests.RequestException, InvalidToken, KeyError):
        return jsonify({'error': 'Unable to read this Gmail right now. Check its connection.'}), 502
