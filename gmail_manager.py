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
    # Aliases are now loaded on demand, with server pagination. The dashboard
    # never downloads every Gmail's aliases just to display a collapsed list.
    return render_template('gmail_admin.html', accounts=accounts,
                           csrf_token=csrf(), error=error)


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
        # Prefer count=exact returns Content-Range: 0-49/123 or */0.
        range_text = response.headers.get('Content-Range', '')
        count_text = range_text.rsplit('/', 1)[-1] if '/' in range_text else ''
        total = int(count_text) if count_text.isdigit() else len(rows)
        result = jsonify({'aliases': rows, 'total': total, 'limit': limit, 'offset': offset})
        result.headers['Cache-Control'] = 'private, no-store'
        return result
    except (RuntimeError, requests.RequestException, ValueError) as exc:
        return jsonify({'error': str(exc)}), 502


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


@bp.route('/admin/gmail/reconnect/<account_id>',methods=['POST'])
def reconnect(account_id):
    admin_required(); secure_post()
    account_row(account_id)
    return do_oauth_start(account_id)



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


@bp.route('/admin/gmail/aliases', methods=['POST'])
def add_aliases():
    """Register random, unique five-digit Gmail plus aliases.

    An alias is a routing/address record, not a separately created Google inbox.
    Database uniqueness is enforced on alias_email. We retry collisions until
    the requested number of genuinely inserted addresses is reached.
    """
    admin_required(); secure_post()
    aid = request.form.get('account_id', '')
    account = account_row(aid)
    try:
        count = int(request.form.get('count', '0'))
    except ValueError:
        abort(400)
    if count < 1 or count > 200:
        abort(400)

    local, domain = account['email'].rsplit('@', 1)
    used_in_this_request = set()
    created = 0
    try:
        for attempt in range(12):
            needed = count - created
            if needed <= 0:
                break
            entries = []
            while len(entries) < needed:
                # 10000..99999: exactly 5 digits, without leading zeroes.
                number = secrets.randbelow(90000) + 10000
                alias = f'{local}+{number}@{domain}'.lower()
                if alias in used_in_this_request:
                    continue
                used_in_this_request.add(alias)
                entries.append({'account_id': aid, 'alias_email': alias})

            # Ignore existing aliases, return only actually inserted records.
            inserted = db('POST', 'gmail_aliases', params={'on_conflict': 'alias_email'},
                          payload=entries,
                          prefer='resolution=ignore-duplicates,return=representation,missing=default')
            created += len(inserted)

        if created != count:
            raise RuntimeError(
                f'Only {created} of {count} aliases could be generated. '
                'There may be too many existing aliases; please try a smaller batch.'
            )
    except (RuntimeError, requests.RequestException) as exc:
        return render_template('gmail_error.html', error=str(exc)), 400
    return redirect(url_for('gmail_manager.dashboard', generated=created, view=aid))


@bp.route('/admin/gmail/aliases/customer-access', methods=['POST'])
def issue_customer_access():
    """Issue or rotate a one-time, high-entropy alias access password.

    Only an authorized administrator may do this. Existing customer password
    field can then authorize a code lookup without a separate sign-in page.
    """
    admin_required()
    secure_post()
    target = request.form.get('alias', '').strip().lower()
    if len(target) > 254 or not EMAIL_RE.fullmatch(target):
        abort(400)
    try:
        rows = db('GET', 'gmail_aliases', params={
            'alias_email': 'eq.' + target, 'select': 'id,alias_email', 'limit': '1',
        })
        if not rows:
            return render_template('gmail_error.html',
                error='Register this alias in Gmail Management before issuing customer access.'), 400
        from gmail_customer_code import issue_access_key
        password, salt, verifier = issue_access_key()
        db('POST', 'gmail_alias_access', payload={
            'alias_id': rows[0]['id'], 'key_salt': salt, 'key_hash': verifier,
            'updated_at': datetime.now(timezone.utc).isoformat(),
        }, params={'on_conflict': 'alias_id'}, prefer='resolution=merge-duplicates')
        response = make_response(render_template('gmail_access_issued.html',
            alias=target, customer_password=password))
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Referrer-Policy'] = 'no-referrer'
        return response
    except (RuntimeError, requests.RequestException, KeyError):
        return render_template('gmail_error.html',
            error='Could not issue access. Confirm the new database migration was run.'), 503


@bp.route('/admin/gmail/aliases/customer-access/batch', methods=['POST'])
def batch_customer_access():
    """Issue/rotate passwords for the selected page and download them ONCE.

    No password is stored in plaintext, in a URL, or in a session cookie.
    """
    admin_required()
    secure_post()
    alias_ids = list(dict.fromkeys(request.form.getlist('alias_ids')))
    if not 1 <= len(alias_ids) <= 50 or any(
        not re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', value)
        for value in alias_ids
    ):
        abort(400)
    try:
        rows = db('GET', 'gmail_aliases', params={
            'id': 'in.(' + ','.join(alias_ids) + ')',
            'select': 'id,alias_email', 'limit': 50,
        })
        if len(rows) != len(alias_ids):
            abort(400)
        from gmail_customer_code import issue_access_key
        issued, inserts = [], []
        for record in rows:
            password, salt, verifier = issue_access_key()
            issued.append((record['alias_email'], password))
            inserts.append({'alias_id': record['id'], 'key_salt': salt,
                            'key_hash': verifier, 'updated_at': datetime.now(timezone.utc).isoformat()})
        db('POST', 'gmail_alias_access', params={'on_conflict': 'alias_id'},
           payload=inserts, prefer='resolution=merge-duplicates')
        stream = io.StringIO()
        writer = csv.writer(stream)
        writer.writerow(['Alias', 'Customer password (issued once)'])
        writer.writerows(issued)
        response = make_response('\ufeff' + stream.getvalue())
        response.headers['Content-Type'] = 'text/csv; charset=utf-8'
        response.headers['Content-Disposition'] = 'attachment; filename="gmail-customer-access.csv"'
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Referrer-Policy'] = 'no-referrer'
        return response
    except (RuntimeError, requests.RequestException, KeyError):
        return render_template('gmail_error.html',
            error='Could not issue customer passwords. Confirm the database migration was run.'), 503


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


@bp.route('/admin/gmail/search',methods=['GET'])
def search():
    admin_required()
    aid=request.args.get('account_id','')
    account=account_row(aid)
    address=request.args.get('alias','').lower().strip()
    if address and (not EMAIL_RE.fullmatch(address) or len(address)>254):
        abort(400)
    if address:
        existing=db('GET','gmail_aliases',params={'account_id':'eq.'+aid,'alias_email':'eq.'+address,'select':'id'})
        if not existing and address!=account['email']:
            abort(403)
    try:
        token=get_token(aid)
        # 'to:' matches a recipient for plus aliases; metadata only, not email bodies.
        query={'maxResults':25,'q':('to:'+address if address else 'newer_than:7d')}
        listing=google_get(GMAIL_API+'/messages',token,query)
        output=[]
        for item in listing.get('messages',[])[:25]:
            info=google_get(GMAIL_API+'/messages/'+item['id'],token,{'format':'metadata','metadataHeaders':['From','To','Subject','Date']})
            heads={h['name'].lower():h['value'] for h in info.get('payload',{}).get('headers',[])}
            output.append({'id':item['id'], 'kind':message_kind(heads.get('subject', '')),
                           'date':heads.get('date',''),'from':heads.get('from',''),
                           'to':heads.get('to',''),'subject':heads.get('subject','')})
        return jsonify({'messages':output, 'account':account['email']})
    except (RuntimeError,requests.RequestException,InvalidToken) as exc:
        return jsonify({'error':str(exc)}),502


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
