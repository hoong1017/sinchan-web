"""Gmail management for Sinchan: private OAuth, alias and mailbox metadata."""
import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from datetime import datetime, timezone
from urllib.parse import urlencode, urlsplit

import requests
from cryptography.fernet import Fernet, InvalidToken
from flask import Blueprint, abort, current_app, jsonify, redirect, render_template, request, session, url_for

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
    """Protect form writes with session CSRF and the publicly registered origin.

    Vercel invokes Flask behind an internal proxy, so request.host and
    X-Forwarded-Host are not reliable indicators of the public site hostname.
    The configured Google OAuth redirect URI identifies our canonical site.
    """
    provided = request.form.get('csrf_token', '') or request.headers.get('X-CSRF-Token', '')
    expected = csrf()
    if not provided or not hmac.compare_digest(provided, expected):
        current_app.logger.warning('Gmail form denied: session CSRF mismatch (%s)', request.endpoint)
        abort(403)

    origin = request.headers.get('Origin', '').strip()
    if origin:
        public_url = urlsplit(config('GOOGLE_REDIRECT_URI'))
        supplied = urlsplit(origin)
        # The public site is configured already for Google OAuth; never trust
        # the proxy's internal 127.0.0.1 Host as the only permitted Origin.
        allowed = (public_url.scheme.lower(), public_url.netloc.lower())
        current = (supplied.scheme.lower(), supplied.netloc.lower())
        if not public_url.hostname or current != allowed:
            current_app.logger.warning('Gmail form denied: origin mismatch (%s)', request.endpoint)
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
        'prompt':('select_account' if purpose == 'admin' else 'consent'), 'state':state, 'code_challenge':challenge,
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
    aliases = []
    try:
        accounts = db('GET','gmail_accounts',params={'select':'id,email,status,created_at','order':'created_at.desc','limit':'100'})
        aliases = db('GET','gmail_aliases',params={'select':'id,account_id,alias_email,label,created_at','order':'created_at.desc','limit':'1000'})
    except (RuntimeError,requests.RequestException) as exc:
        error = str(exc)
    return render_template('gmail_admin.html', accounts=accounts,aliases=aliases,
                           csrf_token=csrf(),error=error)


@bp.route('/admin/gmail/connect',methods=['POST'])
def connect():
    admin_required(); secure_post()
    return do_oauth_start()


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


@bp.route('/admin/gmail/aliases',methods=['POST'])
def add_aliases():
    admin_required(); secure_post()
    aid=request.form.get('account_id','')
    account=account_row(aid)
    try:
        count=int(request.form.get('count','0'))
        start=int(request.form.get('start','1'))
    except ValueError:
        abort(400)
    if count < 1 or count > 200 or start < 0 or start > 999999 or start+count > 1000000:
        abort(400)
    prefix=request.form.get('prefix','')
    if prefix and (not re.fullmatch(r'[A-Za-z0-9_-]{1,24}',prefix)):
        abort(400)
    local,domain=account['email'].rsplit('@',1)
    entries=[{'account_id':aid,'alias_email':f'{local}+{prefix}{i:03d}@{domain}'.lower()}
             for i in range(start,start+count)]
    try:
        db('POST','gmail_aliases',payload=entries,prefer='resolution=ignore-duplicates')
    except (RuntimeError,requests.RequestException) as exc:
        return render_template('gmail_error.html',error=str(exc)),400
    return redirect(url_for('gmail_manager.dashboard'))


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
            output.append({'date':heads.get('date',''),'from':heads.get('from',''),
                           'to':heads.get('to',''),'subject':heads.get('subject','')})
        return jsonify({'messages':output, 'account':account['email']})
    except (RuntimeError,requests.RequestException,InvalidToken) as exc:
        return jsonify({'error':str(exc)}),502
