"""Read-only Gmail MIME text and safe Netflix email preview utilities.

This module never follows links embedded in an email. External actions are
initiated explicitly by the authorized administrator in their own browser.
"""
from __future__ import annotations

import base64
import html
import re
import unicodedata
from email.message import Message
from urllib.parse import urlsplit

from bs4 import BeautifulSoup, NavigableString

MAX_TEXT_BYTES = 300_000
MAX_LINKS = 60
SAFE_TAGS = {
    'p', 'div', 'span', 'b', 'strong', 'i', 'em', 'u', 'br', 'hr',
    'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'table', 'thead', 'tbody',
    'tfoot', 'tr', 'td', 'th', 'ul', 'ol', 'li', 'blockquote',
    'center', 'small', 'sup', 'sub', 'a', 'pre', 'code',
}
REMOVE_TAGS = {
    'script', 'style', 'iframe', 'object', 'embed', 'svg', 'math',
    'form', 'input', 'button', 'meta', 'base', 'link', 'noscript',
    'video', 'audio', 'source', 'picture', 'canvas', 'template',
}
URL_RE = re.compile(r'https?://[^\s<>\]"\']+', re.I)
MESSAGE_ID_RE = re.compile(r'^[A-Za-z0-9_-]{5,160}$')


def message_kind(subject: str) -> str:
    """Classify subjects in English, Malay, Indonesian and Chinese.

    The non-English Household strings are provisional matches, not claims that
    Netflix uses a particular translated subject in every locale.
    """
    subject = unicodedata.normalize('NFKC', subject or '').casefold()
    if any(term in subject for term in (
        'temporary access', 'temporary viewing', 'household',
        'kod akses sementara', 'kod sementara', 'akses sementara',
        'kode akses sementara', 'kode sementara',
        '临时访问', '临時存取', '临时代码', '臨時代碼',
        '暂时访问', '暫時存取', '临时观看', '暫時觀看',
    )):
        return 'household'
    if any(term in subject for term in (
        'sign-in code', 'sign in code', 'signin code', 'sign-in',
        'kod daftar masuk', 'kod log masuk', 'kod untuk daftar masuk',
        'kode masuk', 'kode login', 'kode untuk masuk',
        '登录代码', '登入代码', '登入代碼', '登录验证码',
        '登入驗證碼', '登录码', '登入碼',
    )):
        return 'signin'
    if any(term in subject for term in (
        'verification', 'verify with this code',
        'kod pengesahan', 'kod untuk pengesahan', 'pengesahan',
        'kode verifikasi', 'verifikasi',
        '验证码', '驗證碼', '验证代码', '驗證代碼', '验证', '驗證',
    )):
        return 'verification'
    return 'other'


def safe_url(candidate: str) -> str | None:
    candidate = html.unescape(candidate or '').strip()
    if len(candidate) > 4000 or any(ord(c) < 32 for c in candidate):
        return None
    try:
        parsed = urlsplit(candidate)
        if parsed.scheme.lower() not in ('https', 'http') or not parsed.hostname:
            return None
        if parsed.username or parsed.password:
            return None
    except ValueError:
        return None
    return candidate


def sanitize_email_html(value: str):
    """Remove active HTML, all attributes except safe links; return content+links.

    No images/styles are loaded: avoids tracking and executable content. The
    copy-link section preserves original safe href values for email buttons.
    """
    soup = BeautifulSoup(value[:MAX_TEXT_BYTES], 'html.parser')
    links = []
    # Capture the URLs before dismantling nested tags.
    for a in soup.find_all('a'):
        url = safe_url(a.get('href') or '')
        if url and len(links) < MAX_LINKS:
            label = a.get_text(' ', strip=True)[:140] or 'Open link'
            if not any(item['url'] == url for item in links):
                links.append({'label': label, 'url': url})
    for tag in list(soup.find_all(True)):
        if not getattr(tag, 'name', None):
            continue
        name = tag.name.casefold()
        if name in REMOVE_TAGS or name == 'img':
            if name == 'img' and tag.get('alt'):
                tag.replace_with(NavigableString(tag.get('alt')[:100]))
            else:
                tag.decompose()
        elif name not in SAFE_TAGS:
            tag.unwrap()
        else:
            if name == 'a':
                url = safe_url(tag.get('href') or '')
                tag.attrs = ({'href': url, 'target': '_blank',
                              'rel': 'noopener noreferrer'} if url else {})
            else:
                tag.attrs = {}
    body = soup.body or soup
    # Only tag whitelisting makes this HTML safe to assign to innerHTML.
    return str(body)[:MAX_TEXT_BYTES], links, body.get_text(' ', strip=True)


def _mime_text(part: dict) -> str:
    data = (part.get('body') or {}).get('data') or ''
    if not data:
        return ''
    if len(data) > (MAX_TEXT_BYTES * 4 // 3) + 16:
        return ''
    try:
        raw = base64.urlsafe_b64decode(data + '=' * (-len(data) % 4))
    except (ValueError, base64.binascii.Error):
        return ''
    if len(raw) > MAX_TEXT_BYTES:
        return ''
    headers = {str(h.get('name', '')).lower(): h.get('value', '') for h in part.get('headers', [])}
    content_type = headers.get('content-type', '')
    msg = Message()
    msg['content-type'] = content_type
    charset = msg.get_content_charset() or 'utf-8'
    try:
        return raw.decode(charset, errors='replace')
    except (LookupError, ValueError):
        return raw.decode('utf-8', errors='replace')


def parse_mime_payload(payload: dict):
    """Walk nested MIME parts and return plaintext, sanitized HTML, safe links."""
    plain_parts, html_parts = [], []

    def walk(part, depth=0):
        if depth > 12 or not isinstance(part, dict):
            return
        kind = (part.get('mimeType') or '').lower()
        if kind in ('text/plain', 'text/html'):
            content = _mime_text(part)
            if content:
                (plain_parts if kind == 'text/plain' else html_parts).append(content)
        for child in part.get('parts') or []:
            walk(child, depth + 1)

    walk(payload or {})
    plain = plain_parts[0][:MAX_TEXT_BYTES] if plain_parts else ''
    original_html = html_parts[0][:MAX_TEXT_BYTES] if html_parts else ''
    preview, links, from_html = sanitize_email_html(original_html) if original_html else ('', [], '')
    if not plain:
        plain = from_html[:MAX_TEXT_BYTES]
    for match in URL_RE.findall(plain):
        url = safe_url(match.rstrip('.,;)'))
        if url and len(links) < MAX_LINKS and not any(row['url'] == url for row in links):
            links.append({'label': 'Link from message', 'url': url})
    return {'text': plain, 'html': preview, 'links': links, 'html_text': from_html[:MAX_TEXT_BYTES]}


def find_email_code(kind: str, body_text: str) -> str | None:
    """Extract 4/6 digits from the actual MIME body, including localized text.

    Only codes located close to appropriate authentication wording are used.
    Household codes are NOT found in the email and are never guessed.
    """
    size = {'signin': 4, 'verification': 6}.get(kind)
    if not size:
        return None
    value = unicodedata.normalize('NFKC', body_text or '')[:MAX_TEXT_BYTES]
    # Explicitly support contiguous digits and single digits separated by
    # spaces/newlines (often produced by HTML span elements).
    compact = r'(?<!\d)\d{' + str(size) + r'}(?!\d)'
    spaced = r'(?<!\d)\d(?:[ \t\n\r\u00a0]{1,3}\d){' + str(size - 1) + r'}(?!\d)'
    regex = re.compile(r'(?:' + spaced + '|' + compact + r')')
    markers = {
        'signin': (
            'sign in', 'sign-in', 'signin', 'log in', 'login',
            'daftar masuk', 'kod masuk', 'kode masuk', 'masukkan kod',
            'masukkan kode', 'masukmu', '登录', '登入', '登录代码',
            '登入代码', '请输入代码', '输入此代码',
        ),
        'verification': (
            'verify', 'verification', 'confirm', 'code requested',
            'pengesahan', 'sahkan', 'verifikasi', 'verifikasikan',
            '验证', '驗證', '确认', '確認', '验证码', '驗證碼',
        ),
    }[kind]
    results = []
    text = value.casefold()
    for match in regex.finditer(value):
        code = re.sub(r'\D', '', match.group())
        if len(code) != size:
            continue
        # Prevent selecting the first 4 numbers of a spaced 6-digit code.
        if re.search(r'\d[ \t\n\r\u00a0]{0,3}$', value[max(0,match.start()-4):match.start()]):
            continue
        if re.match(r'[ \t\n\r\u00a0]{0,3}\d', value[match.end():match.end()+4]):
            continue
        prev = text[max(0, match.start()-200):match.start()]
        dists = [len(prev) - (pos + len(term))
                 for term in markers for pos in [prev.rfind(term)] if pos >= 0]
        if dists and min(dists) <= 140:
            results.append((min(dists), match.start(), code))
    return sorted(results)[0][2] if results else None


def household_action(links: list[dict], kind: str):
    if kind != 'household':
        return None
    get_code_labels = (
        'get code', 'get your code', 'temporary access',
        'dapatkan kod', 'dapat kod', 'kod akses sementara',
        'dapatkan kode', 'kode akses sementara',
        '获取代码', '取得代碼', '获取验证码', '獲取代碼',
        '获取临时代码', '獲取臨時代碼',
    )
    for item in links:
        label = unicodedata.normalize('NFKC', item.get('label') or '').casefold()
        if any(term in label for term in get_code_labels):
            return item
    return None


def copyable_message(subject, sender, recipient, date, text, links):
    parts = [f'Subject: {subject}', f'From: {sender}', f'To: {recipient}', f'Date: {date}', '', text]
    if links:
        parts.append('\nLinks in email:')
        parts.extend(f"{item['label']}: {item['url']}" for item in links)
    return '\n'.join(parts)[:400_000]
