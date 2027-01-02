"""Read-only Gmail MIME text and safe Netflix email preview utilities.

This module never follows links embedded in an email. External actions are
initiated explicitly by the authorized administrator in their own browser.
"""
from __future__ import annotations

import base64
import html
import re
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
    subject = (subject or '').casefold()
    if 'temporary access' in subject or 'household' in subject:
        return 'household'
    if 'sign-in code' in subject or 'sign in code' in subject or 'signin code' in subject:
        return 'signin'
    if 'verification' in subject or 'verify with this code' in subject:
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
    """Conservative best effort: only parse a code present in the email itself.

    Temporary-access/household codes often exist only at an external URL and
    are never inferred or requested automatically.
    """
    size = {'signin': 4, 'verification': 6}.get(kind)
    if not size:
        return None
    regex = re.compile(r'(?<![\d])((?:\d[ \t\u00a0\n\r]{0,2}){' + str(size) + r'})(?!\d)')
    candidates = []
    for match in regex.finditer(body_text[:MAX_TEXT_BYTES]):
        # Exclude a 4-digit substring of a spaced 6-digit token, and vice versa.
        if re.search(r'\d[ \t\u00a0\n\r]{0,2}$', body_text[max(0, match.start()-3):match.start()]):
            continue
        if re.match(r'[ \t\u00a0\n\r]{0,2}\d', body_text[match.end():match.end()+3]):
            continue
        code = re.sub(r'\D', '', match.group(1))
        if len(code) != size:
            continue
        context = body_text[max(0, match.start() - 180):match.start()].lower()
        distance = min((len(context) - m.end() for m in re.finditer(r'\b(?:code|verify|sign.in)\b', context)), default=999)
        if distance < 100:
            candidates.append((distance, match.start(), code))
    if not candidates:
        return None
    candidates.sort()
    return candidates[0][2]


def household_action(links: list[dict], kind: str):
    if kind != 'household':
        return None
    for item in links:
        label = item['label'].lower()
        if 'get code' in label or 'get your code' in label or 'temporary access' in label:
            return item
    return None


def copyable_message(subject, sender, recipient, date, text, links):
    parts = [f'Subject: {subject}', f'From: {sender}', f'To: {recipient}', f'Date: {date}', '', text]
    if links:
        parts.append('\nLinks in email:')
        parts.extend(f"{item['label']}: {item['url']}" for item in links)
    return '\n'.join(parts)[:400_000]
