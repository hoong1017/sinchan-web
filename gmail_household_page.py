"""Read the official Netflix temporary viewing code page on an explicit admin action.

Never request a URL from a client or a general email redirect destination.
Read a Get Code URL obtained from a Gmail message, and accept only HTTPS to
netflix.com subdomains. Strict redirection and response limits avoid SSRF and
large content fetches. Not all official pages return readable server-side HTML:
when JS/cookies/sign-in are required, display the original button instead.
"""
from __future__ import annotations

import re
import unicodedata
from urllib.parse import urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

MAX_PAGE_BYTES = 256_000
MAX_REDIRECTS = 3


def permitted_netflix_url(url: str) -> bool:
    if not isinstance(url, str) or len(url) > 4000:
        return False
    try:
        parsed = urlsplit(url)
        domain = (parsed.hostname or '').rstrip('.').lower()
        return (parsed.scheme.lower() == 'https'
                and (domain == 'netflix.com' or domain.endswith('.netflix.com'))
                and parsed.port in (None, 443)
                and not parsed.username and not parsed.password
                and not any(ord(c) < 32 for c in url))
    except ValueError:
        return False


def extract_temporary_code(page_html: str) -> str | None:
    """Find a 4-digit access code displayed near a code/device prompt.

    This deliberately does not pick arbitrary 4 digits out of a webpage (years,
    IDs and tracking numbers are not access codes). Supports spaced digits.
    """
    soup = BeautifulSoup((page_html or '')[:MAX_PAGE_BYTES], 'html.parser')
    for bad in soup(['script','style','noscript','iframe','svg','template']):
        bad.decompose()
    text = unicodedata.normalize('NFKC', soup.get_text(' ', strip=True))
    text = re.sub(r'\s+', ' ', text).casefold()
    markers = (
        'use this code', 'enter this code', 'temporary access',
        'the requesting device', 'code to watch',
        'kod ini', 'kod akses sementara', 'gunakan kod', 'peranti anda',
        'kode ini', 'kode akses sementara', 'gunakan kode', 'perangkat',
        '使用此代码', '使用這個代碼', '临时访问', '臨時存取', '设备', '裝置',
        'código', '코드',
    )
    if not any(marker in text for marker in markers):
        return None
    # In localized HTML, code digits may be wrapped in separate <span>s.
    rx = re.compile(r'(?<!\d)(?:\d{4}|\d[ \u00a0]+\d[ \u00a0]+\d[ \u00a0]+\d)(?!\d)')
    matches = []
    for m in rx.finditer(text):
        value = re.sub(r'\D', '', m.group())
        prev = text[max(0, m.start()-180):m.start()]
        distances = [len(prev) - (at + len(marker))
                     for marker in markers for at in [prev.rfind(marker)] if at >= 0]
        if distances and min(distances) <= 110:
            # Prefer a code that appears immediately after a code prompt.
            matches.append((min(distances), m.start(), value))
    return sorted(matches)[0][2] if matches else None


def fetch_official_household_code(url: str) -> tuple[str | None, str]:
    """Returns code or a non-sensitive fallback reason; never follows off-site links."""
    if not permitted_netflix_url(url):
        return None, 'Only a verified Netflix link can be read automatically.'
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        if not permitted_netflix_url(current):
            return None, 'The email link redirected outside Netflix. Open it manually.'
        try:
            with requests.get(current, headers={'Accept': 'text/html',
                         'User-Agent': 'Mozilla/5.0 (compatible; SinchanEmailViewer/1.0)'},
                         timeout=(3, 9), allow_redirects=False, stream=True) as response:
                if response.status_code in (301, 302, 303, 307, 308):
                    location = response.headers.get('Location', '')
                    if not location:
                        return None, 'The Netflix link did not provide a destination.'
                    current = urljoin(current, location)
                    continue
                if response.status_code != 200:
                    return None, 'The Netflix page could not be read automatically.'
                media_type = response.headers.get('Content-Type', '').lower()
                if media_type and 'html' not in media_type:
                    return None, 'The Netflix page is not HTML.'
                chunks, count = [], 0
                for chunk in response.iter_content(chunk_size=8192):
                    count += len(chunk)
                    if count > MAX_PAGE_BYTES:
                        return None, 'The Netflix page is too large for automatic reading.'
                    chunks.append(chunk)
                encoding = response.encoding or 'utf-8'
                page = b''.join(chunks).decode(encoding, errors='replace')
                code = extract_temporary_code(page)
                return (code, 'Code found.' if code else
                        'Netflix requires opening the original page in a browser.')
        except (requests.RequestException, LookupError, ValueError):
            return None, 'The Netflix page could not be read automatically.'
    return None, 'Too many redirects to the Netflix code page.'
