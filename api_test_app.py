import hashlib
import hmac
import json
import os
import re
import secrets
import string
import time
import sqlite3
import code_cache
import household_api
from flask import Flask, render_template, request, session, abort
import requests

app = Flask(__name__, static_folder="public/static", static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 8192
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(os.getenv("VERCEL"))
#Derive a stable cookie signing key from the PRIVATE site password, not from provider credentials.
session_secret = (os.getenv("SINCHAN_SESSION_SECRET") or os.getenv("GMAIL_SESSION_SECRET")
                  or os.getenv("FOURK_APP_SECRET"))
if not session_secret:
    # Stable across Vercel function instances, using pre-existing private config.
    from_existing = (os.getenv("GOOGLE_CLIENT_SECRET"), os.getenv("SUPABASE_SERVICE_ROLE_KEY"))
    if all(from_existing):
        session_secret = "sinchan-session-derived-v2:" + ":".join(from_existing)
    else:
        # Only unconfigured local-development mode; Gmail login cannot work reliably.
        session_secret = secrets.token_urlsafe(32)
app.secret_key = hashlib.sha256(("sinchan-session-v1:" + session_secret).encode()).digest()

@app.route("/healthz")
def healthz():
    return {"status": "ok", "mode": "private"}

@app.route("/favicon.ico")
def favicon():
    return "", 204

def form_csrf_token():
    token = session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(24)
        session["csrf"] = token
    return token

URL = "https://yzm.4knaifei.cn/index/api"

# Verification: one click performs up to five backend checks.
# Each check uses a fresh timestamp, nonce and signature.
MAX_VERIFICATION_ATTEMPTS = 5
VERIFICATION_RETRY_DELAY_SECONDS = 1.0
VERIFICATION_CONNECT_TIMEOUT_SECONDS = 2
VERIFICATION_READ_TIMEOUT_SECONDS = 8

# Sign-In performs exactly two checks:
# second result has priority; first result is the fallback.
MAX_SIGNIN_ATTEMPTS = 2
SIGNIN_RETRY_DELAY_SECONDS = 5.1


class ProviderHTTPError(ValueError):
    def __init__(self, status_code):
        self.status_code = status_code
        super().__init__("Provider returned HTTP " + str(status_code))

def php_json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).replace("/", "\\/")

def signed_payload(cdk, api_type, platform, key, secret, timestamp=None, nonce=None):
    params = dict(apiType=api_type, ptType=platform, email=[cdk], appKey=key,
                  timestamp=int(time.time()) if timestamp is None else timestamp,
                  nonce=nonce or "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(10)))
    values = [php_json(v) if isinstance(v, list) else str(v)
              for _, v in sorted(params.items())]
    params["sign"] = hashlib.md5(("".join(values) + secret).encode("utf-8")).hexdigest()
    return params

def query_provider(payload, timeout=(5, 50)):
    with requests.post(URL, json=payload, timeout=timeout, allow_redirects=False, stream=True) as response:
        if response.status_code != 200:
            raise ProviderHTTPError(response.status_code)
        data = bytearray()
        for chunk in response.iter_content(65536):
            data.extend(chunk)
            if len(data) > 2 * 1024 * 1024:
                raise ValueError("Provider response exceeded the size limit.")
        return json.loads(data)

def field(mapping, name):
    """Accept capitalization differences, but reject conflicting duplicate fields."""
    if not isinstance(mapping, dict):
        return None
    values = [v for k, v in mapping.items() if str(k).casefold() == name.casefold()]
    if len(values) > 1 and any(v != values[0] for v in values[1:]):
        raise ValueError("Conflicting response fields")
    return values[0] if values else None

def numeric_status(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?[0-9]+", value.strip()):
        return int(value.strip())
    return None

def response_structure(value, depth=0):
    """Show schema only. Suppress arbitrary keys that might contain account data."""
    if depth >= 6:
        return type(value).__name__
    if isinstance(value, dict):
        known = {"code", "result", "list", "data", "status", "message", "msg",
                 "email", "email_time", "pt", "count", "total", "items", "rows"}
        return {
            (str(k) if str(k).lower() in known else "field_%d" % i):
            response_structure(v, depth + 1)
            for i, (k, v) in enumerate(list(value.items())[:20])
        }
    if isinstance(value, list):
        return {"type": "list", "sample_shapes": [response_structure(v, depth + 1) for v in value[:2]]}
    if isinstance(value, str):
        try:
            nested = json.loads(value)
            if isinstance(nested, (dict, list)):
                return {"type": "JSON string", "structure": response_structure(nested, depth + 1)}
        except (ValueError, TypeError):
            pass
    return type(value).__name__

def provider_error_message(data):
    if not isinstance(data, dict):
        return ""
    rows = field(field(data, "result"), "list")
    if isinstance(rows, dict):
        rows = list(rows.values())
    messages = []
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and numeric_status(field(row, "status")) != 1:
            message = field(row, "message") or field(row, "msg")
            if isinstance(message, str):
                messages.append(message[:1000])
    if not messages:
        message = field(data, "message") or field(data, "msg")
        if isinstance(message, str):
            messages.append(message[:1000])
    return " | ".join(messages[:3])

def redact_diagnostic(text, sensitive_values):
    for value in sorted((v for v in sensitive_values if v), key=len, reverse=True):
        text = text.replace(value, "[redacted]")
    text = re.sub(r"https?://[^\s]+", "[URL redacted]", text)
    text = re.sub(r"[^\s,;]+@[^\s,;]+", "[email redacted]", text)
    return text

def select_codes(data, kind):
    size = 4 if kind == "signin" else 6
    if not isinstance(data, dict):
        return None, "Unexpected API response. Expected a JSON object."
    status = numeric_status(field(data, "code"))
    if status is None:
        return None, "Unexpected API response. Missing or invalid code status field."
    if status != 0:
        return None, "Provider returned error code %s." % status
    envelope = field(data, "result")
    rows = field(envelope, "list")
    if isinstance(rows, dict):
        rows = list(rows.values())
    if not isinstance(rows, list):
        return None, "API reported success, but result.list has an unsupported format."
    if not rows:
        return None, "API query succeeded, but no account entries were returned."
    selected = []
    statuses = []
    unsupported_result = False
    for row in rows:
        if not isinstance(row, dict):
            continue
        status = numeric_status(field(row, "status"))
        statuses.append(status)
        if status != 1:
            continue
        value = field(row, "result")
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            unsupported_result = True
            continue
        text = str(value).strip()
        if re.fullmatch(r"[0-9]{%d}" % size, text):
            codes = {text}
        else:
            codes = set(re.findall(r"code\s*(?:is\s*)?[:：-]?\s*([0-9]{%d})(?![0-9])" % size, text, re.I))
        if len(codes) == 1:
            selected.append({"code": codes.pop(), "email_time": field(row, "email_time")})
    if selected:
        return selected, None
    if -1 in statuses:
        return None, "Provider account status -1: email does not exist or the CDK is incorrect."
    if 0 in statuses and 1 not in statuses:
        return None, "Provider account status 0: no data available. Send a new code and try again."
    if unsupported_result:
        return None, "Provider account status 1, but the code result field is missing or unsupported."
    if 1 not in statuses:
        return None, "Provider returned an unknown account status."
    return None, "API query succeeded, but no matching %s-digit code was returned." % size

def household_selection(data):
    if numeric_status(field(data, "code")) != 0:
        return None, "Provider could not retrieve the household link."
    rows = field(field(data, "result"), "list")
    if isinstance(rows, dict):
        rows = list(rows.values())
    if not isinstance(rows, list) or not rows:
        return None, household_api.NO_CODE
    successful = [r for r in rows if numeric_status(field(r, "status")) == 1]
    if not successful:
        return None, household_api.NO_CODE
    if len(successful) != 1:
        return None, "The provider returned multiple household entries. A single destination is required."
    code, error = household_api.household_resolve_link(field(successful[0], "result"))
    return ([{"code": code, "source": "household page"}], None) if code else (None, error)

def collect_and_cache_candidates(raw_data, email, password, platform):
    """Cache valid 4/6-digit messages for 15 minutes and return the newest message."""
    identity = json.dumps([platform, email.strip().lower(), password], separators=(",", ":"))
    account = hmac.new(
        os.environ["FOURK_APP_SECRET"].encode(),
        identity.encode(),
        hashlib.sha256
    ).hexdigest()

    candidates = []
    missing_time = False

    # The provider may return Sign-In and Verification messages together.
    # Cache both types, but compare their original email timestamps before
    # deciding which one is the latest message.
    for option in ("signin", "verification"):
        found, _ = select_codes(raw_data, option)
        for item in found or []:
            try:
                sent = code_cache.message_time(item.get("email_time"))
            except (ValueError, TypeError, OverflowError):
                missing_time = True
                continue

            # Keep the existing 15-minute cache policy.
            if code_cache.save(account, option, item["code"], sent):
                candidates.append({
                    "kind": option,
                    "code": item["code"],
                    "email_time": item.get("email_time"),
                    "sent": sent
                })

    if not candidates:
        return None, missing_time

    # If timestamps tie, prefer the 6-digit Verification result.
    newest = max(
        candidates,
        key=lambda item: (item["sent"], item["kind"] == "verification")
    )
    return newest, missing_time


def cached_selection(raw_data, kind, email, password, platform):
    """Preserve the 15-minute cache and never fall back to an old Verification code."""
    direct, original_error = select_codes(raw_data, kind)
    newest, missing_time = collect_and_cache_candidates(
        raw_data, email, password, platform
    )

    if kind == "verification":
        # If any candidate lacks a timestamp, its ordering cannot be proven;
        # do not risk presenting an older six-digit message as the newest one.
        if missing_time:
            return None, (
                "The API did not provide a valid email timestamp. "
                "A fresh Verification Code could not be confirmed."
            )

        if newest and newest["kind"] == "verification":
            return [{
                "code": newest["code"],
                "email_time": newest["email_time"]
            }], None

        if newest and newest["kind"] == "signin":
            return None, (
                "The newest message contains a 4-digit Sign-In Code. "
                "Waiting for a newer 6-digit Verification Code."
            )

        return None, original_error or (
            "No new 6-digit Verification Code is available yet."
        )

    # Keep the existing Sign-In behaviour and 15-minute cache.
    identity = json.dumps(
        [platform, email.strip().lower(), password],
        separators=(",", ":")
    )
    account = hmac.new(
        os.environ["FOURK_APP_SECRET"].encode(),
        identity.encode(),
        hashlib.sha256
    ).hexdigest()

    found = code_cache.get(account, kind)
    if found:
        if direct and any(item["code"] == found["code"] for item in direct):
            found["source"] = "API"
        return [found], None

    if missing_time:
        return None, (
            "No cached code is available. The API omitted a valid email time, "
            "so its code could not be cached safely."
        )
    if direct:
        return None, "Code expired. Please send a new one."
    return None, original_error or "No unexpired 4-digit code is stored."


def permanent_provider_error(raw_data):
    """Do not retry invalid-account, authorization or rate-limit responses."""
    if not isinstance(raw_data, dict):
        return False

    status = numeric_status(field(raw_data, "code"))
    if status in (401, 403, 429):
        return True

    rows = field(field(raw_data, "result"), "list")
    if isinstance(rows, dict):
        rows = list(rows.values())
    statuses = [
        numeric_status(field(row, "status"))
        for row in rows
        if isinstance(row, dict)
    ] if isinstance(rows, list) else []

    return bool(statuses) and all(item == -1 for item in statuses)


def lookup_verification_with_retry(email, password, platform):
    """
    One Verification button click:
    - up to MAX_VERIFICATION_ATTEMPTS fresh API requests;
    - VERIFICATION_RETRY_DELAY_SECONDS pause between attempts;
    - accept only the newest 6-digit message;
    - never show an older cached 6-digit result as a fresh result.
    """
    final_error = (
        "No new 6-digit Verification Code was available after %d checks."
        % MAX_VERIFICATION_ATTEMPTS
    )
    last_raw_data = None
    newest_seen = None

    for attempt in range(1, MAX_VERIFICATION_ATTEMPTS + 1):
        try:
            payload = signed_payload(
                email + "----" + password,
                1,
                platform,
                os.environ["FOURK_APP_KEY"],
                os.environ["FOURK_APP_SECRET"]
            )

            # Keep the complete retry sequence within the Vercel
            # function's 60-second execution budget.
            raw_data = query_provider(
                payload,
                timeout=(
                    VERIFICATION_CONNECT_TIMEOUT_SECONDS,
                    VERIFICATION_READ_TIMEOUT_SECONDS
                )
            )
            last_raw_data = raw_data

            if permanent_provider_error(raw_data):
                if numeric_status(field(raw_data, "code")) == 429:
                    return None, "The provider rate limit was reached. Please wait before trying again.", last_raw_data
                if numeric_status(field(raw_data, "code")) in (401, 403):
                    return None, "The provider rejected the request. Please check the API configuration.", last_raw_data
                return None, "The account was not accepted by the provider. Please check the submitted details.", last_raw_data

            newest, missing_time = collect_and_cache_candidates(
                raw_data, email, password, platform
            )

            if newest and not missing_time:
                if (
                    newest_seen is None
                    or newest["sent"] > newest_seen["sent"]
                    or (
                        newest["sent"] == newest_seen["sent"]
                        and newest["kind"] == "verification"
                        and newest_seen["kind"] != "verification"
                    )
                ):
                    newest_seen = newest

                if newest_seen["kind"] == "verification":
                    return [{
                        "code": newest_seen["code"],
                        "email_time": newest_seen["email_time"]
                    }], None, last_raw_data

                final_error = (
                    "The newest message is still a 4-digit Sign-In Code. "
                    "Waiting for a newer 6-digit Verification Code."
                )
            elif missing_time:
                final_error = (
                    "The API response did not contain a valid email timestamp. "
                    "A fresh 6-digit Verification Code could not be confirmed."
                )
            else:
                _, final_error = select_codes(raw_data, "verification")
                final_error = final_error or "No new 6-digit Verification Code is available yet."

        except ProviderHTTPError as exc:
            if exc.status_code == 429:
                return None, "The provider rate limit was reached. Please wait before trying again.", last_raw_data
            if exc.status_code in (400, 401, 403, 404):
                return None, "The provider rejected the request. Please check the API configuration.", last_raw_data
            final_error = "The API is temporarily unavailable."
        except requests.RequestException:
            final_error = "The API connection timed out. Checking again."
        except sqlite3.Error:
            return None, "The 15-minute code cache is unavailable. Please try again later.", last_raw_data
        except (ValueError, TypeError, AttributeError):
            final_error = "The API returned an unexpected response."

        if attempt < MAX_VERIFICATION_ATTEMPTS:
            time.sleep(VERIFICATION_RETRY_DELAY_SECONDS)

    return None, final_error, last_raw_data



def lookup_signin_with_retry(email, password, platform):
    """
    Sign-In:
    - 第一次查询后保存有效的 4 位结果
    - 等待 5.1 秒
    - 第二次有有效结果：优先使用第二次
    - 第二次没有有效结果：回退第一次
    - 两次都没有：才返回错误
    """
    timeout = (
        VERIFICATION_CONNECT_TIMEOUT_SECONDS,
        VERIFICATION_READ_TIMEOUT_SECONDS
    )

    first_result = None
    first_raw_data = None
    second_raw_data = None

    def make_payload():
        return signed_payload(
            email + "----" + password,
            1,
            platform,
            os.environ["FOURK_APP_KEY"],
            os.environ["FOURK_APP_SECRET"]
        )

    def permanent_error(raw_data):
        if not permanent_provider_error(raw_data):
            return None

        status = numeric_status(field(raw_data, "code"))

        if status == 429:
            return "The provider rate limit was reached. Please wait before trying again."

        if status in (401, 403):
            return "The provider rejected the request. Please check the API configuration."

        return "The account was not accepted by the provider. Please check the submitted details."

    # =========================================================
    # CHECK 1
    # =========================================================
    try:
        first_raw_data = query_provider(
            make_payload(),
            timeout=timeout
        )

        first_error = permanent_error(first_raw_data)

        if first_error:
            return None, first_error, first_raw_data

        # 先确认第一次真的有 4 位 Sign-In Code
        first_result, first_cache_error = cached_selection(
            first_raw_data,
            "signin",
            email,
            password,
            platform
        )

        if first_cache_error:
            first_result = None

    except ProviderHTTPError as exc:
        if exc.status_code in (400, 401, 403, 404, 429):
            if exc.status_code == 429:
                message = "The provider rate limit was reached. Please wait before trying again."
            else:
                message = "The provider rejected the request. Please check the API configuration."

            return None, message, None

        # 第一次临时失败，继续第二次
        first_result = None

    except requests.RequestException:
        # 第一次网络失败，继续第二次
        first_result = None

    except (ValueError, TypeError, AttributeError):
        # 第一次格式异常，继续第二次
        first_result = None

    # =========================================================
    # WAIT 5.1 SECONDS
    # =========================================================
    time.sleep(SIGNIN_RETRY_DELAY_SECONDS)

    # =========================================================
    # CHECK 2
    # =========================================================
    try:
        second_raw_data = query_provider(
            make_payload(),
            timeout=timeout
        )

        second_error = permanent_error(second_raw_data)

        # 第二次出现错误：
        # 有第一次结果 -> 回退第一次
        # 没有第一次结果 -> 返回第二次错误
        if second_error:
            if first_result:
                return first_result, None, first_raw_data

            return None, second_error, second_raw_data

        # 第二次先检查是否真的有 4 位 Sign-In Code
        second_result, second_cache_error = cached_selection(
        second_raw_data,
        "signin",
        email,
        password,
        platform
        )

        if second_result and not second_cache_error:
            return second_result, None, second_raw_data

        # =====================================================
        # SECOND CHECK 没有有效结果
        # -> FALLBACK TO FIRST
        # =====================================================
        if first_result:
            return first_result, None, first_raw_data

        # 两次都没有
        return (
            None,
            second_cache_error or "No valid 4-digit Sign-In Code was available.",
            second_raw_data
        )

    except ProviderHTTPError as exc:
        # 第二次请求失败，但第一次有结果 -> 用第一次
        if first_result:
            return first_result, None, first_raw_data

        if exc.status_code == 429:
            message = "The provider rate limit was reached. Please wait before trying again."
        elif exc.status_code in (400, 401, 403, 404):
            message = "The provider rejected the request. Please check the API configuration."
        else:
            message = "The API is temporarily unavailable."

        return None, message, second_raw_data

    except requests.RequestException:
        # 第二次超时，但第一次有结果 -> 用第一次
        if first_result:
            return first_result, None, first_raw_data

        return None, "The second Sign-In check timed out. Please try again.", second_raw_data

    except sqlite3.Error:
        if first_result:
            return first_result, None, first_raw_data

        return None, "The 15-minute code cache is unavailable. Please try again later.", second_raw_data

    except (ValueError, TypeError, AttributeError):
        if first_result:
            return first_result, None, first_raw_data

        return None, "The second API response was unexpected.", second_raw_data


@app.after_request
def private_response(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    # Only the two public video tutorial pages may load YouTube assets.
    # Keep the original restrictive policy for the account/code pages.

    if request.endpoint == "tutorial" and (request.view_args or {}).get("kind") in ("signin", "verification", "s", "v"):

        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] += "; img-src 'self' https://i.ytimg.com; frame-src https://www.youtube-nocookie.com https://www.youtube.com"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response

@app.route("/get-code", methods=["GET", "POST"])
@app.route("/api-test", methods=["GET", "POST"])
def test_page():
    legacy_configured = all(os.getenv(k) for k in ("FOURK_APP_KEY", "FOURK_APP_SECRET"))
    gmail_configured = all(os.getenv(k) for k in ("SUPABASE_URL", "SUPABASE_SERVICE_ROLE_KEY",
                                                   "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"))
    configured = bool(legacy_configured or gmail_configured)
    error = result = elapsed = None
    kind = request.form.get("api_type", request.args.get("type", "verification"))
    if kind not in ("signin", "verification", "2"):
        kind = "verification"
    token = form_csrf_token()
    if request.method == "POST":
        posted_token = request.form.get("csrf_token", "")
        if not posted_token or not hmac.compare_digest(posted_token, token):
            abort(403)
        # Small signed-session cooldown is abuse friction; Vercel WAF should enforce distributed limits.
        now = time.time()
        last = session.get("last_lookup", 0)
        if isinstance(last, (int, float)) and now - last < 5:
            error = "Please wait a few seconds before trying again."
        else:
            session["last_lookup"] = now
        if error:
            pass
        elif not configured:
            error = "Service is not configured. Please contact support."
        else:
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
            kind = request.form.get("api_type", "")
            platform = "netflix"
            if kind not in ("signin", "verification", "2") or platform != "netflix" or "@" not in email or not password:
                error = "Enter an account and choose a supported lookup."
            elif len(email) > 254 or len(password) > 1024 or any(c in email + password for c in "\r\n"):
                error = "Invalid account input."
            else:
                # One existing form, one existing result area. For a registered
                # Gmail alias, verify its issued customer password first.
                # Unknown addresses retain the unchanged legacy lookup.
                from gmail_customer_code import resolve_for_customer
                handled, customer_code, customer_error = resolve_for_customer(
                    email, password, kind
                )
                if handled:
                    if customer_code:
                        result = json.dumps([{"code": customer_code}])
                    else:
                        error = customer_error or "No matching recent code was found."
                elif not legacy_configured:
                    error = "This account's code service is not configured. Please contact support."
                else:
                    started = time.monotonic()
                    try:
                        if kind == "verification":
                            data, error, raw_data = lookup_verification_with_retry(
                                email, password, platform
                            )
                            if error and raw_data:
                                message = provider_error_message(raw_data)
                                if message:
                                    message = redact_diagnostic(message, [
                                        os.environ["FOURK_APP_SECRET"], os.environ["FOURK_APP_KEY"],
                                        email, password
                                    ])
                                    error += " Provider message: " + message
                                data = {"response_structure": response_structure(raw_data)}
                        elif kind == "signin":
                            # Sign-In now performs real backend retries; no display-only delay.
                            data, error, raw_data = lookup_signin_with_retry(
                                email, password, platform
                            )
                            if error and raw_data:
                                message = provider_error_message(raw_data)
                                if message:
                                    message = redact_diagnostic(message, [
                                        os.environ["FOURK_APP_SECRET"], os.environ["FOURK_APP_KEY"],
                                        email, password
                                    ])
                                    error += " Provider message: " + message
                                data = {"response_structure": response_structure(raw_data)}
                        else:
                            payload = signed_payload(
                                email + "----" + password,
                                2,
                                platform,
                                os.environ["FOURK_APP_KEY"],
                                os.environ["FOURK_APP_SECRET"]
                            )
                            data = query_provider(payload)
                            data, error = household_selection(data)

                        result = json.dumps(data, ensure_ascii=False, indent=2) if data is not None else ""
                        for value in (os.environ["FOURK_APP_SECRET"], os.environ["FOURK_APP_KEY"],
                                      email + "----" + password, password):
                            result = result.replace(value, "[redacted]")
                    except sqlite3.Error:
                        error = "The code cache is unavailable. Please try again later."
                    except requests.RequestException:
                        error = "API connection failed or timed out."
                    except ProviderHTTPError as exc:
                        error = (
                            "The provider rate limit was reached. Please wait before trying again."
                            if exc.status_code == 429 else
                            "The provider rejected the request or is temporarily unavailable."
                        )
                    except (ValueError, TypeError, AttributeError):
                        error = "The API returned an unexpected response."
                    elapsed = round(time.monotonic() - started, 2)
    codes = []
    if result and not error:
        try:
            parsed = json.loads(result)
            if isinstance(parsed, list):
                codes = [entry["code"] for entry in parsed if isinstance(entry, dict) and re.fullmatch(r"[0-9]{4}|[0-9]{6}", str(entry.get("code", "")))]
        except (ValueError, TypeError):
            pass
    notice = None
    if kind == "verification" and error and (
        "no new 6-digit verification code" in error.lower()
        or "newest message is still a 4-digit" in error.lower()
        or "no data available" in error.lower()
        or "no matching 6-digit code" in error.lower()
    ):
        notice = "No new 6-digit verification code is available yet. Please try again shortly."
        error = None
    elif kind == "signin" and error and (
        "no fresh 4-digit sign-in code" in error.lower()
        or "waiting for a newer 4-digit sign-in code" in error.lower()
        or "waiting for a 4-digit sign-in code" in error.lower()
    ):
        notice = "No fresh 4-digit Sign-In Code is available yet. Please try again shortly."
        error = None
    return render_template("code_center.html", configured=configured, error=error, notice=notice, codes=codes,
                           kind=kind, email=request.form.get("email", ""), csrf_token=token)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5056")), debug=False)

