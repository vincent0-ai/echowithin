import os
import io
import zlib
import base64
import hashlib
import datetime
import difflib
import re
import hmac
import time as _time
import secrets as _secrets
import threading
import socket
import ipaddress
from functools import wraps
from urllib.parse import urlparse, urljoin, quote

from flask import request, flash, redirect, url_for, has_request_context, session
from flask_login import current_user
from bson.objectid import ObjectId
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from ratelimit import RateLimitException
from config import BYPASS_RATE_LIMIT, _NOTES_KDF_ITERATIONS, _NOTES_V1_SALT, LEGACY_KEY_FALLBACK
from key_management import (
    get_master_key_material, transit_enabled, transit_encrypt, transit_decrypt,
    is_vault_healthy, mark_vault_down, mark_vault_up, check_vault_health,
)
import database
import logging
from cachetools import TTLCache

_logger = logging.getLogger('security')
_APP = None

def _log_info(msg, *args, **kwargs):
    if _APP is not None and getattr(_APP, 'logger', None):
        _APP.logger.info(msg, *args, **kwargs)
    else:
        _logger.info(msg, *args, **kwargs)

def _log_error(msg, *args, **kwargs):
    if _APP is not None and getattr(_APP, 'logger', None):
        _APP.logger.error(msg, *args, **kwargs)
    else:
        _logger.error(msg, *args, **kwargs)

# App Lock PIN: unlock is scoped to the session and expires after 5 minutes.
APP_LOCK_UNLOCK_SECONDS = 300


def app_lock_remaining_seconds(max_age_seconds=APP_LOCK_UNLOCK_SECONDS):
    """Seconds left on the session's App Lock unlock, or 0 when locked."""
    ts = session.get('app_lock_unlocked_at')
    if not isinstance(ts, datetime.datetime):
        return 0
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=datetime.timezone.utc)
    elapsed = (datetime.datetime.now(datetime.timezone.utc) - ts).total_seconds()
    remaining = max_age_seconds - elapsed
    if remaining <= 0:
        session.pop('app_lock_unlocked_at', None)
        return 0
    return int(remaining)


def app_lock_is_unlocked(max_age_seconds=APP_LOCK_UNLOCK_SECONDS):
    """True while the current session holds a valid App Lock unlock."""
    return app_lock_remaining_seconds(max_age_seconds) > 0

# Per-IP in-memory rate-limit fallback store: key -> (window_start, count)
_RATE_LIMIT_LOCK = threading.Lock()
_RATE_LIMIT_MEMORY = {}

def _get_app():
    global _APP
    if _APP is None:
        import main
        _APP = main.app
    return _APP

_notes_fernet = None


class KeyUnavailableError(RuntimeError):
    """A data key exists but could not be unwrapped (e.g. Vault Transit unreachable).

    Distinct from "no key configured". Encrypt paths must let this propagate so we
    never silently downgrade to a SECRET_KEY-derived key; decrypt paths catch it and
    fall back to legacy keys, because reads cannot downgrade anything.
    """


def is_safe_url(target):
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return test_url.scheme in ('http', 'https') and \
           ref_url.netloc == test_url.netloc


def is_same_origin_request():
    """Validate mutating API calls come from this same origin.

    This protects CSRF-exempt JSON endpoints used by service workers.
    """
    origin = request.headers.get('Origin', '').strip()
    referer = request.headers.get('Referer', '').strip()
    host = request.host

    if origin:
        origin_host = urlparse(origin).netloc
        if origin_host and origin_host != host:
            return False

    if referer:
        referer_host = urlparse(referer).netloc
        if referer_host and referer_host != host:
            return False

    return True


def parse_iso_utc(value):
    """Parse an ISO datetime string into an aware UTC datetime."""
    if not value or not isinstance(value, str):
        return None
    try:
        normalized = value.replace('Z', '+00:00')
        dt = datetime.datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except Exception:
        return None


def mask_email(email: str) -> str:
    """Mask email address for privacy-safe logging and display (e.g. j***e@example.com)."""
    if not email or not isinstance(email, str) or '@' not in email:
        return '***'
    parts = email.split('@', 1)
    name, domain = parts[0], parts[1]
    if len(name) <= 2:
        masked_name = (name[0] + '***') if name else '***'
    else:
        masked_name = name[0] + '***' + name[-1]
    return f"{masked_name}@{domain}"


def normalize_email(email: str) -> str:
    """Canonicalize an email address for storage and lookup (trim + lowercase)."""
    if not isinstance(email, str):
        return ''
    return email.strip().lower()


def email_match_filter(email: str) -> dict:
    """Case-insensitive exact-match MongoDB filter for an email field.

    Legacy records may be stored with inconsistent casing or stray whitespace,
    which previously caused account deletion and unsubscribe to silently miss
    newsletter rows. This matches them regardless of case/outer whitespace.
    """
    normalized = normalize_email(email)
    return {'email': {'$regex': f'^\\s*{re.escape(normalized)}\\s*$', '$options': 'i'}}


def email_suppression_hash(email: str) -> str:
    """Salted HMAC-SHA256 key used to record an email opt-out.

    Stored in place of the raw address so deleted/unsubscribed emails leave no
    recoverable trace, while still blocking any future send to that address.
    """
    normalized = normalize_email(email)
    if not normalized:
        return ''
    return hmac.new(_secret_bytes(), normalized.encode('utf-8'), hashlib.sha256).hexdigest()


def build_unified_diff_text(original_text, updated_text, context=3, max_lines=500):
    """Build a compact unified diff string for previewing note changes."""
    old_lines = (original_text or '').splitlines()
    new_lines = (updated_text or '').splitlines()
    diff_lines = list(difflib.unified_diff(old_lines, new_lines, fromfile='current', tofile='incoming', lineterm='', n=context))
    if len(diff_lines) > max_lines:
        diff_lines = diff_lines[:max_lines] + ['... (diff truncated)']
    return '\n'.join(diff_lines)


def build_merge_preview_text(current_text, incoming_text):
    """Provide a starter merge text with conflict markers when two edits diverge."""
    current_text = current_text or ''
    incoming_text = incoming_text or ''
    if current_text == incoming_text:
        return current_text
    return (
        '<<<<<<< CURRENT\n'
        f'{current_text}\n'
        '=======\n'
        f'{incoming_text}\n'
        '>>>>>>> INCOMING'
    )


def get_active_achievements(user_id):
    """Returns a list of achievement keys for the given user_id based on latest winners."""
    user_id_str = str(user_id)
    cached_winners = database.weekly_winners_cache.get('latest')

    if cached_winners is None:
        latest = database.weekly_winners_conf.find_one(sort=[('week_end', -1)])
        if latest:
            cached_winners = latest.get('winners', {})
            database.weekly_winners_cache['latest'] = cached_winners
        else:
            cached_winners = {}
            database.weekly_winners_cache['latest'] = {}

    achievements = []
    if cached_winners:
        if cached_winners.get('most_active') and str(cached_winners['most_active']['_id']) == user_id_str:
            achievements.append('most_active')
        if cached_winners.get('most_engager') and str(cached_winners['most_engager']['_id']) == user_id_str:
            achievements.append('most_engager')
        if cached_winners.get('top_contributor') and str(cached_winners['top_contributor']['_id']) == user_id_str:
            achievements.append('top_contributor')
        if cached_winners.get('top_writer') and str(cached_winners['top_writer']['_id']) == user_id_str:
            achievements.append('top_writer')
        if cached_winners.get('top_noter') and str(cached_winners['top_noter']['_id']) == user_id_str:
            achievements.append('top_noter')
        if cached_winners.get('top_sharer') and str(cached_winners['top_sharer']['_id']) == user_id_str:
            achievements.append('top_sharer')
        if cached_winners.get('top_reader') and str(cached_winners['top_reader']['_id']) == user_id_str:
            achievements.append('top_reader')

    return achievements


_VERIFIED_CRAWLER_CACHE = TTLCache(maxsize=1024, ttl=86400)
_CRAWLER_DOMAINS = (
    '.googlebot.com',
    '.google.com',
    '.search.msn.com',
    '.bing.com',
    '.yandex.com',
    '.yandex.net',
    '.yandex.ru',
)


def is_verified_search_crawler(ip=None):
    """Detect and verify search engine crawlers via Forward-Confirmed Reverse DNS (FCrDNS).

    SECURITY: Header spoofing ('User-Agent: Googlebot') is prevented by executing
    Google and Bing's official FCrDNS protocol:
    1. Check if User-Agent claims to be a recognized search engine crawler.
    2. Check 24-hour cache for the client IP to avoid repeated DNS queries.
    3. Perform reverse DNS lookup (PTR) on the client IP.
    4. Verify hostname ends with an authoritative crawler domain (.googlebot.com, etc.).
    5. Perform forward DNS lookup on that hostname to verify it maps back to the client IP.
    6. If any step fails, verification returns False and the client is treated as untrusted.
    """
    if not has_request_context():
        return False
    try:
        ua = (request.headers.get('User-Agent') or '').lower()
        crawler_tokens = ('googlebot', 'google-inspectiontool', 'bingbot', 'slurp', 'duckduckbot', 'baiduspider', 'yandexbot')
        if not any(token in ua for token in crawler_tokens):
            return False

        if not ip:
            ip = _bf_get_client_ip()

        if not ip or ip in ('127.0.0.1', 'localhost', '::1'):
            return False

        cached = _VERIFIED_CRAWLER_CACHE.get(ip)
        if cached is not None:
            return cached

        if database.redis_cache is not None:
            try:
                r_cached = database.redis_cache.get(f"vbot:{ip}")
                if isinstance(r_cached, (bytes, str)):
                    val = (r_cached in (b'1', '1'))
                    _VERIFIED_CRAWLER_CACHE[ip] = val
                    return val
            except Exception:
                pass

        verified = False
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            host_lower = host.lower()
            if any(host_lower.endswith(domain) for domain in _CRAWLER_DOMAINS):
                resolved_ip = socket.gethostbyname(host)
                if resolved_ip == ip:
                    verified = True
        except (socket.herror, socket.gaierror, socket.timeout, Exception):
            verified = False

        _VERIFIED_CRAWLER_CACHE[ip] = verified
        if database.redis_cache is not None:
            try:
                database.redis_cache.setex(f"vbot:{ip}", 86400, '1' if verified else '0')
            except Exception:
                pass

        return verified
    except Exception:
        return False


def limits(calls, period, methods=None):
    """Conditional rate limiter that respects BYPASS_RATE_LIMIT for testing.

    SECURITY: rate limiting is enforced PER-CLIENT-IP using a fixed-window
    Redis counter (with an in-memory fallback). This replaces the previous
    implementation that used the `ratelimit` package's single shared counter
    per function, which meant one client exhausting the budget caused 429s
    for every user on the platform (cross-user DoS).

    - If `methods` is specified (e.g. methods=('POST',)), only requests with matching
      HTTP methods are counted against the rate limit.
    - Verified search engine crawlers (Googlebot, Bingbot confirmed via FCrDNS)
      performing GET requests are exempt from rate limiting to prevent 429 indexing errors.
      Mutating requests (POST) are NEVER exempt under any circumstances.
    """
    if BYPASS_RATE_LIMIT:
        def noop_decorator(func):
            return func
        return noop_decorator

    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            ip = _bf_get_client_ip()

            if has_request_context():
                if methods is not None and request.method not in methods:
                    return func(*args, **kwargs)
                if request.method == 'GET' and is_verified_search_crawler(ip):
                    return func(*args, **kwargs)

            key = "rl:%s.%s:%s" % (func.__module__, func.__name__, ip)
            window = int(_time.time() // period)
            try:
                if database.redis_cache is not None:
                    rkey = "%s:%d" % (key, window)
                    pipe = database.redis_cache.pipeline()
                    pipe.incr(rkey)
                    pipe.expire(rkey, period + 1)
                    count = pipe.execute()[0]
                    if count > calls:
                        period_remaining = period - (_time.time() % period)
                        raise RateLimitException('too many calls', period_remaining)
                    return func(*args, **kwargs)
            except RateLimitException:
                raise
            except Exception:
                # Redis unavailable -> fall back to in-memory counting below.
                pass
            # In-memory fallback (per-process). Sliding window per client IP.
            with _RATE_LIMIT_LOCK:
                now = _time.time()
                window_start = now - now % period
                entry = _RATE_LIMIT_MEMORY.get(key)
                if entry is None or entry[0] != window_start:
                    _RATE_LIMIT_MEMORY[key] = (window_start, 1)
                    entry = _RATE_LIMIT_MEMORY[key]
                else:
                    entry = (window_start, entry[1] + 1)
                    _RATE_LIMIT_MEMORY[key] = entry
                if entry[1] > calls:
                    period_remaining = period - (now % period)
                    raise RateLimitException('too many calls', period_remaining)
            return func(*args, **kwargs)
        return wrapper
    return decorator


# ---------------------------------------------------------------------------
# Brute-force graduated protection — account+IP scoped, Redis-backed
# ---------------------------------------------------------------------------
# Implements the plan from IMPLEMENTATION_PLAN.md §2/§5.
# 1-3: no friction, 4-5: friction (immediate 429 + Retry-After, no sleep),
# 6+: soft lockout (minutes). Never IP-alone, never account-alone.
# Recovery via email (forgot_password) uses a different key space.
# ---------------------------------------------------------------------------

_BF_MEMORY = {}
_BF_MEMORY_LOCK = threading.Lock()

_BF_CONFIG = {
    'login':      {'window': 900, 'lockout': 600, 'friction_at': 4, 'lockout_at': 6, 'retry_4': 2, 'retry_5': 4},
    'confirm':    {'window': 900, 'lockout': 900, 'friction_at': 4, 'lockout_at': 6, 'retry_4': 2, 'retry_5': 4},
    'pin':        {'window': 600, 'lockout': 900, 'friction_at': 4, 'lockout_at': 6, 'retry_4': 2, 'retry_5': 4},
    'pin_reset':  {'window': 600, 'lockout': 900, 'friction_at': 4, 'lockout_at': 6, 'retry_4': 2, 'retry_5': 4},
    'share':      {'window': 900, 'lockout': 600, 'friction_at': 4, 'lockout_at': 6, 'retry_4': 2, 'retry_5': 4},
    'delete':     {'window': 900, 'lockout': 900, 'friction_at': 4, 'lockout_at': 6, 'retry_4': 2, 'retry_5': 4},
    'contact':    {'window': 900, 'lockout': 600, 'friction_at': 4, 'lockout_at': 6, 'retry_4': 2, 'retry_5': 4},
}


def is_valid_ip(ip_str):
    if not ip_str or not isinstance(ip_str, str):
        return False
    try:
        ipaddress.ip_address(ip_str.strip())
        return True
    except (ValueError, AttributeError):
        return False


def is_valid_public_ip(ip_str):
    if not ip_str or not isinstance(ip_str, str):
        return False
    try:
        obj = ipaddress.ip_address(ip_str.strip())
        return not (obj.is_private or obj.is_loopback or obj.is_reserved or obj.is_link_local)
    except (ValueError, AttributeError):
        return False


def get_client_ip(req=None):
    """Resolve the real client IP address behind reverse proxies.

    Handles infrastructure layers in priority order:
    1. CF-Connecting-IP (Cloudflare Edge - tamper-proof, stripped on entry by CF)
    2. True-Client-IP (Cloudflare Enterprise / Akamai)
    3. X-Real-IP (Traefik / Nginx upstream client IP)
    4. X-Forwarded-For (Traefik / reverse proxy chain): picks the leftmost
       public IP (or leftmost valid IP).
    5. request.remote_addr (standard WSGI socket peer address).
    """
    r = req or (request if has_request_context() else None)
    if not r:
        return 'unknown'

    try:
        headers = r.headers
    except AttributeError:
        headers = {}

    # 1. Cloudflare Connecting IP
    cf_ip = headers.get('CF-Connecting-IP')
    if cf_ip and is_valid_ip(cf_ip):
        return cf_ip.strip()

    # 2. True-Client-IP
    true_ip = headers.get('True-Client-IP')
    if true_ip and is_valid_ip(true_ip):
        return true_ip.strip()

    # 3. X-Real-IP (if public)
    x_real = headers.get('X-Real-IP')
    if x_real and is_valid_public_ip(x_real):
        return x_real.strip()

    # 4. X-Forwarded-For chain
    fwd = headers.get('X-Forwarded-For', '')
    if fwd:
        candidates = [p.strip() for p in fwd.split(',') if p.strip()]
        for cand in candidates:
            if is_valid_public_ip(cand):
                return cand
        for cand in candidates:
            if is_valid_ip(cand):
                return cand

    # 3b. Fallback to private X-Real-IP if valid
    if x_real and is_valid_ip(x_real):
        return x_real.strip()

    # 5. Socket peer remote_addr
    remote = getattr(r, 'remote_addr', None)
    if remote and is_valid_ip(remote):
        return remote.strip()

    return remote or 'unknown'


class RealIPWSGIMiddleware:
    """WSGI middleware ensuring environ['REMOTE_ADDR'] reflects the actual client IP.

    When running behind Cloudflare -> Traefik -> Docker Container -> Gunicorn,
    Traefik and Docker bridge networks set REMOTE_ADDR to internal addresses
    (e.g., 172.18.0.x or 10.x.x.x). This middleware extracts the client IP from
    CF-Connecting-IP, True-Client-IP, X-Real-IP, or X-Forwarded-For, and overrides
    REMOTE_ADDR so that all downstream WSGI/Flask components (request.remote_addr,
    Werkzeug, Flask-Login, rate-limiters, Engine.IO/Socket.IO) receive the true client IP.
    """
    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        cf_ip = environ.get('HTTP_CF_CONNECTING_IP')
        if cf_ip and is_valid_ip(cf_ip):
            environ['REMOTE_ADDR'] = cf_ip.strip()
            return self.wsgi_app(environ, start_response)

        true_ip = environ.get('HTTP_TRUE_CLIENT_IP')
        if true_ip and is_valid_ip(true_ip):
            environ['REMOTE_ADDR'] = true_ip.strip()
            return self.wsgi_app(environ, start_response)

        x_real = environ.get('HTTP_X_REAL_IP')
        if x_real and is_valid_public_ip(x_real):
            environ['REMOTE_ADDR'] = x_real.strip()
            return self.wsgi_app(environ, start_response)

        xff = environ.get('HTTP_X_FORWARDED_FOR')
        if xff:
            candidates = [p.strip() for p in xff.split(',') if p.strip()]
            for cand in candidates:
                if is_valid_public_ip(cand):
                    environ['REMOTE_ADDR'] = cand
                    return self.wsgi_app(environ, start_response)
            for cand in candidates:
                if is_valid_ip(cand):
                    environ['REMOTE_ADDR'] = cand
                    return self.wsgi_app(environ, start_response)

        if x_real and is_valid_ip(x_real):
            environ['REMOTE_ADDR'] = x_real.strip()

        return self.wsgi_app(environ, start_response)


class GzipRequestWSGIMiddleware:
    """WSGI middleware that transparently decompresses Content-Encoding: gzip request bodies.

    Mobile clients (e.g., Android OkHttp GzipRequestInterceptor) send gzip-compressed
    JSON payloads with Content-Encoding: gzip (and often Transfer-Encoding: chunked).
    Flask/Werkzeug does not decompress gzipped request bodies natively.
    """

    def __init__(self, wsgi_app, max_decompressed_bytes=16 * 1024 * 1024):
        self.wsgi_app = wsgi_app
        self.max_decompressed_bytes = max_decompressed_bytes

    def __call__(self, environ, start_response):
        encoding = environ.get('HTTP_CONTENT_ENCODING', '').strip().lower()
        if encoding != 'gzip':
            return self.wsgi_app(environ, start_response)

        stream = environ.get('wsgi.input')
        if stream is None:
            return self.wsgi_app(environ, start_response)

        raw_cl = environ.get('CONTENT_LENGTH')
        remaining = None
        if raw_cl:
            try:
                remaining = int(raw_cl)
            except (TypeError, ValueError):
                remaining = None

        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        chunks = []
        total_out = 0
        chunk_size = 65536

        try:
            while True:
                to_read = chunk_size if remaining is None else min(chunk_size, remaining)
                if to_read <= 0:
                    break
                data = stream.read(to_read)
                if not data:
                    break
                if remaining is not None:
                    remaining -= len(data)
                out = decompressor.decompress(data, self.max_decompressed_bytes - total_out + 1)
                total_out += len(out)
                if total_out > self.max_decompressed_bytes:
                    return self._error_response(
                        start_response, '413 Payload Too Large', '{"error": "Request body too large"}'
                    )
                chunks.append(out)

            tail = decompressor.flush()
            if tail:
                total_out += len(tail)
                if total_out > self.max_decompressed_bytes:
                    return self._error_response(
                        start_response, '413 Payload Too Large', '{"error": "Request body too large"}'
                    )
                chunks.append(tail)

            if not decompressor.eof and total_out > 0:
                return self._error_response(
                    start_response, '400 Bad Request', '{"error": "Incomplete gzip request body"}'
                )
        except zlib.error:
            return self._error_response(
                start_response, '400 Bad Request', '{"error": "Invalid gzip request body"}'
            )

        decompressed = b''.join(chunks)
        environ['wsgi.input'] = io.BytesIO(decompressed)
        environ['CONTENT_LENGTH'] = str(len(decompressed))
        environ.pop('HTTP_CONTENT_ENCODING', None)
        environ.pop('HTTP_TRANSFER_ENCODING', None)
        return self.wsgi_app(environ, start_response)

    @staticmethod
    def _error_response(start_response, status, body):
        payload = body.encode('utf-8')
        start_response(status, [
            ('Content-Type', 'application/json'),
            ('Content-Length', str(len(payload))),
        ])
        return [payload]


def _bf_get_client_ip():
    """Client IP respecting Cloudflare, Traefik, ProxyFix and X-Forwarded-For."""
    return get_client_ip()


def _bf_normalize_account(value):
    if not value:
        return '__unknown__'
    v = str(value).strip().lower()
    # keep safe chars for Redis key, replace pipe/newline
    v = v.replace('|', '_').replace('\n', '_').replace('\r', '_')[:120]
    return v or '__unknown__'


def _bf_hash_for_log(value):
    try:
        return hashlib.sha256(str(value).encode('utf-8')).hexdigest()[:12]
    except Exception:
        return 'unknown'


def _bf_key(kind, account, ip):
    acct = _bf_normalize_account(account)
    # share_id is high-entropy; hash it for log privacy but keep raw for key uniqueness (truncate)
    # Do not hash the key itself — keep it deterministic for INCR.
    safe_acct = re.sub(r'[^a-zA-Z0-9._\-@]', '_', acct)[:80]
    safe_ip = re.sub(r'[^0-9a-fA-F.:]', '_', str(ip))[:45]
    return f"bf:{kind}:{safe_acct}|{safe_ip}"


def _bf_redis_available():
    return database.redis_cache is not None


def _bf_get_count_and_ttl(kind, account, ip):
    """Return (count, ttl_seconds) for the current window. 0/0 if none."""
    cfg = _BF_CONFIG.get(kind, _BF_CONFIG['login'])
    key = _bf_key(kind, account, ip)
    try:
        if _bf_redis_available():
            cnt = database.redis_cache.get(key)
            if cnt is None:
                return 0, 0
            # redis-py returns bytes/str depending on decode_responses
            count = int(cnt) if isinstance(cnt, (int, float)) else int(str(cnt).strip())
            ttl = database.redis_cache.ttl(key)
            if ttl is None or ttl < 0:
                ttl = cfg['window']
            return count, int(ttl)
    except Exception:
        pass
    # in-memory fallback
    with _BF_MEMORY_LOCK:
        entry = _BF_MEMORY.get(key)
        if not entry:
            return 0, 0
        count, expire_at = entry
        now = _time.time()
        if now >= expire_at:
            _BF_MEMORY.pop(key, None)
            return 0, 0
        return count, int(expire_at - now)
    return 0, 0


def _bf_incr(kind, account, ip):
    """INCR the account+IP counter and return (new_count, ttl_remaining)."""
    cfg = _BF_CONFIG.get(kind, _BF_CONFIG['login'])
    key = _bf_key(kind, account, ip)
    window = cfg['window']
    lockout = cfg['lockout']
    try:
        if _bf_redis_available():
            # Use pipeline: INCR + TTL handling
            # We need to know if this is first incr to set window TTL
            pipe = database.redis_cache.pipeline()
            pipe.incr(key)
            pipe.ttl(key)
            new_count, ttl = pipe.execute()
            new_count = int(new_count)
            # ttl after incr: -1 means no expire was set
            if ttl == -1 or ttl is None or ttl < 0:
                # first hit — set window expiry
                database.redis_cache.expire(key, window)
                ttl = window
            # On lockout threshold, extend TTL to lockout duration
            if new_count >= cfg['lockout_at']:
                # extend to lockout if not already longer
                # we set expire to lockout from now (soft lockout minutes, not hours)
                database.redis_cache.expire(key, lockout)
                ttl = lockout
                # also emit lockout log once (caller will log too, but ensure)
            return new_count, int(ttl) if ttl and ttl > 0 else lockout
    except Exception as e:
        try:
            _get_app().logger.warning(f"brute_force_redis_unavailable kind={kind} error={e}", extra={'event': 'brute_force_redis_unavailable', 'kind': kind})
        except Exception:
            pass
    # in-memory fallback
    with _BF_MEMORY_LOCK:
        now = _time.time()
        entry = _BF_MEMORY.get(key)
        if not entry or now >= entry[1]:
            new_count = 1
            expire_at = now + window
        else:
            new_count = entry[0] + 1
            expire_at = entry[1]
            if new_count >= cfg['lockout_at']:
                expire_at = now + lockout
        _BF_MEMORY[key] = (new_count, expire_at)
        ttl = int(expire_at - now)
        return new_count, ttl if ttl > 0 else lockout
    return 1, window


def _bf_clear(kind, account, ip):
    """Clear the counter on success (so 2 fails + success resets)."""
    key = _bf_key(kind, account, ip)
    try:
        if _bf_redis_available():
            database.redis_cache.delete(key)
            return
    except Exception:
        pass
    with _BF_MEMORY_LOCK:
        _BF_MEMORY.pop(key, None)


def _bf_tier_for_count(kind, count):
    cfg = _BF_CONFIG.get(kind, _BF_CONFIG['login'])
    if count >= cfg['lockout_at']:
        return 'lockout'
    if count >= cfg['friction_at']:
        return 'friction'
    return 'ok'


def _bf_retry_after(kind, count):
    cfg = _BF_CONFIG.get(kind, _BF_CONFIG['login'])
    if count == 4:
        return cfg['retry_4']
    if count == 5:
        return cfg['retry_5']
    if count >= cfg['lockout_at']:
        return cfg['lockout']
    return 0


def brute_force_check(kind, account, ip=None):
    """
    Check current tier without incrementing.
    Returns (tier, count, retry_after, ttl).
    tier in ('ok','friction','lockout')
    """
    ip = ip or _bf_get_client_ip()
    count, ttl = _bf_get_count_and_ttl(kind, account, ip)
    tier = _bf_tier_for_count(kind, count)
    retry = _bf_retry_after(kind, count) if tier != 'ok' else 0
    # For lockout, retry is ttl remaining (more accurate)
    if tier == 'lockout' and ttl > 0:
        retry = ttl
    return tier, count, retry, ttl


def brute_force_record_failure(kind, account, ip=None):
    """
    Record a failure and return (new_count, tier, retry_after, ttl).
    Caller should map tier to response.
    """
    ip = ip or _bf_get_client_ip()
    new_count, ttl = _bf_incr(kind, account, ip)
    tier = _bf_tier_for_count(kind, new_count)
    retry = _bf_retry_after(kind, new_count) if tier != 'ok' else 0
    if tier == 'lockout' and ttl > 0:
        retry = ttl
    # monitoring hook — distinct from normal failed logins
    try:
        acct_hash = _bf_hash_for_log(account) if kind != 'share' else hashlib.sha256(str(account).encode()).hexdigest()[:10]
        if tier == 'friction':
            _get_app().logger.warning(
                f"brute_force_friction kind={kind} account_hash={acct_hash} ip={ip} count={new_count} retry_after={retry}",
                extra={'event': 'brute_force_friction', 'kind': kind, 'account_hash': acct_hash, 'ip': ip, 'count': new_count, 'retry_after': retry}
            )
        elif tier == 'lockout':
            _get_app().logger.warning(
                f"brute_force_lockout kind={kind} account_hash={acct_hash} ip={ip} count={new_count} ttl={ttl}",
                extra={'event': 'brute_force_lockout', 'kind': kind, 'account_hash': acct_hash, 'ip': ip, 'count': new_count, 'retry_after': ttl}
            )
    except Exception:
        pass
    return new_count, tier, retry, ttl


def brute_force_clear(kind, account, ip=None):
    """Public clear helper to call on success."""
    ip = ip or _bf_get_client_ip()
    _bf_clear(kind, account, ip)


# --- Encryption utilities for personal notes ---
# v2: Per-user key derivation with increased iterations (OWASP 2024 recommendation).
# Backward-compatible: falls back to v1 global key for notes encrypted before the upgrade.

def _derive_fernet_key(secret_bytes: bytes, salt: bytes, iterations: int = _NOTES_KDF_ITERATIONS):
    """Derives a Fernet-compatible key from arbitrary secret material."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return base64.urlsafe_b64encode(kdf.derive(secret_bytes))


# -- v1 global key (kept for decryption of legacy notes) --
def _get_notes_encryption_key():
    """Legacy v1 key: global key derived from SECRET_KEY with fixed salt."""
    secret = _get_app().config["SECRET_KEY"].encode() if isinstance(_get_app().config["SECRET_KEY"], str) else _get_app().config["SECRET_KEY"]
    return _derive_fernet_key(secret, _NOTES_V1_SALT, iterations=100000)


def get_notes_fernet():
    """Returns v1 Fernet instance (for legacy decrypt only)."""
    global _notes_fernet
    if _notes_fernet is None:
        _notes_fernet = Fernet(_get_notes_encryption_key())
    return _notes_fernet


# -- v2 per-user key derivation & caching --

def _get_user_fernet(user_id: str) -> Fernet:
    """Per-user Fernet instance. Derives key from SECRET_KEY + user_id salt."""
    cached = database._user_fernet_cache.get(user_id)
    if cached:
        return cached
    secret = _get_app().config["SECRET_KEY"].encode() if isinstance(_get_app().config["SECRET_KEY"], str) else _get_app().config["SECRET_KEY"]
    # Per-user salt: combines fixed namespace + user_id for uniqueness
    salt = f'echowithin_notes_v2_{user_id}'.encode()
    key = _derive_fernet_key(secret, salt, _NOTES_KDF_ITERATIONS)
    f = Fernet(key)
    database._user_fernet_cache[user_id] = f
    return f


def warm_user_fernet(user_id: str):
    """Pre-derive and cache a user's Fernet key on login.

    Warms the v3 envelope key (current format). Only falls back to warming the
    expensive v2 key when the user has no envelope key yet, so v3 users never
    pay an extra PBKDF2 derivation at login.
    """
    try:
        if _get_user_fernet_v3(str(user_id)) is None:
            _get_user_fernet(str(user_id))
    except Exception as e:
        _get_app().logger.warning(f"Could not warm Fernet for user {user_id}: {e}")


# -- v3 object envelopes (bonds / forms / game lobbies) -----------------------
# Same design as user/conversation envelopes: a random per-object DEK, wrapped by
# Vault Transit (or the KEK), stored on the object's own document. The content
# Fernet key is derived from the DEK + a deterministic per-object salt, so a
# SECRET_KEY leak no longer exposes this data once migration completes.

def _rewrap_object_dek(collection, field_name, query, dek_raw: bytes):
    """Re-wrap an object DEK under the current KEK after a legacy unwrap."""
    try:
        getattr(database, collection).update_one(query, {'$set': {field_name: _encrypt_dek(dek_raw)}})
    except Exception as e:
        _get_app().logger.warning(f"Could not re-wrap {field_name} ({query}): {e}")


def generate_bond_envelope_keys() -> dict:
    """Random wrapped DEK for a new bond (merge into the bonds document)."""
    return {'bond_key_enc': _encrypt_dek(_secrets.token_bytes(32)), 'bond_encryption_version': 3}


def generate_form_envelope_keys() -> dict:
    """Random wrapped DEK for a new form (merge into the forms document)."""
    return {'form_key_enc': _encrypt_dek(_secrets.token_bytes(32)), 'form_encryption_version': 3}


def generate_game_envelope_keys() -> dict:
    """Random wrapped DEK for a new game lobby (merge into the game lobby document)."""
    return {'game_key_enc': _encrypt_dek(_secrets.token_bytes(32)), 'game_encryption_version': 3}


def _get_object_fernet_v3(cache, collection, field_name, object_id_str, salt_prefix,
                          lookup_field='_id', lookup_is_oid=True):
    """Shared v3 lookup for per-object envelopes. Returns None if not migrated.

    Bonds/forms are keyed by the document ``_id``; game lobbies by their
    string ``lobby_id`` field.
    """
    cached = cache.get(object_id_str)
    if cached is not None:
        return cached if cached != '__none__' else None
    try:
        query = {lookup_field: ObjectId(object_id_str) if lookup_is_oid else object_id_str}
    except Exception:
        return None
    try:
        col = getattr(database, collection, None)
        if col is None:
            return None
        doc = col.find_one(query, {field_name: 1})
    except Exception as e:
        # Transient/unavailable lookup — never cache a negative result and never let
        # callers treat this as "no key" (that would silently downgrade writes).
        raise KeyUnavailableError(f"Could not read {field_name} for {object_id_str}: {e}") from e
    enc_val = doc.get(field_name) if doc else None
    if not isinstance(enc_val, str) or not enc_val:
        cache[object_id_str] = '__none__'
        return None
    try:
        dek_raw, needs_migration = _unwrap_dek(enc_val)
        if needs_migration:
            _rewrap_object_dek(collection, field_name, query, dek_raw)
        salt = f'{salt_prefix}{object_id_str}'.encode()
        key = _derive_fernet_key(dek_raw, salt, _NOTES_KDF_ITERATIONS)
    except Exception as e:
        _get_app().logger.error(f"Failed to derive v3 Fernet for {field_name} {object_id_str}: {e}")
        raise KeyUnavailableError(f"Could not unwrap v3 key for {field_name} {object_id_str}") from e
    f = Fernet(key)
    cache[object_id_str] = f
    return f


def _safe_v3(getter, *args):
    """Return a v3 Fernet for read paths, or None if it cannot be obtained.

    Decrypt paths stay resilient: if the key can't be unwrapped (e.g. Vault Transit
    is unreachable) we skip v3 and try legacy keys instead of raising. Encrypt paths
    call the getters directly so they fail fast rather than downgrading.
    """
    try:
        return getter(*args)
    except Exception:
        return None


def _get_bond_fernet_v3(bond_id: str):
    return _get_object_fernet_v3(database._bond_fernet_v3_cache, 'bonds_conf', 'bond_key_enc', str(bond_id), 'echowithin_bonds_v2_')


def _get_form_fernet_v3(form_id: str):
    return _get_object_fernet_v3(database._form_fernet_v3_cache, 'forms_conf', 'form_key_enc', str(form_id), 'echowithin_forms_v2_')


def _get_game_fernet_v3(lobby_id: str):
    return _get_object_fernet_v3(database._game_fernet_v3_cache, 'game_sessions_conf', 'game_key_enc', str(lobby_id), 'echowithin_games_v2_', lookup_field='lobby_id', lookup_is_oid=False)


def _invalidate_bond_fernet_v3(bond_id: str):
    database._bond_fernet_v3_cache.pop(str(bond_id), None)


def _invalidate_form_fernet_v3(form_id: str):
    database._form_fernet_v3_cache.pop(str(form_id), None)


def _invalidate_game_fernet_v3(lobby_id: str):
    database._game_fernet_v3_cache.pop(str(lobby_id), None)


def _get_bond_fernet_legacy(bond_id: str) -> Fernet:
    """Per-bond Fernet instance (legacy). Derives key from SECRET_KEY + bond_id salt."""
    cached = database._bond_fernet_cache.get(bond_id)
    if cached:
        return cached
    secret = _get_app().config["SECRET_KEY"].encode() if isinstance(_get_app().config["SECRET_KEY"], str) else _get_app().config["SECRET_KEY"]
    salt = f'echowithin_bonds_v1_{bond_id}'.encode()
    key = _derive_fernet_key(secret, salt, _NOTES_KDF_ITERATIONS)
    f = Fernet(key)
    database._bond_fernet_cache[bond_id] = f
    return f


def encrypt_bond_data(content: str, bond_id: str) -> str:
    """Encrypts bond content using the v3 per-bond envelope key, else legacy key."""
    if not content:
        return content
    try:
        f = _get_bond_fernet_v3(str(bond_id)) or _get_bond_fernet_legacy(str(bond_id))
        return f.encrypt(content.encode('utf-8')).decode('utf-8')
    except Exception as e:
        _get_app().logger.error(f"Error encrypting bond data for bond {bond_id}: {e}")
        raise


def decrypt_bond_data(encrypted_content: str, bond_id: str) -> str:
    """Decrypts bond content (v3 envelope first, then legacy). Falls back to raw text."""
    if not encrypted_content:
        return encrypted_content
    for f in (_safe_v3(_get_bond_fernet_v3, str(bond_id)), _get_bond_fernet_legacy(str(bond_id))):
        try:
            return f.decrypt(encrypted_content.encode('utf-8')).decode('utf-8')
        except Exception:
            continue
    if not encrypted_content.startswith('gAAAAA'):
        return encrypted_content
    _get_app().logger.warning(f"Bond data decryption failed for bond {bond_id}")
    return '[Content unavailable — decryption error]'


def _get_form_fernet_legacy(form_id: str) -> Fernet:
    """Per-form Fernet (legacy). Reuses per-bond pattern."""
    cached = database._form_fernet_cache.get(str(form_id))
    if cached:
        return cached
    secret = _get_app().config["SECRET_KEY"].encode() if isinstance(_get_app().config["SECRET_KEY"], str) else _get_app().config["SECRET_KEY"]
    salt = f'echowithin_forms_v1_{form_id}'.encode()
    key = _derive_fernet_key(secret, salt, _NOTES_KDF_ITERATIONS)
    f = Fernet(key)
    database._form_fernet_cache[str(form_id)] = f
    return f


def encrypt_form_response(plaintext: str, form_id: str) -> str:
    """Encrypt a single form answer value at rest (v3 per-form envelope, else legacy)."""
    if not plaintext:
        return plaintext
    try:
        f = _get_form_fernet_v3(str(form_id)) or _get_form_fernet_legacy(str(form_id))
        return f.encrypt(plaintext.encode('utf-8')).decode('utf-8')
    except Exception as e:
        _get_app().logger.error(f"Error encrypting form response {form_id}: {e}")
        raise


def decrypt_form_response(ciphertext: str, form_id: str) -> str:
    """Decrypt a form answer value (v3 envelope first, then legacy). Falls back to plaintext."""
    if not ciphertext:
        return ciphertext
    if not isinstance(ciphertext, str) or not ciphertext.startswith('gAAAAA'):
        return ciphertext
    cache_key = f"{form_id}:{ciphertext}"
    if getattr(database, '_decrypted_forms_cache', None) is not None:
        cached = database._decrypted_forms_cache.get(cache_key)
        if cached is not None:
            return cached
    for f in (_safe_v3(_get_form_fernet_v3, str(form_id)), _get_form_fernet_legacy(str(form_id))):
        try:
            dec = f.decrypt(ciphertext.encode('utf-8')).decode('utf-8')
            if getattr(database, '_decrypted_forms_cache', None) is not None:
                database._decrypted_forms_cache[cache_key] = dec
            return dec
        except Exception:
            continue
    _get_app().logger.warning(f"Form response decryption failed for form {form_id}")
    return '[Unavailable]'


def _get_game_fernet_legacy(lobby_id: str) -> Fernet:
    """Per-lobby Fernet (legacy). Reuses per-bond pattern."""
    cached = database._game_fernet_cache.get(str(lobby_id))
    if cached:
        return cached
    secret = _get_app().config["SECRET_KEY"].encode() if isinstance(_get_app().config["SECRET_KEY"], str) else _get_app().config["SECRET_KEY"]
    salt = f'echowithin_games_v1_{lobby_id}'.encode()
    key = _derive_fernet_key(secret, salt, _NOTES_KDF_ITERATIONS)
    f = Fernet(key)
    database._game_fernet_cache[str(lobby_id)] = f
    return f


def encrypt_game_data(plaintext: str, lobby_id: str) -> str:
    """Encrypt a game field at rest (v3 per-lobby envelope, else legacy)."""
    if not plaintext:
        return plaintext
    try:
        f = _get_game_fernet_v3(str(lobby_id)) or _get_game_fernet_legacy(str(lobby_id))
        return f.encrypt(plaintext.encode('utf-8')).decode('utf-8')
    except Exception as e:
        _get_app().logger.error(f"Error encrypting game data {lobby_id}: {e}")
        raise


def decrypt_game_data(ciphertext: str, lobby_id: str) -> str:
    """Decrypt a game field (v3 envelope first, then legacy). Falls back to plaintext."""
    if not ciphertext:
        return ciphertext
    if not isinstance(ciphertext, str) or not ciphertext.startswith('gAAAAA'):
        return ciphertext
    cache_key = f"{lobby_id}:{ciphertext}"
    if getattr(database, '_decrypted_lobbies_cache', None) is not None:
        cached = database._decrypted_lobbies_cache.get(cache_key)
        if cached is not None:
            return cached
    for f in (_safe_v3(_get_game_fernet_v3, str(lobby_id)), _get_game_fernet_legacy(str(lobby_id))):
        try:
            dec = f.decrypt(ciphertext.encode('utf-8')).decode('utf-8')
            if getattr(database, '_decrypted_lobbies_cache', None) is not None:
                database._decrypted_lobbies_cache[cache_key] = dec
            return dec
        except Exception:
            continue
    _get_app().logger.warning(f"Game data decryption failed for lobby {lobby_id}")
    return '[Unavailable]'


def generate_signed_cloudinary_url(public_id: str, resource_type: str = 'image', delivery_type: str = 'authenticated', expires_in: int = 14400) -> str:
    """Generates a deterministic signed Cloudinary URL for private/authenticated assets.

    Bucketed to a 4-hour window so the URL remains stable and browser-cacheable across
    multiple page loads instead of regenerating a cache-busting timestamp every second.
    """
    if not public_id:
        return ''
    try:
        import time
        import cloudinary.utils
        window = max(3600, int(expires_in))
        now_ts = int(time.time())
        expires_at = ((now_ts // window) + 2) * window
        signed_url, _ = cloudinary.utils.cloudinary_url(
            public_id,
            resource_type=resource_type or 'image',
            type=delivery_type or 'authenticated',
            sign_url=True,
            secure=True,
            expires_at=expires_at
        )
        return signed_url
    except Exception as e:
        _get_app().logger.error(f"Failed to generate signed Cloudinary URL for {public_id}: {e}")
        return ''


def re_sign_cloudinary_url(public_id, resource_type='image', delivery_type='authenticated', expires_in=14400, fallback_url=''):
    """Returns a fresh signed URL for a private Cloudinary asset.

    Falls back to ``fallback_url`` (e.g. a stored legacy URL) if no ``public_id``
    is available or signing fails. Never raises.
    """
    if public_id:
        signed = generate_signed_cloudinary_url(public_id, resource_type=resource_type or 'image', delivery_type=delivery_type or 'authenticated', expires_in=expires_in)
        if signed:
            return signed
    return fallback_url or ''


def destroy_cloudinary_media(public_id: str, resource_type: str = 'raw', delivery_type: str = 'authenticated', invalidate: bool = True) -> bool:
    """Safely destroys an asset in Cloudinary without throwing or blocking database deletions.

    Tries the specified resource_type and delivery_type. If Cloudinary returns 'not found'
    and delivery_type was 'authenticated', it tries fallback combinations (e.g. 'upload'
    or image/video types) to cleanly handle legacy pre-encryption uploads.
    Logs warnings on failure, but always returns False gracefully instead of raising.
    """
    if not public_id or not isinstance(public_id, str):
        return False
    public_id = public_id.strip()
    if not public_id:
        return False

    try:
        import cloudinary.uploader
        res_type = resource_type or 'raw'
        del_type = delivery_type or 'authenticated'

        res = cloudinary.uploader.destroy(
            public_id,
            resource_type=res_type,
            type=del_type,
            invalidate=invalidate
        )
        if isinstance(res, dict) and res.get('result') == 'ok':
            _get_app().logger.info(f"Destroyed Cloudinary asset: {public_id} ({res_type}:{del_type})")
            return True

        if isinstance(res, dict) and res.get('result') == 'not found':
            fallbacks = []
            if del_type == 'authenticated':
                fallbacks.append((res_type, 'upload'))
            if res_type == 'raw':
                fallbacks.extend([('image', del_type), ('video', del_type), ('image', 'upload'), ('video', 'upload')])
            elif res_type in ('image', 'video'):
                fallbacks.append(('raw', del_type))

            for fb_res, fb_del in fallbacks:
                if (fb_res, fb_del) == (res_type, del_type):
                    continue
                try:
                    fb_out = cloudinary.uploader.destroy(
                        public_id,
                        resource_type=fb_res,
                        type=fb_del,
                        invalidate=invalidate
                    )
                    if isinstance(fb_out, dict) and fb_out.get('result') == 'ok':
                        _get_app().logger.info(f"Destroyed Cloudinary asset via fallback: {public_id} ({fb_res}:{fb_del})")
                        return True
                except Exception:
                    pass

        _get_app().logger.warning(f"Cloudinary destroy returned non-ok for {public_id}: {res}")
        return False
    except Exception as e:
        _get_app().logger.warning(f"Cloudinary destroy failed for {public_id}: {e}")
        return False


# ---------------------------------------------------------------------------
# SERVER-SIDE MEDIA ENCRYPTION-AT-REST
# ---------------------------------------------------------------------------
# Threat model: Cloudinary account holders / Cloudinary staff must NOT be able
# to read private media (even through the Cloudinary portal). All private media
# is therefore encrypted with a server-side key BEFORE upload to Cloudinary and
# stored there as opaque `raw` ciphertext. Media is served back through a Flask
# proxy endpoint that fetches the ciphertext, decrypts it, and streams it with
# the correct MIME type.
#
# The proxy uses a short-lived HMAC-signed capability URL (validated with
# SECRET_KEY), so possession of a URL grants access only until it expires —
# mirroring the expiring signed-Cloudinary-URL behaviour for legacy assets.
# ---------------------------------------------------------------------------

_MEDIA_FERNET_CACHE = {}


def _get_media_fernet():
    """Fernet instance used to encrypt/decrypt private media bytes at rest."""
    if 'instance' in _MEDIA_FERNET_CACHE:
        return _MEDIA_FERNET_CACHE['instance']
    app = _get_app()
    secret = app.config["SECRET_KEY"].encode() if isinstance(app.config["SECRET_KEY"], str) else app.config["SECRET_KEY"]
    derived_key = _derive_fernet_key(secret, b'echowithin_media_at_rest_v1', _NOTES_KDF_ITERATIONS)

    doc = None
    if database.auth_conf is not None:
        try:
            doc = database.auth_conf.find_one(
                {'type': 'media_encryption_key'},
                {'encryption_key_enc': 1, 'encryption_key_enc_prev': 1}
            )
        except Exception as e:
            # Transient read failure — never fall back to the SECRET-derived key.
            raise KeyUnavailableError(f"Could not read the media encryption key: {e}") from e

    enc_fields = [doc.get(f) for f in ('encryption_key_enc', 'encryption_key_enc_prev')
                  if doc and isinstance(doc.get(f), str) and doc.get(f)]
    if enc_fields:
        unwrapped_key = None
        needs_migration = False
        last_error = None
        for enc_val in enc_fields:
            try:
                unwrapped_key, needs_migration = _unwrap_dek(enc_val)
                break
            except Exception as e:
                last_error = e
        if unwrapped_key is None:
            # A key exists but cannot be unwrapped (e.g. Vault Transit unreachable).
            app.logger.error(f"Failed to unwrap envelope media key: {last_error}")
            raise KeyUnavailableError('Could not unwrap the media encryption key') from last_error
        if needs_migration:
            try:
                database.auth_conf.update_one(
                    {'type': 'media_encryption_key'},
                    {'$set': {'encryption_key_enc': _encrypt_dek(unwrapped_key)}}
                )
            except Exception as e:
                app.logger.warning(f"Could not re-wrap media key under current root key: {e}")
        from cryptography.fernet import MultiFernet
        fernets = [Fernet(unwrapped_key)]
        if unwrapped_key != derived_key:
            fernets.append(Fernet(derived_key))
        f = MultiFernet(fernets) if len(fernets) > 1 else fernets[0]
        _MEDIA_FERNET_CACHE['instance'] = f
        return f

    f = Fernet(derived_key)
    _MEDIA_FERNET_CACHE['instance'] = f
    return f


def encrypt_media_bytes(data):
    """Encrypts raw media bytes for storage. Accepts bytes/bytearray or a file-like object.

    WARNING: peaks at roughly 7x the payload size in RAM (the base64 + CBC
    pipeline copies the buffer several times). Callers handling large media
    should drop their plaintext reference immediately after this returns.
    """
    if data is None:
        return None
    if hasattr(data, 'read'):
        data = data.read()
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, bytes):
        data = str(data).encode('utf-8')
    return _get_media_fernet().encrypt(data)


# Fernet (AES-128-CBC + HMAC-SHA256) overhead per token:
#   1 version byte + 8 timestamp + 16 IV + 32 HMAC + PKCS7 padding (1..16)
# Worst case is exactly 57 bytes over the plaintext length.
FERNET_OVERHEAD_BYTES = 57


def encrypted_size(plain_size):
    """Return the ciphertext size produced by encrypt_media_bytes for *plain_size*."""
    return plain_size + FERNET_OVERHEAD_BYTES


def max_plain_size_for_cipher(cipher_limit):
    """Largest plaintext that still fits *cipher_limit* once encrypted.

    Storage providers cap the encrypted (uploaded) size, so callers that
    compress media before encryption must budget against this value, not the
    raw cap -- otherwise a perfectly compressed file is rejected after the
    ~33% Fernet expansion (base64+HMAC) pushes it over the limit.
    """
    return max(0, int(cipher_limit) - FERNET_OVERHEAD_BYTES)


def decrypt_media_bytes(token_bytes):
    """Decrypts media ciphertext bytes. Returns plaintext bytes. Raises on tamper."""
    if token_bytes is None:
        raise ValueError('No media ciphertext provided')
    if isinstance(token_bytes, bytearray):
        token_bytes = bytes(token_bytes)
    return _get_media_fernet().decrypt(token_bytes)


# Fernet token layout (see cryptography.fernet._encrypt_from_parts):
#   basic_parts = 1 (version) + 8 (timestamp) + 16 (IV) + ciphertext
#   ciphertext  = PKCS7-padded plaintext, always a whole 16-byte block
#   token       = urlsafe_b64encode(basic_parts + HMAC-SHA256(32 bytes))
# so the token is ~1.334x the plaintext — a 10MB video becomes ~13.3MB.
_FERNET_HEADER_BYTES = 1 + 8 + 16 + 32  # version + timestamp + IV + HMAC
_FERNET_BLOCK = 16


def encrypted_size_for(plaintext_size):
    """Exact byte length that ``encrypt_media_bytes`` produces for this input."""
    if not plaintext_size or plaintext_size <= 0:
        return 0
    padded = (plaintext_size // _FERNET_BLOCK + 1) * _FERNET_BLOCK
    basic = _FERNET_HEADER_BYTES - 32 + padded  # HMAC counted after padding
    return 4 * -(-(basic + 32) // 3)            # base64: 4 chars per 3 bytes


def max_plaintext_for_encrypted_limit(encrypted_limit):
    """Largest plaintext whose *encrypted* form fits within *encrypted_limit*.

    Upload stores such as Cloudinary cap the **ciphertext** size. Compressing a
    video to the same number of bytes as that cap guarantees rejection, because
    encryption then inflates it by ~33%. Always size media against this value.
    """
    if not encrypted_limit or encrypted_limit <= 0:
        return 0
    lo, hi = 0, int(encrypted_limit)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if encrypted_size_for(mid) <= encrypted_limit:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _media_signature(public_id, expires_at):
    """HMAC-SHA256 capability signature for the media proxy URL."""
    app = _get_app()
    secret = app.config["SECRET_KEY"].encode() if isinstance(app.config["SECRET_KEY"], str) else app.config["SECRET_KEY"]
    msg = (f"{public_id}|{int(expires_at)}").encode('utf-8')
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()[:32]


def build_media_serve_url(public_id, mime_type='application/octet-stream', expires_in=14400):
    """Builds a deterministic capability URL for the encrypted-media proxy.

    Bucketed to a 4-hour window so the URL remains stable and browser-cacheable across
    multiple page loads and navigations instead of regenerating every second.
    """
    if not public_id:
        return ''
    try:
        window = max(3600, int(expires_in))
        now_ts = int(_time.time())
        expires_at = ((now_ts // window) + 2) * window
        sig = _media_signature(public_id, expires_at)
        return url_for('serve_encrypted_media', public_id=public_id, mime=quote(str(mime_type or 'application/octet-stream')), expires=expires_at, sig=sig, _external=True)
    except Exception as e:
        _get_app().logger.error(f"Failed to build media serve URL for {public_id}: {e}")
        return ''


def media_serve_token_valid(public_id, expires_at, sig):
    """Validates a media proxy capability token (expiry + HMAC)."""
    try:
        expires_at = int(expires_at)
    except (TypeError, ValueError):
        return False
    if _time.time() > expires_at:
        return False
    if not sig or not public_id:
        return False
    expected = _media_signature(public_id, expires_at)
    return hmac.compare_digest(expected, sig)


def is_media_proxy_url(url):
    """True if the URL points at our encrypted-media proxy (not a Cloudinary URL)."""
    if not url:
        return False
    return '/media/' in url or '/__media/' in url




# ---------------------------------------------------------------------------
# v3 ENVELOPE ENCRYPTION
# ---------------------------------------------------------------------------
# Each user gets a random DEK (Data Encryption Key) encrypted by a KEK
# (Key Encryption Key) derived from the configured root key material
# (Vault master key or MASTER_KEY, see key_management.py). The encrypted DEK
# and a random salt are stored in the user document.
#
# Threat model improvement:
#   - DB breach alone → attacker gets encrypted DEKs, no plaintext
#   - Root key leak alone → attacker needs the DB to get encrypted DEKs
#   - Both together → still need both pieces (vs today: SECRET_KEY alone)
#
# The KEK is derived from the root material with a fixed namespace salt.
# The DEK is a random 32-byte key, never derived from the root material.
# A random 32-byte salt per user adds uniqueness to the derived Fernet key.
# ---------------------------------------------------------------------------

_KEK_CACHE = {}  # module-level cache: 'instance' (primary KEK), 'legacy' (SECRET-derived KEK)


def _secret_bytes() -> bytes:
    """The Flask SECRET_KEY as bytes (session/CSRF signing + transition KEK)."""
    global _APP
    if _APP is not None and getattr(_APP, 'config', None) and "SECRET_KEY" in _APP.config:
        secret = _APP.config["SECRET_KEY"]
    else:
        secret = os.environ.get('SECRET', '')
    return secret.encode('utf-8') if isinstance(secret, str) else secret


def _get_kek() -> Fernet:
    """Master Key Encryption Key — derived from the configured root key material.

    Root material is resolved by key_management (Vault → MASTER_KEY env →
    SECRET_KEY fallback). This KEK is used ONLY to wrap/unwrap data keys
    (user DEKs, DM conversation DEKs, the media-at-rest key), never to encrypt
    content directly.
    """
    if 'instance' in _KEK_CACHE:
        return _KEK_CACHE['instance']
    material = get_master_key_material(_secret_bytes())
    key = _derive_fernet_key(material, b'echowithin_kek_v1', _NOTES_KDF_ITERATIONS)
    f = Fernet(key)
    _KEK_CACHE['instance'] = f
    return f


def _get_legacy_kek():
    """KEK derived from SECRET_KEY, used only to unwrap tokens written before a
    master key was configured.

    Returns None when it is identical to the primary KEK (transition mode), so
    callers can skip the redundant attempt.
    """
    secret = _secret_bytes()
    if get_master_key_material(secret) == secret:
        return None
    if 'legacy' not in _KEK_CACHE:
        key = _derive_fernet_key(secret, b'echowithin_kek_v1', _NOTES_KDF_ITERATIONS)
        _KEK_CACHE['legacy'] = Fernet(key)
    return _KEK_CACHE['legacy']


# Prefix tag for DEKs wrapped locally while Vault Transit was unavailable.
# These are re-wrapped under Transit once Vault recovers (see migrate_pending_vault_deks).
PENDING_VAULT_PREFIX = 'pending-vault:'


def _unwrap_dek(encrypted_dek: str):
    """Unwrap a wrapped data key.

    Returns (raw_bytes, needs_migration). Handles four token forms:
      - 'vault:vN:...'       -- Vault Transit ciphertext (current mode)
      - 'pending-vault:...'  -- KEK-wrapped during a Vault outage (needs re-wrap)
      - Fernet token under the primary KEK
      - Fernet token under the legacy SECRET-derived KEK (pre-master/Transit)

    needs_migration is True when the token was not produced by the current
    primary mechanism, so callers can re-wrap it.
    """
    token_str = encrypted_dek if isinstance(encrypted_dek, str) else encrypted_dek.decode('utf-8')
    if token_str.startswith('vault:'):
        return transit_decrypt(token_str), False

    # DEK wrapped with local KEK during Vault outage -- strip the prefix and
    # mark as needing migration so the caller re-wraps when Transit is back.
    if token_str.startswith(PENDING_VAULT_PREFIX):
        token = token_str[len(PENDING_VAULT_PREFIX):].encode('utf-8')
        return _get_kek().decrypt(token), True

    needs_migration = transit_enabled()
    token = token_str.encode('utf-8')
    try:
        return _get_kek().decrypt(token), needs_migration
    except InvalidToken:
        legacy = _get_legacy_kek()
        if legacy is None:
            raise
        return legacy.decrypt(token), True

def generate_user_envelope_keys() -> dict:
    """Generate a random DEK + salt for a new user.
    
    Returns a dict ready to be merged into the user document:
        {
            'encryption_key_enc': str,   # DEK encrypted by KEK (Fernet token)
            'encryption_salt': str,      # random salt, base64-encoded
            'encryption_version': 3
        }
    """
    dek_raw = _secrets.token_bytes(32)
    salt_raw = _secrets.token_bytes(32)
    encrypted_dek = _encrypt_dek(dek_raw)
    return {
        'encryption_key_enc': encrypted_dek,
        'encryption_salt': base64.urlsafe_b64encode(salt_raw).decode('utf-8'),
        'encryption_version': 3
    }


def _decrypt_dek(encrypted_dek: str) -> bytes:
    """Decrypt a user's DEK from the stored Fernet token."""
    return _unwrap_dek(encrypted_dek)[0]


def _encrypt_dek(dek_raw: bytes) -> str:
    """Wrap a data key with the current root mechanism (Vault Transit or KEK).

    When Vault Transit is configured but unreachable, falls back to the local
    KEK and prefixes the token with 'pending-vault:' so a background job can
    re-wrap it under Transit once Vault recovers.
    """
    if transit_enabled():
        if is_vault_healthy():
            try:
                ct = transit_encrypt(dek_raw)
                return ct
            except Exception:
                mark_vault_down()
                # Fall through to KEK fallback below
        # Vault is down -- wrap with KEK and tag for later migration
        _get_app().logger.warning('Vault Transit unavailable -- wrapping DEK with local KEK (pending migration).')
        return PENDING_VAULT_PREFIX + _get_kek().encrypt(dek_raw).decode('utf-8')
    return _get_kek().encrypt(dek_raw).decode('utf-8')


def _get_user_fernet_v3(user_id: str):
    """v3 per-user Fernet using envelope encryption.
    
    The key is derived from the user's random DEK + random salt.
    Both are stored (DEK encrypted) in the user document.
    Returns None if the user hasn't been migrated to v3 yet.
    """
    cached = database._user_fernet_v3_cache.get(user_id)
    if cached is not None:
        return cached if cached != '__none__' else None

    user_doc = database.users_conf.find_one(
        {'_id': ObjectId(user_id)},
        {'encryption_key_enc': 1, 'encryption_salt': 1, 'encryption_version': 1}
    )
    enc_key = user_doc.get('encryption_key_enc') if user_doc else None
    if not isinstance(enc_key, str) or not enc_key:
        database._user_fernet_v3_cache[user_id] = '__none__'
        return None

    try:
        dek_raw, needs_migration = _unwrap_dek(enc_key)
        if needs_migration:
            _rewrap_user_dek(user_id, dek_raw)
        salt = base64.urlsafe_b64decode(user_doc['encryption_salt'])
        key = _derive_fernet_key(dek_raw, salt, _NOTES_KDF_ITERATIONS)
    except Exception as e:
        _get_app().logger.error(f"Failed to derive v3 Fernet for user {user_id}: {e}")
        raise KeyUnavailableError(f"Could not unwrap v3 key for user {user_id}") from e
    f = Fernet(key)
    database._user_fernet_v3_cache[user_id] = f
    return f


def _rewrap_user_dek(user_id: str, dek_raw: bytes):
    """Re-wrap a user DEK under the current KEK after a legacy unwrap."""
    try:
        database.users_conf.update_one(
            {'_id': ObjectId(user_id)},
            {'$set': {'encryption_key_enc': _encrypt_dek(dek_raw)}}
        )
    except Exception as e:
        _get_app().logger.warning(f"Could not re-wrap DEK for user {user_id}: {e}")


def _invalidate_user_fernet_v3(user_id: str):
    """Remove the v3 Fernet cache entry for a user.

    Call this after setting encryption_key_enc on a user document
    (e.g. during a background migration from v2 to v3) so the next
    encrypt/decrypt operation re-derives the Fernet from the fresh DEK.
    """
    uid = str(user_id)
    database._user_fernet_v3_cache.pop(uid, None)


# -- v3 DM envelope encryption --

def generate_conversation_envelope_keys() -> dict:
    """Generate a random DEK for a new DM conversation.
    
    Returns a dict to be merged into the dm_permissions document:
        {
            'conversation_key_enc': str,  # conversation DEK encrypted by KEK
            'dm_encryption_version': 3
        }
    """
    dek_raw = _secrets.token_bytes(32)
    encrypted_dek = _encrypt_dek(dek_raw)
    return {
        'conversation_key_enc': encrypted_dek,
        'dm_encryption_version': 3
    }


def _get_dm_fernet_v3(user1_id: str, user2_id: str):
    """v3 DM Fernet using envelope encryption.
    
    Looks up the conversation's encrypted DEK from dm_permissions.
    Returns None if the conversation hasn't been migrated to v3.
    """
    uids = sorted([str(user1_id), str(user2_id)])
    conv_id = f"{uids[0]}_{uids[1]}"

    cached = database._dm_fernet_v3_cache.get(conv_id)
    if cached is not None:
        return cached if cached != '__none__' else None

    # Find the dm_permissions doc for this conversation
    perm_doc = database.dm_permissions_conf.find_one(
        {
            '$or': [
                {'requester_id': ObjectId(uids[0]), 'target_id': ObjectId(uids[1])},
                {'requester_id': ObjectId(uids[1]), 'target_id': ObjectId(uids[0])}
            ]
        },
        {'conversation_key_enc': 1, 'dm_encryption_version': 1}
    )
    enc_key = perm_doc.get('conversation_key_enc') if perm_doc else None
    if not isinstance(enc_key, str) or not enc_key:
        database._dm_fernet_v3_cache[conv_id] = '__none__'
        return None

    try:
        dek_raw, needs_migration = _unwrap_dek(enc_key)
        if needs_migration:
            _rewrap_conversation_dek(uids, dek_raw)
        # Use a deterministic salt from the conversation ID for the Fernet key derivation
        salt = f'echowithin_dm_v3_{conv_id}'.encode()
        key = _derive_fernet_key(dek_raw, salt, _NOTES_KDF_ITERATIONS)
    except Exception as e:
        _get_app().logger.error(f"Failed to derive v3 DM Fernet for conversation {conv_id}: {e}")
        raise KeyUnavailableError(f"Could not unwrap v3 DM key for conversation {conv_id}") from e
    f = Fernet(key)
    database._dm_fernet_v3_cache[conv_id] = f
    return f


def _rewrap_conversation_dek(uids, dek_raw: bytes):
    """Re-wrap a DM conversation DEK under the current KEK after a legacy unwrap."""
    try:
        database.dm_permissions_conf.update_one(
            {
                '$or': [
                    {'requester_id': ObjectId(uids[0]), 'target_id': ObjectId(uids[1])},
                    {'requester_id': ObjectId(uids[1]), 'target_id': ObjectId(uids[0])}
                ]
            },
            {'$set': {'conversation_key_enc': _encrypt_dek(dek_raw)}}
        )
    except Exception as e:
        _get_app().logger.warning(f"Could not re-wrap DM DEK for conversation {uids}: {e}")


def _invalidate_dm_fernet_v3(user1_id: str, user2_id: str):
    """Remove the v3 DM Fernet cache entry for a conversation.

    Call this after setting conversation_key_enc on a dm_permissions document
    so the next encrypt/decrypt operation re-derives the Fernet from the fresh DEK.
    """
    uids = sorted([str(user1_id), str(user2_id)])
    conv_id = f"{uids[0]}_{uids[1]}"
    database._dm_fernet_v3_cache.pop(conv_id, None)


def _get_dm_fernet(user1_id: str, user2_id: str) -> Fernet:
    """Derives a unique Fernet key for a conversation between two users."""
    # Deterministic order ensures both users derive the same key
    uids = sorted([str(user1_id), str(user2_id)])
    conv_id = f"{uids[0]}_{uids[1]}"

    cached = database._dm_fernet_cache.get(conv_id)
    if cached:
        return cached

    secret = _get_app().config["SECRET_KEY"].encode() if isinstance(_get_app().config["SECRET_KEY"], str) else _get_app().config["SECRET_KEY"]
    # Salt combines fixed namespace + the unique pair IDs
    salt = f'echowithin_dm_v1_{conv_id}'.encode()
    key = _derive_fernet_key(secret, salt, iterations=_NOTES_KDF_ITERATIONS)
    f = Fernet(key)
    database._dm_fernet_cache[conv_id] = f
    return f


def encrypt_dm(content, user1_id, user2_id):
    if not content: return content
    try:
        # Try v3 (envelope encryption) first
        f_v3 = _get_dm_fernet_v3(user1_id, user2_id)
        if f_v3:
            return f_v3.encrypt(content.encode('utf-8')).decode('utf-8')
        # Fall back to v2
        f = _get_dm_fernet(user1_id, user2_id)
        return f.encrypt(content.encode('utf-8')).decode('utf-8')
    except Exception as e:
        _get_app().logger.error(f"DM Encryption error: {e}")
        raise  # Never silently fall back to plaintext


def decrypt_dm(encrypted_content, user1_id, user2_id):
    if not encrypted_content:
        return encrypted_content
    # Fast path: system notices, whisper invites/status, and plaintext are not Fernet ciphertext
    if not isinstance(encrypted_content, str) or not encrypted_content.startswith('gAAAAA'):
        return encrypted_content
    # Try v3 first (envelope encryption)
    f_v3 = _safe_v3(_get_dm_fernet_v3, user1_id, user2_id)
    if f_v3:
        try:
            return f_v3.decrypt(encrypted_content.encode('utf-8')).decode('utf-8')
        except Exception:
            pass  # Fall through to v2
    # Try v2 DM-specific key (legacy)
    if LEGACY_KEY_FALLBACK:
        try:
            f = _get_dm_fernet(user1_id, user2_id)
            return f.decrypt(encrypted_content.encode('utf-8')).decode('utf-8')
        except Exception:
            pass
    _get_app().logger.warning(f"DM Decryption failed for user pair ({user1_id}, {user2_id})")
    return '[Content unavailable \u2014 decryption error]'


def encrypt_note(content, user_id=None):
    """Encrypts note content. Uses v3 envelope key if available, else v2 per-user key."""
    if not content:
        return content
    try:
        if user_id:
            # Try v3 (envelope encryption) first
            f_v3 = _get_user_fernet_v3(str(user_id))
            if f_v3:
                return f_v3.encrypt(content.encode('utf-8')).decode('utf-8')
            # Fall back to v2
            f = _get_user_fernet(str(user_id))
        else:
            _get_app().logger.warning("encrypt_note called without user_id; using legacy v1 global key")
            f = get_notes_fernet()
        encrypted = f.encrypt(content.encode('utf-8'))
        return encrypted.decode('utf-8')
    except Exception as e:
        _get_app().logger.error(f"Error encrypting note: {e}")
        raise  # Never silently fall back to plaintext


def decrypt_note(encrypted_content, user_id=None):
    """Decrypts note content using v3 envelope encryption."""
    if not encrypted_content or encrypted_content == '[Content unavailable \u2014 decryption error]':
        return encrypted_content
    # Fast path: unencrypted text returns immediately without crypto exceptions
    if not isinstance(encrypted_content, str) or not encrypted_content.startswith('gAAAAA'):
        return encrypted_content
    # Try v3 envelope encryption first
    if user_id:
        f_v3 = _safe_v3(_get_user_fernet_v3, str(user_id))
        if f_v3:
            try:
                return f_v3.decrypt(encrypted_content.encode('utf-8')).decode('utf-8')
            except Exception:
                pass  # Fall through to v2
        # Try v2 per-user key (legacy)
        if LEGACY_KEY_FALLBACK:
            try:
                f = _get_user_fernet(str(user_id))
                return f.decrypt(encrypted_content.encode('utf-8')).decode('utf-8')
            except Exception:
                pass  # Fall through to v1
    # Try v1 global key (legacy)
    if LEGACY_KEY_FALLBACK:
        try:
            f = get_notes_fernet()
            return f.decrypt(encrypted_content.encode('utf-8')).decode('utf-8')
        except Exception:
            pass
    _get_app().logger.warning("Note decryption failed for all key versions")
    return '[Content unavailable \u2014 decryption error]'


def _candidate_user_ids(*values):
    candidates = []
    seen = set()
    for value in values:
        if value is None:
            continue
        if isinstance(value, ObjectId):
            value = str(value)
        value = str(value).strip()
        if not value or value in seen:
            continue
        seen.add(value)
        candidates.append(value)
    return candidates


def _decrypt_with_candidate_ids(encrypted_content, candidate_user_ids):
    if not encrypted_content:
        return encrypted_content
    if not isinstance(encrypted_content, str) or not encrypted_content.startswith('gAAAAA'):
        return encrypted_content
    token = encrypted_content.encode('utf-8')
    # Phase 1: try the envelope (v3) key for every candidate first. This is the
    # current format, so a hit here avoids the expensive v2 PBKDF2 derivation.
    for candidate_user_id in candidate_user_ids:
        f_v3 = _safe_v3(_get_user_fernet_v3, str(candidate_user_id))
        if f_v3:
            try:
                return f_v3.decrypt(token).decode('utf-8')
            except Exception:
                pass
    # Phase 2: fall back to the v2 per-user key only for genuinely old records.
    if LEGACY_KEY_FALLBACK:
        for candidate_user_id in candidate_user_ids:
            try:
                return _get_user_fernet(str(candidate_user_id)).decrypt(token).decode('utf-8')
            except Exception:
                continue
        # Phase 3: v1 global key (backward compatibility)
        try:
            return get_notes_fernet().decrypt(token).decode('utf-8')
        except Exception:
            return None
    return None


def _note_decryption_candidates(note, share=None):
    candidates = []
    seen = set()

    def add_value(value):
        if value is None:
            return
        if isinstance(value, ObjectId):
            value = str(value)
        value = str(value).strip()
        if value and value not in seen:
            seen.add(value)
            candidates.append(value)

    if not note or not isinstance(note, dict):
        return candidates

    # Direct owner first (v3 key sovereignty)
    add_value(note.get('content_owner_id'))
    add_value(note.get('user_id'))
    add_value(note.get('owner_id'))
    add_value(note.get('source_owner_id'))
    add_value(note.get('saved_from_owner_id'))

    if share:
        add_value(share.get('owner_id'))
        add_value(share.get('source_owner_id'))

    # If no candidates found on the document itself, check pre-fetched original or source_note_id
    if not candidates:
        prefetched = note.get('original_doc')
        if prefetched:
            add_value(prefetched.get('content_owner_id'))
            add_value(prefetched.get('user_id'))
        else:
            source_note_id = note.get('source_note_id')
            if source_note_id:
                src = database.personal_posts_conf.find_one(
                    {'_id': source_note_id},
                    {'content_owner_id': 1, 'user_id': 1}
                )
                if src:
                    add_value(src.get('content_owner_id'))
                    add_value(src.get('user_id'))

    return candidates


# ---------------------------------------------------------------------------
# DECRYPTION CACHE LAYER
# ---------------------------------------------------------------------------
# Cache decrypted note content in Redis so we don't re-decrypt on every page load.
# The cache is invalidated whenever a note is edited or its encryption changes.
# TTL: 300 seconds (5 minutes) — long enough for most browsing sessions.

_CACHE_DECRYPT_TTL = 300

def _decrypted_cache_key(note_id):
    return f"decrypted_note:{note_id}"


def _cache_encrypt_value(plain_text):
    """Store cached plaintext in Redis with UTF-8 encoding."""
    if plain_text is None:
        return b''
    if isinstance(plain_text, bytes):
        return plain_text
    return plain_text.encode('utf-8')


def _cache_decrypt_value(cipher_bytes):
    """Decode a Redis-cached note value (plaintext stored as UTF-8 bytes)."""
    if cipher_bytes is None:
        return None
    try:
        if isinstance(cipher_bytes, bytes):
            return cipher_bytes.decode('utf-8')
        return str(cipher_bytes)
    except Exception:
        return None

def _invalidate_decrypted_cache(note_id):
    """Remove the decrypted cache entry for a note when it's edited."""
    note_id_str = str(note_id) if not isinstance(note_id, str) else note_id
    try:
        if note_id_str in database._decrypted_notes_memory_cache:
            del database._decrypted_notes_memory_cache[note_id_str]
    except Exception:
        pass
    if database.redis_cache:
        try:
            database.redis_cache.delete(_decrypted_cache_key(note_id_str))
        except Exception:
            pass

def _decrypt_note_record(note, share=None, max_preview_chars=None):
    """
    Decrypt a note record, optionally caching the result in both an in-memory
    cache and Redis to avoid re-decryption on every page load.
    
    If max_preview_chars is set, only decrypt the first N characters and
    truncate with '...' — useful for list views where full content isn't needed.
    """
    note_id = note.get('_id')
    note_id_str = str(note_id) if note_id else None

    # 1. Check in-memory and Redis caches
    decrypted_content = None
    if note_id_str:
        try:
            decrypted_content = database._decrypted_notes_memory_cache.get(note_id_str)
        except Exception:
            pass
        
        if decrypted_content is None and database.redis_cache:
            try:
                cached = database.redis_cache.get(_decrypted_cache_key(note_id_str))
                if cached is not None:
                    decrypted_content = _cache_decrypt_value(cached)
                    if decrypted_content is not None:
                        try:
                            database._decrypted_notes_memory_cache[note_id_str] = decrypted_content
                        except Exception:
                            pass
            except Exception:
                pass

    if decrypted_content is not None:
        if max_preview_chars and len(decrypted_content) > max_preview_chars:
            return decrypted_content[:max_preview_chars] + '...'
        return decrypted_content

    # 2. Perform the actual decryption
    candidates = _note_decryption_candidates(note, share)
    decrypted = _decrypt_with_candidate_ids(note.get('content', ''), candidates)
    if decrypted is None:
        return '[Content unavailable \u2014 decryption error]'

    # 3. Cache the FULL decrypted content
    if note_id_str:
        try:
            database._decrypted_notes_memory_cache[note_id_str] = decrypted
        except Exception:
            pass
        if database.redis_cache:
            try:
                database.redis_cache.setex(
                    _decrypted_cache_key(note_id_str),
                    _CACHE_DECRYPT_TTL,
                    _cache_encrypt_value(decrypted)
                )
            except Exception:
                pass

    # 4. Apply preview truncation if requested
    if max_preview_chars and len(decrypted) > max_preview_chars:
        preview = decrypted[:max_preview_chars] + '...'
    else:
        preview = decrypted

    return preview


def _decrypt_note_metadata(note, share=None):
    """Decrypt reference and tags fields of a note record in-place."""
    if not note or not isinstance(note, dict):
        return note
    candidates = _note_decryption_candidates(note, share)

    ref = note.get('reference')
    if ref and isinstance(ref, str) and ref.startswith('gAAAAA'):
        dec_ref = _decrypt_with_candidate_ids(ref, candidates)
        if dec_ref is not None:
            note['reference'] = dec_ref

    tags = note.get('tags')
    if tags and isinstance(tags, list):
        dec_tags = []
        for t in tags:
            if t and isinstance(t, str) and t.startswith('gAAAAA'):
                dec_t = _decrypt_with_candidate_ids(t, candidates)
                dec_tags.append(dec_t if dec_t is not None else t)
            else:
                dec_tags.append(t)
        note['tags'] = dec_tags
    return note



# --- Community Encryption Utilities ---

# Community encryption version:
#   v1: 100,000 iterations (legacy)
#   v2: 480,000 iterations (OWASP 2024)

def _get_community_fernet(community_id, iterations=None):
    """
    Derive a community-specific encryption key based on the community ID.
    This ensures that community notes are encrypted but all members can read them.
    """
    community_id_str = str(community_id)
    iters = iterations or _NOTES_KDF_ITERATIONS  # Default to 480K (v2)
    cache_key = f"{community_id_str}_i{iters}"
    
    # Check cache
    cached = database._community_fernet_v2_cache.get(cache_key)
    if cached:
        return cached
    
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=community_id_str.encode('utf-8'),
        iterations=iters
    )
    base_secret = _get_app().secret_key.encode('utf-8') if isinstance(_get_app().secret_key, str) else _get_app().secret_key
    key = base64.urlsafe_b64encode(kdf.derive(base_secret))
    f = Fernet(key)
    database._community_fernet_v2_cache[cache_key] = f
    return f


def _get_community_fernet_legacy(community_id):
    """Legacy community Fernet with 100K iterations (for decrypting old notes)."""
    return _get_community_fernet(community_id, iterations=100000)


def encrypt_community_note(plaintext, community_id):
    if not plaintext:
        return plaintext
    try:
        f = _get_community_fernet(community_id)  # Uses 480K iterations (v2)
        return f.encrypt(plaintext.encode('utf-8')).decode('utf-8')
    except Exception as e:
        _get_app().logger.error(f"Failed to encrypt community note: {e}")
        raise  # Never silently fall back to plaintext


def decrypt_community_note(ciphertext, community_id):
    if not ciphertext:
        return ciphertext
    try:
        # Check if it's actually a Fernet token (starts with gAAAAA...)
        if not (isinstance(ciphertext, str) and ciphertext.startswith('gAAAAA')):
            return ciphertext
        # Try v2 (480K iterations) first
        try:
            f = _get_community_fernet(community_id)
            return f.decrypt(ciphertext.encode('utf-8')).decode('utf-8')
        except Exception:
            pass
        # Fall back to v1 (100K iterations) for legacy community notes
        if LEGACY_KEY_FALLBACK:
            f_legacy = _get_community_fernet_legacy(community_id)
            return f_legacy.decrypt(ciphertext.encode('utf-8')).decode('utf-8')
        raise ValueError('legacy community key decryption disabled')
    except Exception as e:
        _get_app().logger.error(f"Failed to decrypt community note: {e}")
        return ciphertext


def safe_object_id(id_string):
    """Safely parse a string to ObjectId, returning None if invalid."""
    if not id_string:
        return None
    try:
        return ObjectId(id_string)
    except Exception:
        return None


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            flash("You do not have permission to access this page.", "danger")
            return redirect(url_for('pages.dashboard'))
        # Audit log every admin action
        _get_app().logger.info(
            'ADMIN_ACTION',
            extra={'admin_user_id': current_user.id, 'endpoint': request.endpoint, 'method': request.method}
        )
        return f(*args, **kwargs)
    return decorated_function


def owner_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated:
            flash("You must be logged in to perform this action.", "danger")
            return redirect(url_for('pages.dashboard'))
        post_id = kwargs.get('post_id')
        if not post_id:
            # This case should ideally not be reached if routes are set up correctly
            flash("Post ID is missing.", "danger")
            return redirect(url_for('pages.home'))

        post = database.posts_conf.find_one({'_id': ObjectId(post_id)})

        # Check if post exists and if the current user is the author
        if not post or str(post.get('author_id')) != current_user.id:
            flash("You are not authorized to perform this action.", "danger")
            return redirect(url_for('blog.blog'))

        return f(*args, **kwargs)
    return decorated_function

# Expose the cache invalidation helper at module level
def invalidate_note_decryption_cache(note_id):
    """Public helper to invalidate the decryption cache for a note."""
    _invalidate_decrypted_cache(note_id)


def hash_app_token(token):
    """Return the SHA-256 digest of an app token.

    SECURITY: app tokens are stored hashed at rest (never plaintext) so a
    database read cannot be used to impersonate a mobile session. Legacy
    plaintext-stored tokens remain valid until they expire naturally.
    """
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def create_app_token(user_id, token=None):
    """Create a new app token document storing ONLY the hash.

    Returns the raw token (to hand to the client) and inserts a document
    with the hashed form. Legacy lookups (models.load_user_from_request)
    match against both `token_hash` and the old `token` field.
    """
    import database as _db
    raw = token or _secrets.token_urlsafe(48)
    doc = {
        'token_hash': hash_app_token(raw),
        'user_id': user_id,
        'created_at': datetime.datetime.now(datetime.timezone.utc),
    }
    # Only store the legacy plaintext field when we are explicitly migrating
    # an existing token; new tokens are hash-only.
    if token is not None:
        doc['token'] = raw
    _db.app_tokens_conf.insert_one(doc)
    return raw



# ---------------------------------------------------------------------------
# Vault Transit recovery: migrate pending-vault DEKs
# ---------------------------------------------------------------------------

def migrate_pending_vault_deks(db=None):
    """Re-wrap all 'pending-vault:' DEKs under Vault Transit.

    Called by the scheduler once Vault health is restored. Scans all collections
    that store wrapped DEKs and re-encrypts them via Transit, removing the
    pending-vault: prefix.

    Returns a dict of counts: {'users': n, 'conversations': n, 'bonds': n, ...}
    """
    if not transit_enabled():
        return {}

    counts = {}

    users_coll = db['users'] if db is not None else getattr(database, 'users_conf', None)
    dm_coll = db['dm_permissions'] if db is not None else getattr(database, 'dm_permissions_conf', None)
    bonds_coll = db['bonds'] if db is not None else getattr(database, 'bonds_conf', None)
    forms_coll = db['forms'] if db is not None else getattr(database, 'forms_conf', None)
    games_coll = db['game_lobbies'] if db is not None else getattr(database, 'game_lobbies_conf', None)
    auth_coll = db['auth'] if db is not None else getattr(database, 'auth_conf', None)

    # --- Users ---
    _migrate_collection(
        users_coll,
        'encryption_key_enc',
        'users',
        counts,
    )

    # --- DM conversations ---
    _migrate_collection(
        dm_coll,
        'conversation_key_enc',
        'conversations',
        counts,
    )

    # --- Bonds ---
    _migrate_collection(
        bonds_coll,
        'bond_key_enc',
        'bonds',
        counts,
    )

    # --- Forms ---
    _migrate_collection(
        forms_coll,
        'form_key_enc',
        'forms',
        counts,
    )

    # --- Game lobbies ---
    _migrate_collection(
        games_coll,
        'game_key_enc',
        'games',
        counts,
    )

    # --- Media key (auth collection) ---
    if auth_coll is not None:
        try:
            doc = auth_coll.find_one({'type': 'media_encryption_key'})
            enc = doc.get('encryption_key_enc', '') if doc else ''
            if isinstance(enc, str) and enc.startswith(PENDING_VAULT_PREFIX):
                fernet_token = enc[len(PENDING_VAULT_PREFIX):].encode('utf-8')
                dek_raw = _get_kek().decrypt(fernet_token)
                new_ct = transit_encrypt(dek_raw)
                auth_coll.update_one(
                    {'type': 'media_encryption_key'},
                    {'$set': {'encryption_key_enc': new_ct}},
                )
                counts['media_key'] = 1
                _log_info('Migrated media encryption key from pending-vault to Transit.')
        except Exception as e:
            _log_error(f'Failed to migrate media encryption key: {e}')

    return counts


def _migrate_collection(collection, field, label, counts, app=None):
    """Re-wrap pending-vault DEKs in a single collection."""
    if collection is None:
        return
    migrated = 0
    try:
        prefix_regex = f'^{PENDING_VAULT_PREFIX}'
        cursor = collection.find(
            {field: {'$regex': prefix_regex}},
            {field: 1},
        )
        for doc in cursor:
            enc = doc.get(field, '')
            if not isinstance(enc, str) or not enc.startswith(PENDING_VAULT_PREFIX):
                continue
            try:
                fernet_token = enc[len(PENDING_VAULT_PREFIX):].encode('utf-8')
                dek_raw = _get_kek().decrypt(fernet_token)
                new_ct = transit_encrypt(dek_raw)
                collection.update_one(
                    {'_id': doc['_id']},
                    {'$set': {field: new_ct}},
                )
                migrated += 1
            except Exception as e:
                _log_error(f'Failed to migrate {label} doc {doc["_id"]}: {e}')
    except Exception as e:
        _log_error(f'Failed to scan {label} for pending-vault DEKs: {e}')
    if migrated:
        counts[label] = migrated
        _log_info(f'Migrated {migrated} {label} DEK(s) from pending-vault to Transit.')
