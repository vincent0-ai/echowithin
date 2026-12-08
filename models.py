import datetime
import os
import hashlib
from bson.objectid import ObjectId
from flask_login import UserMixin
from config import TIER_LIMITS
import database
from utils import get_user_tier, is_on_trial, get_trial_days_remaining

# PRIVACY: REQ_LOADER debug prints leak request paths, partial tokens, internal
# user IDs and usernames. Default OFF in production; opt in with the env var
# ECHOWITHIN_REQ_LOADER_DEBUG=1 (or FLASK_DEBUG=1) for local development.
_REQ_LOADER_DEBUG = (
    os.environ.get('ECHOWITHIN_REQ_LOADER_DEBUG', '').lower() in ('1', 'true', 'yes')
    or os.environ.get('FLASK_DEBUG', '').lower() in ('1', 'true', 'yes')
)


class User(UserMixin):
    def __init__(self, user_data):
        # Store user-specific properties
        self.id = str(user_data["_id"])
        self.username = user_data["username"]
        self.is_admin = user_data.get('is_admin', False)
        self._is_active = user_data.get('is_confirmed', False)
        self.is_guest = user_data.get('is_guest', False)
        self.guest_expires_at = user_data.get('guest_expires_at')
        # Track when user last checked their activity tab
        self.last_activity_check = user_data.get('last_activity_check')
        # Email notification preference: 'immediate', 'weekly', or 'none'
        self.notification_preference = user_data.get('notification_preference', 'weekly')
        # Premium tier
        self._user_data_tier = user_data  # cache for tier resolution
        self.account_tier = get_user_tier(user_data)
        # Age assurance / parental consent state (DPA s.33)
        self.date_of_birth = user_data.get('date_of_birth')
        self.is_minor = user_data.get('is_minor', False)
        self.parental_consent_status = user_data.get('parental_consent_status')
        self.age_assurance_pending = user_data.get('age_assurance_pending', False)
        # Theme preference (cached on the user object to avoid a DB query per request)
        self.theme_preference = user_data.get('theme_preference', 'light')
        self.onboarding_use_case = user_data.get('onboarding_use_case')
        self.profile_image_url = user_data.get('profile_image_url')

    @property
    def is_guest_expired(self):
        if not self.is_guest or not self.guest_expires_at:
            return False
        now = datetime.datetime.now(datetime.timezone.utc)
        exp = self.guest_expires_at
        if isinstance(exp, str):
            from security import parse_iso_utc
            exp = parse_iso_utc(exp)
        elif isinstance(exp, datetime.datetime):
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=datetime.timezone.utc)
        else:
            return False
        return exp <= now if exp else False

    @property
    def guest_expires_at_utc(self):
        """Timezone-aware UTC expiry of a guest tour session (for countdowns)."""
        exp = self.guest_expires_at
        if not exp:
            return None
        if isinstance(exp, str):
            from security import parse_iso_utc
            exp = parse_iso_utc(exp)
        if not isinstance(exp, datetime.datetime):
            return None
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=datetime.timezone.utc)
        return exp.astimezone(datetime.timezone.utc)

    @property
    def is_active(self):
        return self._is_active

    @property
    def is_premium(self):
        return self.account_tier == 'premium'

    @property
    def is_trial(self):
        return is_on_trial(self._user_data_tier)

    @property
    def trial_days_remaining(self):
        return get_trial_days_remaining(self._user_data_tier)

    def get_limit(self, limit_name):
        return TIER_LIMITS.get(self.account_tier, TIER_LIMITS['free']).get(limit_name)

    def get_admin(self):
        return self.is_admin


def load_user(user_id):
    """Load user with caching to avoid DB query on every request.

    Flask-Login calls this on EVERY request for authenticated users.
    Without caching, this causes massive DB load and slow response times.
    Cache TTL of 30 seconds balances performance with data freshness.
    """
    cache_key = f"user:{user_id}"

    # Try cache first
    cached_user = database.user_loader_cache.get(cache_key)
    if cached_user is not None:
        # Return cached User object (or None if cached as missing)
        return cached_user if cached_user != '__none__' else None

    # Cache miss - query database
    user_data = database.users_conf.find_one({"_id": ObjectId(user_id)})

    if user_data:
        user_obj = User(user_data)
        database.user_loader_cache[cache_key] = user_obj
        return user_obj
    else:
        # Cache the "not found" result too to avoid repeated queries
        database.user_loader_cache[cache_key] = '__none__'
        return None


def load_user_from_request(req):
    """Authenticate API requests using a persistent app token.

    The Android app sends an X-App-Token header (or Bearer token) instead
    of browser session cookies. This callback lets Flask-Login transparently
    authenticate those requests. Website users are unaffected because they
    never send these headers — they rely on the session-based user_loader.
    """
    if req.path in ('/api/messages/schedule/process', '/api/bonds/calendar/reminders/process'):
        return None

    # 1. Check X-App-Token header (preferred for native apps)
    token = req.headers.get('X-App-Token', '').strip()
    token_src = "X-App-Token header"

    # 2. Fallback: Authorization: Bearer <token>
    if not token:
        auth_header = req.headers.get('Authorization', '')
        if auth_header.startswith('Bearer '):
            token = auth_header[7:].strip()
            token_src = "Authorization Bearer header"

    # 3. Fallback: httpOnly cookie set during login
    if not token:
        token = req.cookies.get('x_app_token', '').strip()
        token_src = "x_app_token cookie"

    # 4. Fallback: query parameter for share routes (/share/, /saved_note/)
    if not token and (req.path.startswith('/share/') or req.path.startswith('/saved_note/')):
        token = (req.args.get('token') or req.args.get('x_app_token') or '').strip()
        if token:
            token_src = "query parameter"

    if not token:
        # Don't log normal web requests that have no tokens
        if req.path.startswith('/api/') and req.path not in ('/api/messages/schedule/process', '/api/bonds/calendar/reminders/process'):
            # PRIVACY: gate all REQ_LOADER prints behind an explicit dev flag.
            # These prints leak request paths, partial tokens, internal user IDs,
            # and usernames — never run them in production.
            if _REQ_LOADER_DEBUG:
                print(f"[DEBUG REQ_LOADER] Path: {req.path}. No token found in headers or cookies.", flush=True)
        return None

    if _REQ_LOADER_DEBUG:
        print(f"[DEBUG REQ_LOADER] Path: {req.path}. Token found in {token_src}: '{token[:12]}...'", flush=True)

    # SECURITY: tokens are stored HASHED at rest (SHA-256). Look up by hash,
    # but also accept legacy plaintext-stored tokens so existing sessions are
    # not invalidated by the migration (they expire naturally after 90 days).
    token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
    doc = database.app_tokens_conf.find_one({'$or': [{'token_hash': token_hash}, {'token': token}]})
    if not doc:
        if _REQ_LOADER_DEBUG:
            print(f"[DEBUG REQ_LOADER] Token '{token[:12]}...' NOT found in app_tokens collection.", flush=True)
        return None

    if _REQ_LOADER_DEBUG:
        print(f"[DEBUG REQ_LOADER] Token document found for user_id: {doc.get('user_id')}", flush=True)

    user_data = database.users_conf.find_one({'_id': doc['user_id']})
    if not user_data:
        if _REQ_LOADER_DEBUG:
            print(f"[DEBUG REQ_LOADER] User with ID {doc['user_id']} not found in users collection.", flush=True)
        return None

    if user_data.get('is_banned'):
        if _REQ_LOADER_DEBUG:
            print(f"[DEBUG REQ_LOADER] User '{user_data.get('username')}' is banned.", flush=True)
        return None

    # Debounced update of last_active for mobile app session (every 5 mins)
    now = datetime.datetime.now(datetime.timezone.utc)
    app_uid = str(doc['user_id'])
    cache_key = f"app_sess_la:{app_uid}"
    should_update = True
    if database.redis_cache:
        try:
            if database.redis_cache.get(cache_key):
                should_update = False
            else:
                database.redis_cache.setex(cache_key, 300, '1')
        except Exception:
            pass

    if should_update and database.user_sessions_conf is not None:
        try:
            sess = database.user_sessions_conf.find_one(
                {'user_id': doc['user_id'], 'login_method': {'$in': ['mobile_app', 'app_token']}},
                sort=[('last_active', -1)]
            )
            if sess:
                database.user_sessions_conf.update_one(
                    {'_id': sess['_id']},
                    {'$set': {'last_active': now}}
                )
        except Exception:
            pass

    if _REQ_LOADER_DEBUG:
        print(f"[DEBUG REQ_LOADER] User authenticated successfully: '{user_data.get('username')}'", flush=True)

    # When authenticated via query parameter on web routes, seed Flask session so
    # subsequent in-browser navigation and actions stay authenticated.
    if token_src == "query parameter":
        try:
            from flask import session
            session['_user_id'] = str(user_data['_id'])
            session['_fresh'] = False
        except Exception:
            pass

    return User(user_data)
