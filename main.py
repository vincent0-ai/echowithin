
import warnings
warnings.filterwarnings("ignore", message=r".*pkg_resources is deprecated as an API.*", category=UserWarning)

try:
    from gevent import monkey
    if not getattr(monkey, 'is_module_patched', lambda _: False)('socket'):
        import sys
        if 'ssl' in sys.modules or 'urllib3' in sys.modules:
            monkey.patch_all(ssl=False)
        else:
            monkey.patch_all()
except ImportError:
    pass

# Patch gevent socket sendall & WSGIHandler write/sendall to handle Python 3.12 string/bytes compatibility
try:
    import gevent.socket
    _orig_socket_sendall = gevent.socket.socket.sendall
    def _patched_socket_sendall(self, data, *args, **kwargs):
        if isinstance(data, str):
            data = data.encode('utf-8')
        return _orig_socket_sendall(self, data, *args, **kwargs)
    gevent.socket.socket.sendall = _patched_socket_sendall
except Exception:
    pass

try:
    import gevent._socketcommon
    _orig_sc_sendall = gevent._socketcommon.socket.sendall
    def _patched_sc_sendall(self, data, *args, **kwargs):
        if isinstance(data, str):
            data = data.encode('utf-8')
        return _orig_sc_sendall(self, data, *args, **kwargs)
    gevent._socketcommon.socket.sendall = _patched_sc_sendall
except Exception:
    pass

try:
    import gevent.pywsgi
    _orig_pywsgi_write = gevent.pywsgi.WSGIHandler.write
    def _patched_pywsgi_write(self, data):
        if isinstance(data, str):
            data = data.encode('utf-8')
        return _orig_pywsgi_write(self, data)
    gevent.pywsgi.WSGIHandler.write = _patched_pywsgi_write

    _orig_pywsgi_sendall = gevent.pywsgi.WSGIHandler._sendall
    def _patched_pywsgi_sendall(self, data):
        if isinstance(data, str):
            data = data.encode('utf-8')
        return _orig_pywsgi_sendall(self, data)
    gevent.pywsgi.WSGIHandler._sendall = _patched_pywsgi_sendall
except Exception:
    pass

try:
    import geventwebsocket.handler
    _orig_gws_write = geventwebsocket.handler.WebSocketHandler.write
    def _patched_gws_write(self, data):
        if isinstance(data, str):
            data = data.encode('utf-8')
        return _orig_gws_write(self, data)
    geventwebsocket.handler.WebSocketHandler.write = _patched_gws_write
except Exception:
    pass

import datetime
import hashlib
import random
import re
import sys
import time
import secrets

from flask import Flask, g, request, jsonify, render_template, url_for, redirect, session, flash, Response, abort
from flask.json.provider import DefaultJSONProvider
import logging
import math
import redis
import base64
from flask_rq2 import RQ
from flask_login import LoginManager, logout_user, login_required, current_user
from flask_socketio import SocketIO, emit, join_room, leave_room
from functools import wraps
from flask_mail import Mail, Message
from concurrent.futures import ThreadPoolExecutor
import database
import os
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError
import bleach
from slugify import slugify
from bson.objectid import ObjectId
from bson.errors import InvalidId
from ratelimit import RateLimitException
from security import (safe_object_id, RealIPWSGIMiddleware, GzipRequestWSGIMiddleware, get_client_ip,
    encrypt_dm, decrypt_dm, generate_signed_cloudinary_url, re_sign_cloudinary_url,
    decrypt_media_bytes, build_media_serve_url, media_serve_token_valid, is_media_proxy_url)
from utils import (linkify_filter, markdown_filter,
    from_timestamp_filter, to_iso_filter, to_local_filter, localtime_filter,
    optimize_cloudinary_url, extract_cloudinary_public_id,
    index_post_to_typesense, reindex_all_posts_to_typesense,
    _invalidate_badge_cache, can_dm, fetch_link_preview,
    cascade_delete_user_data, purge_community_data)
from models import load_user, load_user_from_request
# Import and register blueprints
from blueprints.pages import bp as pages_bp
from blueprints.auth import bp as auth_bp
from blueprints.push import bp as push_bp
from blueprints.payments import bp as payments_bp
from blueprints.profile import bp as profile_bp
from blueprints.blog import bp as blog_bp
from blueprints.notes import bp as notes_bp
from blueprints.sharing import bp as sharing_bp
from blueprints.chat import bp as chat_bp
from blueprints.circles import bp as circles_bp
from blueprints.admin import bp as admin_bp
from blueprints.whisper import bp as whisper_bp
from blueprints.bonds import bp as bonds_bp
from blueprints.forms import bp as forms_bp
from blueprints.game import bp as game_bp
from blueprints.game_content import build_session_content
from blueprints.vault import bp as vault_bp
from api import api_bp

from notifications import (send_new_post_notifications, send_push_notification_async,
    process_image_for_nsfw, send_ntfy_notification, send_parental_consent_email)
from cachetools import TTLCache
import requests
import cloudinary
import cloudinary.uploader
import json
from logging.handlers import RotatingFileHandler
from pythonjsonlogger import json as jsonlogger
from requests_oauthlib import OAuth2Session
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash
# Typesense full-text search — see typesense_client.py
from PIL import Image
from flask_wtf.csrf import CSRFProtect

from config import (get_env_variable, UPLOAD_FOLDER, TEMP_UPLOAD_FOLDER,
    BYPASS_RATE_LIMIT, PREMIUM_PRICE_KSH, FIREBASE_AVAILABLE,
    REDIS_HOST, REDIS_PORT, REDIS_PASSWORD, TIER_LIMITS,
    clean_xml_text, ENGAGEMENT_WEIGHTS, GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET,
    ALLOWED_IMAGE_EXTENSIONS, ALLOWED_VIDEO_EXTENSIONS, ALLOWED_AUDIO_EXTENSIONS,
    ALLOWED_DOCUMENT_EXTENSIONS, MAX_VIDEO_SIZE, MAX_IMAGE_SIZE,
    CLOUDINARY_RAW_UPLOAD_LIMIT, VIDEO_COMPRESSION_TIMEOUT, VAPID_PRIVATE_KEY,
    VAPID_PUBLIC_KEY, TIME, _NOTES_KDF_ITERATIONS, _NOTES_V1_SALT,
    PREMIUM_TRIAL_DAYS, VAULT_PIN_LENGTH, VAULT_AUTO_LOCK_MINUTES,
    VAULT_MAX_FILE_SIZE, VAULT_KDF_ITERATIONS, PREDEFINED_TAGS, _TAG_KEYWORDS)

# Re-exports for backward compatibility with existing tests and integrations
from security import (
    encrypt_note, decrypt_note, _derive_fernet_key, _candidate_user_ids,
    _decrypt_note_record, _decrypt_note_metadata, encrypt_community_note,
    decrypt_community_note, encrypt_bond_data, decrypt_bond_data,
    encrypt_form_response, decrypt_form_response, encrypt_game_data,
    decrypt_game_data, _get_notes_encryption_key, get_notes_fernet,
    _get_user_fernet, _get_dm_fernet, destroy_cloudinary_media,
    encrypt_media_bytes, _decrypt_with_candidate_ids, _note_decryption_candidates,
    invalidate_note_decryption_cache, generate_user_envelope_keys,
    generate_conversation_envelope_keys, _get_user_fernet_v3, _get_dm_fernet_v3,
    generate_bond_envelope_keys, generate_form_envelope_keys, generate_game_envelope_keys,
    _get_bond_fernet_v3, _get_form_fernet_v3, _get_game_fernet_v3,
    _invalidate_bond_fernet_v3, _invalidate_form_fernet_v3, _invalidate_game_fernet_v3,
    _encrypt_dek, _decrypt_dek, limits, admin_required, owner_required,
    KeyUnavailableError,
    parse_iso_utc, build_unified_diff_text, build_merge_preview_text,
    get_active_achievements, is_safe_url, is_same_origin_request,
    encrypted_size_for, max_plaintext_for_encrypted_limit
)
from utils import (
    _linkify_target_blank, cleanup_share_media, cleanup_post_media,
    get_user_tier, get_limit, is_premium, is_on_trial, get_trial_days_remaining,
    _note_to_typesense_doc, _is_ios_web_push_subscription, _remove_stale_push_subscription,
    index_note_to_typesense, remove_note_from_typesense, remove_notes_from_typesense,
    reindex_user_notes_to_typesense, _post_to_typesense_doc, reindex_all_notes_to_typesense,
    comment_count_cache, get_batch_comment_counts, prepare_posts,
    get_public_posts_filter, calculate_hot_score, _serialize_comment,
    _get_user_badge_count, _has_active_auto_approve, _deliver_scheduled_message,
    _nlp_suggest_tags, get_zen_quote, is_blocked_by
)
from models import User
from notifications import (
    send_code, send_reset_code, send_account_deletion_code,
    send_weekly_newsletter, send_push_notification_to_user,
    send_admin_broadcast_push, send_push_notifications_for_new_post,
    send_fcm_notification_to_user, send_fcm_notifications_batch,
    send_push_notification_for_comment, send_log_email_job, notify_saved_note_clones
)

__all__ = [
    'app', 'csrf', 'User', 'clean_xml_text', 'encrypt_note', 'decrypt_note',
    '_derive_fernet_key', '_candidate_user_ids', '_decrypt_note_record',
    '_decrypt_note_metadata', 'encrypt_community_note', 'decrypt_community_note',
    'encrypt_bond_data', 'decrypt_bond_data', 'encrypt_form_response',
    'decrypt_form_response', 'encrypt_game_data', 'decrypt_game_data',
    '_get_notes_encryption_key', 'get_notes_fernet', '_get_user_fernet',
    '_get_dm_fernet', 'destroy_cloudinary_media', 'encrypt_media_bytes',
    'encrypted_size_for', 'max_plaintext_for_encrypted_limit',
    '_decrypt_with_candidate_ids', '_note_decryption_candidates',
    'invalidate_note_decryption_cache', 'generate_user_envelope_keys',
    'generate_conversation_envelope_keys', '_get_user_fernet_v3', '_get_dm_fernet_v3',
    'generate_bond_envelope_keys', 'generate_form_envelope_keys', 'generate_game_envelope_keys',
    '_get_bond_fernet_v3', '_get_form_fernet_v3', '_get_game_fernet_v3',
    '_invalidate_bond_fernet_v3', '_invalidate_form_fernet_v3', '_invalidate_game_fernet_v3',
    '_encrypt_dek', '_decrypt_dek', 'limits', 'admin_required', 'owner_required',
    'parse_iso_utc', 'build_unified_diff_text', 'build_merge_preview_text',
    'KeyUnavailableError',
    'get_active_achievements', 'is_safe_url', 'is_same_origin_request',
    '_linkify_target_blank', 'cleanup_share_media', 'cleanup_post_media',
    'get_user_tier', 'get_limit', 'is_premium', 'is_on_trial', 'get_trial_days_remaining',
    '_note_to_typesense_doc', '_is_ios_web_push_subscription', '_remove_stale_push_subscription',
    'index_note_to_typesense', 'remove_note_from_typesense', 'remove_notes_from_typesense',
    'reindex_user_notes_to_typesense', '_post_to_typesense_doc', 'reindex_all_notes_to_typesense',
    'comment_count_cache', 'get_batch_comment_counts', 'prepare_posts',
    'get_public_posts_filter', 'calculate_hot_score', '_serialize_comment',
    '_get_user_badge_count', '_has_active_auto_approve', '_deliver_scheduled_message',
    '_nlp_suggest_tags', 'get_zen_quote', 'is_blocked_by', 'send_code', 'send_reset_code',
    'send_account_deletion_code', 'send_weekly_newsletter', 'send_push_notification_to_user',
    'send_parental_consent_email',
    'send_admin_broadcast_push', 'send_push_notifications_for_new_post',
    'send_fcm_notification_to_user', 'send_fcm_notifications_batch',
    'send_push_notification_for_comment', 'send_log_email_job', 'notify_saved_note_clones',
    'ENGAGEMENT_WEIGHTS', 'GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET',
    'ALLOWED_IMAGE_EXTENSIONS', 'ALLOWED_VIDEO_EXTENSIONS', 'ALLOWED_AUDIO_EXTENSIONS',
    'ALLOWED_DOCUMENT_EXTENSIONS', 'MAX_VIDEO_SIZE', 'MAX_IMAGE_SIZE',
    'CLOUDINARY_RAW_UPLOAD_LIMIT', 'VIDEO_COMPRESSION_TIMEOUT', 'VAPID_PRIVATE_KEY',
    'VAPID_PUBLIC_KEY', 'TIME', '_NOTES_KDF_ITERATIONS', '_NOTES_V1_SALT',
    'PREMIUM_TRIAL_DAYS', 'VAULT_PIN_LENGTH', 'VAULT_AUTO_LOCK_MINUTES',
    'VAULT_MAX_FILE_SIZE', 'VAULT_KDF_ITERATIONS', 'PREDEFINED_TAGS', '_TAG_KEYWORDS',
    'generate_password_hash', 'check_password_hash',
    'OAuth2Session', 'bleach', 'slugify', 'Message', 'DuplicateKeyError',
    'cascade_delete_user_data', 'purge_community_data', 
]



# --- Global Configurations & shared state ---

# Shared thread pool for background tasks (avoids overhead of creating new pools)
executor = ThreadPoolExecutor(max_workers=10)

class MongoJSONProvider(DefaultJSONProvider):
    """Custom JSON provider supporting MongoDB ObjectId and Python sets."""
    def default(self, obj):
        if isinstance(obj, ObjectId):
            return str(obj)
        if isinstance(obj, set):
            return list(obj)
        return super().default(obj)

app = Flask(__name__)
app.json_provider_class = MongoJSONProvider
app.json = MongoJSONProvider(app)
csrf = CSRFProtect(app)

# Allow large uploads (e.g. 100MB vault videos) through Werkzeug's request-size
# guard. Per-endpoint limits still apply inside each upload handler, so this is
# a transport ceiling, not an authorization change.
app.config['MAX_CONTENT_LENGTH'] = 205 * 1024 * 1024  # slightly above MAX_VIDEO_SIZE

# Register all blueprints
app.register_blueprint(pages_bp)
app.register_blueprint(auth_bp)
app.register_blueprint(push_bp)
app.register_blueprint(payments_bp)
app.register_blueprint(profile_bp)
app.register_blueprint(blog_bp)
app.register_blueprint(notes_bp)
app.register_blueprint(sharing_bp)
app.register_blueprint(chat_bp)
app.register_blueprint(circles_bp)

# Legacy Communities -> Circles Redirect
@app.route('/communities')
@app.route('/communities/<path:subpath>')
def redirect_communities_to_circles(subpath=None):
    return redirect(url_for('chat.messages_page', tab='circles'), code=301)

app.register_blueprint(admin_bp)
app.register_blueprint(whisper_bp)
app.register_blueprint(bonds_bp)
app.register_blueprint(forms_bp)
app.register_blueprint(game_bp)
from blueprints.game_stats import bp as game_stats_bp
app.register_blueprint(game_stats_bp)
from blueprints.tournaments import bp as tournaments_bp
app.register_blueprint(tournaments_bp)
app.register_blueprint(api_bp, url_prefix='/api/v1')
app.register_blueprint(vault_bp)

# In-memory LRU/TTL cache for decrypted private media (avoids re-fetching & decrypting thumbnails)
_decrypted_media_cache = TTLCache(maxsize=512, ttl=1800)


@app.route('/media/<path:public_id>')
def serve_encrypted_media(public_id):
    """Streams decrypted private media fetched from Cloudinary raw storage.

    The URL carries a short-lived HMAC capability token (see security.build_media_serve_url).
    Media is encrypted at rest with a server-side key before upload, so Cloudinary
    account holders/staff can never read the plaintext content.
    """
    # SECURITY: validate/allowlist the served MIME type instead of echoing the
    # caller-supplied value verbatim (stored-XSS hardening under CSP).
    _mime_allowlist = {
        'image/jpeg': ('.jpg', '.jpeg'),
        'image/png': ('.png',),
        'image/gif': ('.gif',),
        'image/webp': ('.webp',),
        'audio/mpeg': ('.mp3',),
        'audio/ogg': ('.ogg', '.oga'),
        'audio/wav': ('.wav',),
        'audio/webm': ('.webm',),
        'audio/mp4': ('.m4a',),
        'video/mp4': ('.mp4',),
        'video/webm': ('.webm',),
        'video/ogg': ('.ogv',),
        'video/quicktime': ('.mov',),
        'application/pdf': ('.pdf',),
        'text/plain': ('.txt',),
        'application/octet-stream': (),
    }
    requested_mime = (request.args.get('mime') or 'application/octet-stream').split(';')[0].strip().lower()
    mime = requested_mime if requested_mime in _mime_allowlist else 'application/octet-stream'
    expires = request.args.get('expires', type=int)
    sig = request.args.get('sig', '')
    if not media_serve_token_valid(public_id, expires, sig):
        return abort(403)

    etag = f'"{hashlib.md5(public_id.encode("utf-8"), usedforsecurity=False).hexdigest()}"'
    if request.headers.get('If-None-Match') == etag:
        return Response(status=304)

    cached_entry = _decrypted_media_cache.get(public_id)
    if cached_entry is not None:
        plain, cached_mime = cached_entry
        if cached_mime:
            mime = cached_mime
    else:
        plain = None
        # Check Redis L2 cache if available (shared across workers/greenlets)
        rc = getattr(database, 'redis_cache', None) or globals().get('redis_cache')
        if rc:
            try:
                cached_bytes = rc.get(f"media_dec:{public_id}")
                if cached_bytes and isinstance(cached_bytes, bytes):
                    plain = cached_bytes
                    _decrypted_media_cache[public_id] = (plain, mime)
            except Exception:
                pass

        if plain is None:
            try:
                signed_raw = generate_signed_cloudinary_url(public_id, resource_type='raw', delivery_type='authenticated')
                if not signed_raw:
                    app.logger.error(f"No Cloudinary raw URL available for encrypted media {public_id}")
                    return abort(404)
                r = requests.get(signed_raw, timeout=30)
                if r.status_code != 200:
                    app.logger.error(f"Cloudinary fetch failed for encrypted media {public_id}: HTTP {r.status_code}")
                    return abort(404)
                plain = decrypt_media_bytes(r.content)
                # Cache responses <= 5MB in L1 memory to avoid pressure on large blobs
                if len(plain) <= 5 * 1024 * 1024:
                    _decrypted_media_cache[public_id] = (plain, mime)
                # Cache thumbnails and small images (<= 1MB) in Redis L2 for 1 hour
                if rc and len(plain) <= 1024 * 1024:
                    try:
                        rc.setex(f"media_dec:{public_id}", 3600, plain)
                    except Exception:
                        pass
            except Exception as e:
                app.logger.error(f"Media serve error for {public_id}: {e}")
                return abort(404)

    # HTTP 206 Partial Content support for video/audio streaming (iOS Safari / mobile seeking requirement)
    range_header = request.headers.get('Range')
    if range_header and (mime.startswith('video/') or mime.startswith('audio/')):
        try:
            total_size = len(plain)
            byte_range = range_header.replace('bytes=', '').strip()
            parts = byte_range.split('-')
            start = int(parts[0]) if parts[0] else 0
            end = int(parts[1]) if len(parts) > 1 and parts[1] else total_size - 1
            start = max(0, min(start, total_size - 1))
            end = max(start, min(end, total_size - 1))
            chunk = plain[start:end+1]
            resp = Response(chunk, status=206, mimetype=mime)
            resp.headers['Content-Range'] = f'bytes {start}-{end}/{total_size}'
            resp.headers['Content-Length'] = str(len(chunk))
            resp.headers['Accept-Ranges'] = 'bytes'
            resp.headers['Cache-Control'] = 'private, max-age=86400'
            resp.headers['ETag'] = etag
            resp.headers['X-Content-Type-Options'] = 'nosniff'
            resp.headers['Content-Disposition'] = 'inline'
            return resp
        except Exception:
            pass

    resp = Response(plain, mimetype=mime)
    resp.headers['Accept-Ranges'] = 'bytes'
    resp.headers['Cache-Control'] = 'private, max-age=86400, stale-while-revalidate=604800'
    resp.headers['ETag'] = etag
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['Content-Disposition'] = 'inline'
    return resp

# CSRF exemptions — these routes accept external/API requests without CSRF tokens
csrf.exempt(api_bp)  # Entire API blueprint (mobile app, external clients)
# Individual views that receive requests without CSRF tokens (webhooks, mobile, external)
csrf.exempt(app.view_functions['auth.confirm'])
csrf.exempt(app.view_functions['auth.app_reauth'])
csrf.exempt(app.view_functions['push.subscribe_push'])
csrf.exempt(app.view_functions['push.unsubscribe_push'])
csrf.exempt(app.view_functions['push.register_fcm_token'])
csrf.exempt(app.view_functions['push.unregister_fcm_token'])
csrf.exempt(app.view_functions['payments.paystack_webhook'])
csrf.exempt(app.view_functions['notes.api_mark_activity_read'])
csrf.exempt(app.view_functions['chat.api_process_scheduled_messages'])
csrf.exempt(app.view_functions['pages.unsubscribe'])
csrf.exempt(app.view_functions['game.api_leaderboard_submit'])


@app.route('/api/csrf-token')
@login_required
def get_csrf_token():
    """Lightweight endpoint returning a fresh CSRF token.

    Used by the client-side auto-refresh module in base.html so that
    long-lived pages always have a valid token without scraping entire
    HTML pages.  GET-only, requires authentication.
    """
    from flask_wtf.csrf import generate_csrf
    return jsonify({'csrf_token': generate_csrf()})


# Register template filters
app.add_template_filter(linkify_filter, 'linkify')
app.add_template_filter(markdown_filter, 'markdown')
app.add_template_filter(from_timestamp_filter, 'from_timestamp')
app.add_template_filter(to_iso_filter, 'to_iso')
app.add_template_filter(to_local_filter, 'to_local')
app.add_template_filter(localtime_filter, 'localtime')

# --- Request-ID logging filter ---
class RequestIDFilter(logging.Filter):
    def filter(self, record):
        try:
            record.request_id = getattr(g, 'request_id', '-')
        except RuntimeError:
            record.request_id = '-'
        return True

@app.before_request
def set_request_id():
    g.request_id = secrets.token_hex(8)

@app.before_request
def set_csp_nonce():
    g.csp_nonce = secrets.token_hex(16)

@app.before_request
def start_request_timer():
    g._request_start = time.time()

@app.after_request
def log_request_time(response):
    elapsed = (time.time() - getattr(g, '_request_start', time.time())) * 1000
    if elapsed > 500:
        app.logger.warning(f"SLOW REQUEST: {request.method} {request.path} -> {elapsed:.0f}ms")
    response.headers['X-Response-Time'] = f"{elapsed:.0f}ms"
    return response

# --- Periodic global state cleanup ---
_last_state_cleanup = {'at': 0}

@app.before_request
def cleanup_stale_global_state():
    now_ts = time.time()
    if now_ts - _last_state_cleanup['at'] < 300:
        return
    _last_state_cleanup['at'] = now_ts

    for user_id, partners in list(active_chat_views.items()):
        if not partners:
            active_chat_views.pop(user_id, None)

    for sid, view in list(sid_chat_views.items()):
        uid = view.get('user_id')
        if not uid or uid not in active_chat_views:
            sid_chat_views.pop(sid, None)

    for share_id in list(active_note_viewers.keys()):
        if not active_note_viewers[share_id]:
            active_note_viewers.pop(share_id, None)

    for share_id, lock_data in list(note_locks.items()):
        lock_age = now_ts - lock_data.get('timestamp', now_ts)
        if lock_age > 180:
            try:
                socketio.emit('lock_released', {'share_id': share_id}, room=share_id)
            except Exception:
                pass
            note_locks.pop(share_id, None)

    for lobby_id in list(active_game_players.keys()):
        if not active_game_players[lobby_id]:
            active_game_players.pop(lobby_id, None)

    for r_dict in (active_c4_rooms, active_ttt_rooms, active_dnb_rooms, active_gomoku_rooms):
        for room_id, rinfo in list(r_dict.items()):
            h_disc = rinfo.get('host_disconnected_at')
            g_disc = rinfo.get('guest_disconnected_at')
            if (h_disc and now_ts - h_disc > 180) or (g_disc and now_ts - g_disc > 180):
                r_dict.pop(room_id, None)
# Restrict CORS to the canonical domain (prevents Cross-Site WebSocket Hijacking)
_ALLOWED_ORIGINS = os.environ.get('SOCKETIO_ALLOWED_ORIGINS', 'https://echowithin.xyz,https://blog.echowithin.xyz,https://staging.echowithin.xyz').split(',')
# Expand Engine.IO batch packet decode limit (prevents "ValueError: Too many packets in payload"
# when rapid game events or queued mobile packets arrive in batched polling payloads)
try:
    import engineio.payload
    engineio.payload.Payload.max_decode_packets = 500
except Exception:
    pass

# Engine.IO heartbeat tuned for long-haul links (EU VPS <-> Nairobi clients):
# default ping_timeout (60s) with default interval (25s) drops jittery mobile
# clients too eagerly; keep interval, allow a longer timeout. No compression
# or batching changes here — game payloads are small, high-frequency JSON.
socketio = SocketIO(cors_allowed_origins=_ALLOWED_ORIGINS, async_mode='gevent',
                    ping_interval=25, ping_timeout=120)

# Use ProxyFix to handle headers from reverse proxies (like Traefik / Render)
# This is important for url_for to generate correct https links.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
# Ensure REMOTE_ADDR is accurately set to the client's real IP behind Cloudflare & Traefik
app.wsgi_app = RealIPWSGIMiddleware(app.wsgi_app)
# Transparently decompress Content-Encoding: gzip request bodies from mobile clients
app.wsgi_app = GzipRequestWSGIMiddleware(app.wsgi_app)

if not app.debug:
    log_file_path = 'echowithin.log'
    file_handler = RotatingFileHandler(log_file_path, maxBytes=1024 * 1024 * 10, backupCount=5)

    # Set the logging level (e.g., INFO, WARNING, ERROR)
    file_handler.setLevel(logging.INFO)

    # Define the format for the log messages
    formatter = jsonlogger.JsonFormatter(
        '%(asctime)s %(name)s %(levelname)s %(message)s %(pathname)s %(lineno)d %(request_id)s'
    )
    file_handler.setFormatter(formatter)

    # Add the handler to the app's logger
    app.logger.addHandler(file_handler)
    app.logger.setLevel(logging.INFO)
    app.logger.addFilter(RequestIDFilter())
    app.logger.info('EchoWithin application startup')

login_manager = LoginManager(app)
login_manager.user_loader(load_user)
login_manager.request_loader(load_user_from_request)
login_manager.login_view = 'auth.login'  # snyk:disable=security-issue

# Return JSON 401 for API/mobile requests instead of redirecting to the login page
@login_manager.unauthorized_handler
def unauthorized_api():
    """Return JSON 401 for API/native-app requests, redirect for web browser requests."""
    is_api = (request.is_json
            or request.headers.get('X-App-Token')
            or request.path.startswith('/api/'))
    
    # PRIVACY: gate the raw-path debug print to non-production environments.
    # The path itself can include secret share_ids (e.g. /share/<token>) and other
    # sensitive identifiers — never echo it into production logs.
    if app.debug:
        print(f"[DEBUG UNAUTHORIZED] Path: {request.path}, is_json: {request.is_json}, X-App-Token header present: {request.headers.get('X-App-Token') is not None}, is_api: {is_api}", flush=True)
    
    if is_api:
        return jsonify({'error': 'Authentication required. Please log in.'}), 401
    # Standard web browser flow — redirect to login page
    return redirect(url_for('auth.login'))


# Secure session cookie settings
app.config['SESSION_COOKIE_HTTPONLY'] = True # Prevent client-side JS from accessing the cookie
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('SESSION_COOKIE_SECURE', 'True').lower() == 'true' # Only send cookie over HTTPS
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax' # Protection against CSRF

# Configure permanent session lifetime for "Remember Me"
app.config['PERMANENT_SESSION_LIFETIME'] = datetime.timedelta(days=14)

# Flask-Login "Remember Me" cookie settings - CRITICAL for PWA persistence
app.config['REMEMBER_COOKIE_DURATION'] = datetime.timedelta(days=14)
app.config['REMEMBER_COOKIE_SECURE'] = app.config['SESSION_COOKIE_SECURE']  # Only send over HTTPS
app.config['REMEMBER_COOKIE_HTTPONLY'] = True  # Prevent JS access
app.config['REMEMBER_COOKIE_SAMESITE'] = 'Lax'  # CSRF protection
app.config['REMEMBER_COOKIE_REFRESH_EACH_REQUEST'] = True  # Extend cookie on each visit
app.config['REMEMBER_COOKIE_NAME'] = 'echowithin_remember'  # Custom name for remember cookie

# Session cookie name - helps with PWA cookie isolation
app.config['SESSION_COOKIE_NAME'] = 'echowithin_session'

# CSRF token lifetime: tie tokens to the session instead of a fixed clock.
# Without this, Flask-WTF defaults to 3600s and tokens baked into rendered
# HTML expire server-side while the user is still on the page, causing
# "Network Error" on every form/AJAX submit after ~1 hour of idle time.
app.config['WTF_CSRF_TIME_LIMIT'] = None  # valid for full session lifetime

# Make all sessions permanent by default for better PWA experience
@app.before_request
def make_session_permanent():
    session.permanent = True

# Ensure all external URLs are generated with https
app.config['PREFERRED_URL_SCHEME'] = 'https'




# Setup the secret key
app.config["SECRET_KEY"] = get_env_variable('SECRET')

# --- Root key custody self-check (Vault Transit / master key) ---
try:
    import key_management as _key_management
    _key_management.log_startup_status(app.logger)
    # Initialise Vault health state so the fallback logic in _encrypt_dek
    # knows whether Vault is reachable from the very first request.
    if _key_management.transit_enabled():
        _key_management.check_vault_health()
except Exception as _km_err:
    app.logger.error("Key custody startup check errored: %s", _km_err)

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# --- Temporary Uploads for Background Processing ---
app.config['TEMP_UPLOAD_FOLDER'] = TEMP_UPLOAD_FOLDER
os.makedirs(TEMP_UPLOAD_FOLDER, exist_ok=True)


# --- Cloudinary Configuration ---
cloudinary.config(cloud_name = get_env_variable('CLOUDINARY_CLOUD_NAME'), api_key = get_env_variable('CLOUDINARY_API_KEY'), api_secret = get_env_variable('CLOUDINARY_API_SECRET'))

# --- VAPID Configuration for Web Push Notifications ---
# Generate these keys using: vapid --gen or use an online generator
# Store the private key securely and share the public key with clients
_vapid_sub_raw = os.environ.get('VAPID_SUBJECT', '').strip()
if _vapid_sub_raw and (_vapid_sub_raw.startswith('mailto:') or _vapid_sub_raw.startswith('https://')):
    _vapid_sub = _vapid_sub_raw
else:
    mail_sender = os.environ.get('MAIL_USERNAME', 'admin@echowithin.xyz').strip()
    if '@' in mail_sender:
        _vapid_sub = f"mailto:{mail_sender}"
    else:
        _vapid_sub = 'mailto:admin@echowithin.xyz'
        if _vapid_sub_raw:
            app.logger.warning(
                "Invalid VAPID_SUBJECT format. Use mailto:you@example.com or https://yourdomain"
            )
VAPID_CLAIMS = {"sub": _vapid_sub}

# --- Firebase Admin SDK Configuration for FCM (Native App Push) ---
# This is separate from web push - it's for the native Android/iOS apps
# Can load credentials from:
#   1. FIREBASE_CREDENTIALS env var (JSON string - recommended for production)
#   2. FIREBASE_SERVICE_ACCOUNT env var pointing to a file path
#   3. Default file: firebase-service-account.json
FIREBASE_INITIALIZED = False
if FIREBASE_AVAILABLE:
    import firebase_admin
    from firebase_admin import credentials
    firebase_creds_json = os.environ.get('FIREBASE_CREDENTIALS', '').strip()
    firebase_service_account = os.environ.get('FIREBASE_SERVICE_ACCOUNT', 'firebase-service-account.json')
    
    try:
        if firebase_creds_json:
            # If the string doesn't start with '{', assume it's base64 encoded
            if not firebase_creds_json.strip().startswith('{'):
                try:
                    firebase_creds_json = base64.b64decode(firebase_creds_json).decode('utf-8')
                except Exception as b_err:
                    app.logger.warning(f'Failed to base64 decode FIREBASE_CREDENTIALS: {b_err}')
                    
            # Load from environment variable (JSON string)
            cred_dict = json.loads(firebase_creds_json, strict=False)
            
            if cred_dict.get('private_key'):
                # Make sure real newlines are used instead of escaped literal strings if flattened
                cred_dict['private_key'] = cred_dict['private_key'].replace('\\n', '\n')
                
            cred = credentials.Certificate(cred_dict)
            firebase_admin.initialize_app(cred)
            FIREBASE_INITIALIZED = True
            app.logger.info('Firebase Admin SDK initialized from FIREBASE_CREDENTIALS env var')
        elif os.path.exists(firebase_service_account):
            # Load from file
            cred = credentials.Certificate(firebase_service_account)
            firebase_admin.initialize_app(cred)
            FIREBASE_INITIALIZED = True
            app.logger.info('Firebase Admin SDK initialized from file')
        else:
            app.logger.debug('Firebase credentials not found, FCM notifications disabled')
    except json.JSONDecodeError as e:
        app.logger.warning(f'Invalid JSON in FIREBASE_CREDENTIALS env var: {e}')
    except Exception as e:
        app.logger.warning(f'Failed to initialize Firebase Admin SDK: {e}')


app.config['MAIL_SERVER'] = get_env_variable('MAIL_SERVER')
app.config['MAIL_PORT'] = int(get_env_variable('MAIL_PORT'))
app.config['MAIL_USE_SSL'] = True
app.config['MAIL_USERNAME'] = get_env_variable('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = get_env_variable('MAIL_PASSWORD')
app.config['MAIL_DEFAULT_SENDER'] = get_env_variable('MAIL_USERNAME')

# Format with password
redis_url = f"redis://:{REDIS_PASSWORD}@{REDIS_HOST}:{REDIS_PORT}/0"

app.config['RQ_REDIS_URL'] = redis_url


def _sanitize_redis_url(url):
    """Redact the password from a redis:// URL before it reaches logs/traces."""
    if not url:
        return url
    return re.sub(r'(redis://)([^:@/]+:)([^@/]+)@', r'\1\2<redacted>@', url)


# Initialize Flask-RQ2 AFTER redis URL is configured
# This must happen after RQ_REDIS_URL is set, otherwise it defaults to localhost:6379
rq = RQ(app)

# Create Redis client for caching (separate from RQ)
try:
    redis_cache = redis.Redis(
        host=REDIS_HOST,
        port=int(REDIS_PORT),
        password=REDIS_PASSWORD,
        decode_responses=True,
        socket_connect_timeout=5
    )
    redis_cache.ping()  # Test connection
    app.logger.info('Redis cache connection established')
    if REDIS_PASSWORD:
        socketio_redis_url = f"redis://:{REDIS_PASSWORD}@{REDIS_HOST}:{REDIS_PORT}/0"
    else:
        socketio_redis_url = f"redis://{REDIS_HOST}:{REDIS_PORT}/0"
    socketio.init_app(app, message_queue=socketio_redis_url)
    app.logger.info('Socket.IO initialized with Redis message queue')
except Exception as e:
    app.logger.warning(f'Redis cache not available, using in-memory cache: {_sanitize_redis_url(str(e))}')
    redis_cache = None
    socketio.init_app(app)
    app.logger.info('Socket.IO initialized in fallback in-memory mode')

# In-memory cache fallback for pinned announcements (60 second TTL)
_pinned_announcement_cache = TTLCache(maxsize=1, ttl=60)

mail = Mail(app)

if BYPASS_RATE_LIMIT:
    app.logger.warning('Rate limiting is BYPASSED — development mode only!')

# --- Performance caching (in-memory with TTL) ---
# Profile stats cache: stores post/comment counts per user (30 second TTL)
profile_stats_cache = TTLCache(maxsize=256, ttl=30)
# Profile posts cache: stores paginated posts per user (30 second TTL)
profile_posts_cache = TTLCache(maxsize=256, ttl=30)
# View post related posts cache (2 minute TTL)
related_posts_cache = TTLCache(maxsize=128, ttl=120)
# View post comment stats cache (30 second TTL)
post_comment_stats_cache = TTLCache(maxsize=256, ttl=30)
# Community stats cache for home page (60 second TTL)
community_stats_cache = TTLCache(maxsize=1, ttl=60)
# Blog feed cache (60 second TTL - balanced freshness/performance)
blog_feed_cache = TTLCache(maxsize=32, ttl=60)
# User loader cache - CRITICAL for performance (30 second TTL)
# This caches user objects to avoid DB query on every single request
user_loader_cache = TTLCache(maxsize=512, ttl=30)
# Weekly winners cache: stores the most recent winners (1 hour TTL)
weekly_winners_cache = TTLCache(maxsize=1, ttl=3600)




# MongoDB connection with connection pooling for better performance
# maxPoolSize: Maximum number of connections in the pool
# minPoolSize: Minimum number of connections to maintain
# serverSelectionTimeoutMS: How long to wait for server selection
client = MongoClient(
    get_env_variable('MONGODB_CONNECTION'),
    maxPoolSize=20,  # Increased pool size for 4GB RAM VPS with 16 workers
    minPoolSize=4,   # Keep minimum connections ready
    serverSelectionTimeoutMS=5000,  # 5 second timeout
    connectTimeoutMS=10000,  # 10 second connection timeout
    socketTimeoutMS=30000,   # 30 second socket timeout
)
db = client['echowithin_db']
users_conf = db['users']
posts_conf = db['posts']
logs_conf = db['logs']
auth_conf = db['auth']
announcements_conf = db['announcements']
comments_conf = db['comments']
personal_posts_conf = db['personal_posts']
note_shares_conf = db['note_shares']
note_versions_conf = db['note_versions']
note_discussions_conf = db['note_discussions']
note_wishes_conf = db['note_wishes']
push_subscriptions_conf = db['push_subscriptions']
revoked_push_endpoints_conf = db['revoked_push_endpoints']
fcm_tokens_conf = db['fcm_tokens']  # FCM tokens for native app push notifications
direct_messages_conf = db['direct_messages']
newsletter_conf = db['newsletter_subs']
email_suppressions_conf = db['email_suppressions']  # opted-out addresses (normalized) that must never be emailed
user_post_views_conf = db['user_post_views']
unlock_notifications_conf = db['unlock_notifications']
weekly_winners_conf = db['weekly_winners']
app_tokens_conf = db['app_tokens']  # Persistent auth tokens for native app session revival
app_updates_conf = db['app_updates']

# --- Forms (public share-link data collection) ---
forms_conf = db['forms']
form_responses_conf = db['form_responses']

# --- Game Lobbies (2+ players, anytime — poll/trivia/wyr/ttal/story/caption) ---
game_sessions_conf = db['game_sessions']
game_votes_conf = db['game_votes']
game_submissions_conf = db['game_submissions']  # TTAL statements, captions

# --- 2D Arcade Leaderboards ---
arcade_leaderboards_conf = db['arcade_leaderboards']
try:
    arcade_leaderboards_conf.create_index([('game', 1), ('category', 1), ('period_key', 1), ('score', -1)])
    arcade_leaderboards_conf.create_index([('user_id', 1), ('game', 1), ('category', 1), ('period_key', 1)])
except Exception as e:
    app.logger.warning(f"arcade_leaderboards index creation deferred or failed: {e}")

# --- Match History & Player Stats ---
game_match_history_conf = db['game_match_history']
player_stats_conf = db['player_stats']
bond_h2h_records_conf = db['bond_h2h_records']
community_tournaments_conf = db['community_tournaments']
try:
    game_match_history_conf.create_index([('created_at', -1)])
    game_match_history_conf.create_index([('players.user_id', 1), ('game', 1), ('created_at', -1)])
    game_match_history_conf.create_index([('bond_id', 1), ('game', 1)], sparse=True)
    game_match_history_conf.create_index([('tournament_id', 1)], sparse=True)
    # Idempotency: one history row per match_key. Sparse keeps legacy rows
    # (which have no match_key) valid.
    game_match_history_conf.create_index([('match_key', 1)], unique=True, sparse=True)
    player_stats_conf.create_index([('user_id', 1), ('game', 1)], unique=True)
    player_stats_conf.create_index([('game', 1), ('elo', -1)])
    bond_h2h_records_conf.create_index([('bond_id', 1), ('game', 1)], unique=True)
    community_tournaments_conf.create_index([('community_id', 1), ('status', 1)])
except Exception as e:
    app.logger.warning(f"game stats index creation deferred or failed: {e}")

# --- User Login Sessions (Active Sessions & Login History) ---
user_sessions_conf = db['user_sessions']
try:
    user_sessions_conf.create_index('user_id')
    user_sessions_conf.create_index('session_token', unique=True)
    user_sessions_conf.create_index('last_active', expireAfterSeconds=30 * 24 * 3600)  # Auto-expire after 30 days
except Exception as e:
    app.logger.warning(f"user_sessions index creation deferred or failed: {e}")

# Sync update manifest between DB and static file on startup
# Keeps the latest version (by versionCode) in both places
def sync_update_manifest():
    try:
        import json
        import os

        # 1. Load DB manifest
        db_manifest = app_updates_conf.find_one({'key': 'latest'}) or {}
        db_code = db_manifest.get('versionCode', 0)

        # 2. Load static file manifest
        static_path = os.path.join(app.static_folder, 'update-manifest.json')
        static_code = 0
        static_manifest = {}
        if os.path.exists(static_path):
            try:
                with open(static_path, 'r', encoding='utf-8') as f:
                    static_manifest = json.load(f)
                static_code = static_manifest.get('versionCode', 0)
            except Exception as e:
                app.logger.warning(f"Failed to read static update manifest: {e}")

        # 3. Compare and sync to latest
        if static_code > db_code:
            # Static is newer -> write to DB
            if static_manifest:
                app_updates_conf.update_one(
                    {'key': 'latest'},
                    {'$set': {
                        'versionCode': static_manifest.get('versionCode'),
                        'versionName': static_manifest.get('versionName'),
                        'apkUrl': static_manifest.get('apkUrl'),
                        'changelog': static_manifest.get('changelog', ''),
                        'sha256': static_manifest.get('sha256', '')
                    }},
                    upsert=True
                )
                app.logger.info(f"Update manifest synced: static v{static_manifest.get('versionName')} (code {static_code}) -> DB")
        elif db_code > static_code:
            # DB is newer -> write to static file
            if db_manifest:
                try:
                    with open(static_path, 'w', encoding='utf-8') as f:
                        json.dump({
                            'versionCode': db_manifest.get('versionCode'),
                            'versionName': db_manifest.get('versionName'),
                            'apkUrl': db_manifest.get('apkUrl'),
                            'changelog': db_manifest.get('changelog', ''),
                            'sha256': db_manifest.get('sha256', '')
                        }, f, indent=2)
                    app.logger.info(f"Update manifest synced: DB v{db_manifest.get('versionName')} (code {db_code}) -> static")
                except Exception as e:
                    app.logger.warning(f"Failed to write static update manifest: {e}")
        elif db_code > 0:
            app.logger.info(f"Update manifest in sync: v{db_manifest.get('versionName')} (code {db_code})")
    except Exception as e:
        app.logger.warning(f"Update manifest sync failed: {e}")

sync_update_manifest()

# --- Community Notes Collections ---
communities_conf = db['communities']
circles_conf = db['circles']
circle_posts_conf = db['circle_posts']
circle_invites_conf = db['circle_invites']
circle_requests_conf = db['circle_requests']
circle_messages_conf = db['circle_messages']
circle_media_conf = db['circle_media']
community_notes_conf = db['community_notes']
community_reactions_conf = db['community_reactions']
community_reports_conf = db['community_reports']
post_reports_conf = db['post_reports']
community_challenges_conf = db['community_challenges']
community_polls_conf = db['community_polls']
community_poll_votes_conf = db['community_poll_votes']
community_resources_conf = db['community_resources']
community_checkins_conf = db['community_checkins']
community_premium_vouchers_conf = db['community_premium_vouchers']
community_memberships_conf = db['community_memberships']

# --- Direct Messaging Performance Indexes ---
direct_messages_conf.create_index([('sender_id', 1), ('recipient_id', 1), ('timestamp', -1)])
direct_messages_conf.create_index([('recipient_id', 1), ('is_read', 1)])
direct_messages_conf.create_index([('recipient_id', 1), ('timestamp', -1)])
direct_messages_conf.create_index([('sender_id', 1), ('timestamp', -1)])

# --- DM Permissions (Message Request System) ---
dm_permissions_conf = db['dm_permissions']
dm_permissions_conf.create_index([('requester_id', 1), ('target_id', 1)], unique=True)
dm_permissions_conf.create_index([('target_id', 1), ('status', 1)])

# --- Scheduled Messages ---
scheduled_messages_conf = db['scheduled_messages']
scheduled_messages_conf.create_index([('scheduled_at', 1), ('status', 1)])
scheduled_messages_conf.create_index([('sender_id', 1), ('status', 1)])

# --- Note Attachments (images & voice notes on shared/collaborative notes) ---
note_attachments_conf = db['note_attachments']
note_attachments_conf.create_index([('note_id', 1), ('created_at', 1)])

# --- Comment Votes ---
comment_votes_conf = db['comment_votes']
comment_votes_conf.create_index([('comment_id', 1), ('user_id', 1)], unique=True)

# --- Activities (notifications feed) ---
activities_conf = db['activities']
activities_conf.create_index([('user_id', 1), ('created_at', -1)])
activities_conf.create_index([('user_id', 1), ('is_read', 1)])

# --- Activity read-state (used by the Android 'mark all as read' button) ---
# One row per (user, comment) or (user, note_version) that the device has
# marked as read. `read_at` is null while the row is unacknowledged so
# `update_many({'read_at': None}, {'$set': {'read_at': now}})` can flip them
# in a single round-trip.
activity_read_conf = db['activity_read']
activity_read_conf.create_index([('user_id', 1), ('comment_id', 1)], unique=True, sparse=True)
activity_read_conf.create_index([('user_id', 1), ('read_at', 1)])

account_deletions_conf = db['account_deletions']
account_deletions_conf.create_index([('deleted_at', -1)])

# --- Cookie / marketing consent records (DPA accountability evidence) ---
consent_records_conf = db['consent_records']
try:
    consent_records_conf.create_index([('user_id', 1), ('created_at', -1)])
    consent_records_conf.create_index('created_at', expireAfterSeconds=730 * 24 * 3600)  # keep 2 years
except Exception as e:
    app.logger.warning(f"consent_records index creation deferred or failed: {e}")

# --- Whisper Mode Collections ---
whisper_sessions_conf = db['whisper_sessions']
whisper_sessions_conf.create_index([('initiator_id', 1), ('status', 1)])
whisper_sessions_conf.create_index([('recipient_id', 1), ('status', 1)])
whisper_sessions_conf.create_index('expires_at', expireAfterSeconds=86400)  # cleanup 24h after expiry

whisper_messages_conf = db['whisper_messages']
whisper_messages_conf.create_index([('session_id', 1), ('timestamp', 1)])
whisper_messages_conf.create_index('expires_at', expireAfterSeconds=0)  # auto-delete at expires_at

# --- Bonds Collections ---
bonds_conf = db['bonds']
bonds_conf.create_index([('user_a_id', 1), ('user_b_id', 1), ('status', 1)])
bonds_conf.create_index([('user_a_id', 1), ('status', 1)])
bonds_conf.create_index([('user_b_id', 1), ('status', 1)])
bonds_conf.create_index('requested_by')

bond_goals_conf = db['bond_goals']
bond_goals_conf.create_index([('bond_id', 1), ('status', 1)])
bond_goals_conf.create_index([('bond_id', 1), ('created_at', -1)])

bond_journal_conf = db['bond_journal']
bond_journal_conf.create_index([('bond_id', 1), ('created_at', -1)])

bond_moods_conf = db['bond_moods']
bond_moods_conf.create_index([('bond_id', 1), ('date', 1), ('user_id', 1)], unique=True)

bond_qotd_conf = db['bond_qotd']
bond_qotd_conf.create_index([('bond_id', 1), ('date', 1)], unique=True)

bond_habits_conf = db['bond_habits']
bond_habits_conf.create_index([('bond_id', 1), ('archived', 1)])

bond_countdowns_conf = db['bond_countdowns']
bond_countdowns_conf.create_index([('bond_id', 1), ('archived', 1)])

# --- Bond Shared Calendar (Aggregated & Custom Events) ---
bond_events_conf = db['bond_events']
bond_events_conf.create_index([('bond_id', 1), ('start_date', 1), ('archived', 1)])
bond_events_conf.create_index([('created_by', 1)])

# --- Bond Shared Album (Photo Memories) ---
bond_album_photos_conf = db['bond_album_photos']
bond_album_photos_conf.create_index([('bond_id', 1), ('uploaded_at', -1)])
bond_album_music_conf = db['bond_album_music']
bond_album_music_conf.create_index([('bond_id', 1), ('uploaded_at', -1)])

# --- Bond Bucket List ---
bond_bucketlist_conf = db['bond_bucketlist']
bond_bucketlist_conf.create_index([('bond_id', 1), ('status', 1)])

# --- Bond Media Recommendations ---
bond_recommendations_conf = db['bond_recommendations']
bond_recommendations_conf.create_index([('bond_id', 1), ('created_at', -1)])

# --- Bond Quick Pulse (anytime check-in) ---
bond_pulses_conf = db['bond_pulses']
bond_pulses_conf.create_index([('bond_id', 1), ('created_at', -1)])

# --- Community Question Bank (AI-generated QotD reuse across bonds) ---
community_questions_conf = db['community_questions']
community_questions_conf.create_index('bond_type')
community_questions_conf.create_index('question_hash', unique=True)

# Soft-delete for DMs — one row per (user, partner) means user hid the chat
hidden_chats_conf = db['hidden_chats']
hidden_chats_conf.create_index([('user_id', 1), ('partner_id', 1)], unique=True)

deleted_items_conf = db['deleted_items']
deleted_items_conf.create_index('expires_at', expireAfterSeconds=0)

# --- Private Vault (PIN-protected encrypted media storage) ---
vault_items_conf = db['vault_items']
vault_items_conf.create_index([('user_id', 1), ('created_at', -1)])

# --- Paystack payment grants (idempotency + audit for premium activation) ---
payment_grants_conf = db['payment_grants']
payment_grants_conf.create_index('reference', unique=True)
payment_grants_conf.create_index('user_id')

# In-memory tracker for active chat views (user_id -> set of partner_ids they're viewing)
# Used to suppress push notifications when recipient is already in the chat
active_chat_views = {}
# Map of socket sid to chat view metadata: sid -> {'user_id': str, 'partner_id': str}
# Prevents multi-tab / game disconnects from evicting primary chat presence.
sid_chat_views = {}

# In-memory tracker for shared note viewers (share_id -> {user_id: {name, avatar, id}})
# Used for real-time "Studying Now" presence avatars
active_note_viewers = {}

# In-memory edit locks for shared notes (share_id -> {user_id, user_name, timestamp})
# Prevents concurrent editing conflicts during Bible study sessions
note_locks = {}

# In-memory game lobby presence (lobby_id -> {user_id: {name, avatar, id}})
# Mirrors active_note_viewers pattern — 30 max via game logic, no persistence
active_game_players = {}
try:
    import database as _db_game
    _db_game.active_game_players = active_game_players
except Exception:
    pass


# Create index for push subscriptions to ensure unique endpoints per user
push_subscriptions_conf.create_index([('user_id', 1), ('endpoint', 1)], unique=True)
revoked_push_endpoints_conf.create_index('endpoint', unique=True)
revoked_push_endpoints_conf.create_index('revoked_at', expireAfterSeconds=14 * 86400)
newsletter_conf.create_index('email', unique=True)
email_suppressions_conf.create_index('email_hash', unique=True)
users_conf.create_index('username')
user_post_views_conf.create_index([('user_id', 1), ('post_id', 1)], unique=True)
user_post_views_conf.create_index([('user_id', 1), ('last_viewed', -1)])

# Personal space performance indexes — eliminates full-collection scans
personal_posts_conf.create_index([('user_id', 1), ('created_at', -1)])
personal_posts_conf.create_index([('source_note_id', 1), ('user_id', 1)])
personal_posts_conf.create_index([('user_id', 1), ('is_locked', 1), ('created_at', -1)])
note_shares_conf.create_index([('owner_id', 1), ('note_id', 1)])

# Ensure a text index exists on the posts collection for search functionality
posts_conf.create_index([('title', 'text'), ('content', 'text')])

# --- Performance indexes for faster queries ---
# Index for reactions lookups (personalized feed)
posts_conf.create_index([('reactions.heart', 1)])
posts_conf.create_index([('reactions.wow', 1)])
# Index for author lookups
posts_conf.create_index('author_id')
# Index for timestamp sorting (most common sort)
posts_conf.create_index([('timestamp', -1)])
# Compound index for tag filtering with timestamp sort
posts_conf.create_index([('tags', 1), ('timestamp', -1)])
# Index for comments lookups by post slug
comments_conf.create_index('post_slug')
# Index for comments by author
comments_conf.create_index('author_id')
# Compound index for engagement-based sorting (hot/top posts)
posts_conf.create_index([('likes_count', -1), ('timestamp', -1)])
posts_conf.create_index([('view_count', -1)])
# Compound index for view dedup checks in logs (type + post_id + user_identifier + timestamp)
logs_conf.create_index([('type', 1), ('post_id', 1), ('user_identifier', 1), ('timestamp', -1)])
# Index for note versions and discussions
note_versions_conf.create_index([('note_id', 1), ('created_at', -1)])
note_discussions_conf.create_index([('share_id', 1), ('created_at', -1)])
# TTL index to auto-expire app tokens after 90 days
app_tokens_conf.create_index('created_at', expireAfterSeconds=90*24*3600)
# Unique 'token' index MUST be sparse: new app tokens store only a hash
# (no plaintext 'token' field). A non-sparse unique index indexes missing
# fields as null, so only ONE hash-only token could ever be inserted
# (E11000 duplicate key { token: null }). Sparse exempts hash-only docs
# while still enforcing uniqueness among legacy plaintext tokens.
try:
    _tok_indexes = {idx['name']: idx for idx in app_tokens_conf.list_indexes()}
    _tok_old = _tok_indexes.get('token_1')
    if _tok_old and not _tok_old.get('sparse'):
        app_tokens_conf.drop_index('token_1')
except Exception:
    pass
app_tokens_conf.create_index('token', unique=True, sparse=True)
# Enforce uniqueness on the hashed token for hash-only app tokens.
try:
    app_tokens_conf.create_index('token_hash', unique=True, sparse=True)
except Exception:
    pass
app_tokens_conf.create_index('user_id')

# --- Community Notes Performance Indexes ---
communities_conf.create_index('admin_id')
communities_conf.create_index('invite_code', unique=True, sparse=True)
communities_conf.create_index([('members', 1)])
circles_conf.create_index([('members', 1)])
circles_conf.create_index([('owner_id', 1), ('updated_at', -1)])
circle_posts_conf.create_index([('circle_id', 1), ('created_at', -1)])
circle_invites_conf.create_index('token_hash', unique=True)
circle_requests_conf.create_index([('circle_id', 1), ('status', 1), ('created_at', -1)])
circle_requests_conf.create_index([('circle_id', 1), ('user_id', 1)], unique=True)
circle_messages_conf.create_index([('circle_id', 1), ('created_at', -1)])
circle_media_conf.create_index([('circle_id', 1), ('created_at', -1)])
community_notes_conf.create_index([('community_id', 1), ('created_at', -1)])
community_notes_conf.create_index([('community_id', 1), ('score', -1)])
community_notes_conf.create_index('author_id')
community_reactions_conf.create_index([('note_id', 1), ('user_id', 1)], unique=True)
community_reactions_conf.create_index([('note_id', 1)])
community_reports_conf.create_index([('community_id', 1), ('status', 1)])
community_reports_conf.create_index('reporter_id')
post_reports_conf.create_index([('post_id', 1), ('status', 1)])
post_reports_conf.create_index('reporter_id')
post_reports_conf.create_index('created_at')
# One report per user per post — prevents spam + race duplicates (AUDIT F1/F2).
post_reports_conf.create_index([('post_id', 1), ('reporter_id', 1)], unique=True)
community_challenges_conf.create_index([('community_id', 1), ('status', 1)])
community_polls_conf.create_index([('community_id', 1), ('status', 1), ('created_at', -1)])
community_poll_votes_conf.create_index([('poll_id', 1), ('user_id', 1)], unique=True)
community_resources_conf.create_index([('community_id', 1), ('created_at', -1)])
community_checkins_conf.create_index([('community_id', 1), ('created_at', -1)])
community_premium_vouchers_conf.create_index('code', unique=True)
community_premium_vouchers_conf.create_index([('community_id', 1), ('active', 1)])

# --- Forms ---
forms_conf.create_index('share_id', unique=True, sparse=True)
forms_conf.create_index([('owner_id', 1), ('created_at', -1)])
form_responses_conf.create_index([('form_id', 1), ('submitted_at', -1)])
form_responses_conf.create_index([('share_id', 1), ('submitted_at', -1)])

# --- Game Lobbies (2+ players, anytime) ---
game_sessions_conf.create_index('lobby_id', unique=True, sparse=True)
game_sessions_conf.create_index('pin', sparse=True)
game_sessions_conf.create_index([('host_id', 1), ('created_at', -1)])
game_sessions_conf.create_index([('circle_id', 1), ('created_at', -1)])
game_sessions_conf.create_index('expires_at', expireAfterSeconds=0)
# NOTE: Not unique — TTAL guesses create multiple docs per user per lobby.
# Application-level duplicate checks handle poll/trivia/wyr one-vote-per-user.
try:
    game_votes_conf.drop_index('lobby_id_1_user_id_1')
except Exception:
    pass
game_votes_conf.create_index([('lobby_id', 1), ('user_id', 1)])
game_votes_conf.create_index([('lobby_id', 1), ('submitted_at', -1)])
# Exactly-once votes: one poll/trivia/caption vote per identity per question.
# Implemented as a fingerprint field (vote_fp) so the partial index needs no
# $exists:false (rejected by Mongo) and legacy/TTAL docs without the field
# stay unconstrained. TTAL guesses never set vote_fp (multi-doc by design).
# NOTE: creation fails if duplicates already exist — dedupe first in prod;
# the app must keep booting, so failures only warn (see TESTING/BUGS.md BUG-015).
try:
    game_votes_conf.create_index('vote_fp', unique=True, name='game_votes_fp_unique',
                                 partialFilterExpression={'vote_fp': {'$exists': True}})
except Exception as _vfp_e:
    app.logger.warning('unique vote_fp index not created: %s', _vfp_e)
game_submissions_conf.create_index([('lobby_id', 1), ('user_id', 1), ('type', 1)], unique=True)
game_submissions_conf.create_index([('lobby_id', 1), ('type', 1)])

# --- Performance: Additional compound indexes for common query patterns ---
comments_conf.create_index([('post_slug', 1), ('is_deleted', 1), ('created_at', -1)])
comments_conf.create_index([('parent_id', 1), ('author_id', 1)])
posts_conf.create_index([('is_pinned', 1), ('pinned_at', -1)])
unlock_notifications_conf.create_index([('owner_id', 1), ('unlocked_at', -1)])
note_shares_conf.create_index('share_id', unique=True, sparse=True)
note_wishes_conf.create_index([('share_id', 1), ('created_at', 1)])

# Populate database module globals so other modules can import them
database.client = client
database.db = db
database.users_conf = users_conf
database.posts_conf = posts_conf
database.logs_conf = logs_conf
database.auth_conf = auth_conf
database.announcements_conf = announcements_conf
database.comments_conf = comments_conf
database.personal_posts_conf = personal_posts_conf
database.note_shares_conf = note_shares_conf
database.note_versions_conf = note_versions_conf
database.note_discussions_conf = note_discussions_conf
database.note_wishes_conf = note_wishes_conf
database.push_subscriptions_conf = push_subscriptions_conf
database.revoked_push_endpoints_conf = revoked_push_endpoints_conf
database.fcm_tokens_conf = fcm_tokens_conf
database.direct_messages_conf = direct_messages_conf
database.newsletter_conf = newsletter_conf
database.email_suppressions_conf = email_suppressions_conf
database.user_post_views_conf = user_post_views_conf
database.unlock_notifications_conf = unlock_notifications_conf
database.weekly_winners_conf = weekly_winners_conf
database.app_tokens_conf = app_tokens_conf
database.user_sessions_conf = user_sessions_conf
database.app_updates_conf = app_updates_conf
database.communities_conf = communities_conf
database.circles_conf = circles_conf
database.circle_posts_conf = circle_posts_conf
database.circle_invites_conf = circle_invites_conf
database.circle_requests_conf = circle_requests_conf
database.circle_messages_conf = circle_messages_conf
database.circle_media_conf = circle_media_conf
database.community_notes_conf = community_notes_conf
database.community_reactions_conf = community_reactions_conf
database.community_reports_conf = community_reports_conf
database.post_reports_conf = post_reports_conf
database.community_challenges_conf = community_challenges_conf
database.community_polls_conf = community_polls_conf
database.community_poll_votes_conf = community_poll_votes_conf
database.community_resources_conf = community_resources_conf
database.community_checkins_conf = community_checkins_conf
database.community_premium_vouchers_conf = community_premium_vouchers_conf
database.community_memberships_conf = community_memberships_conf
database.dm_permissions_conf = dm_permissions_conf
database.scheduled_messages_conf = scheduled_messages_conf
database.note_attachments_conf = note_attachments_conf
database.comment_votes_conf = comment_votes_conf
database.activities_conf = activities_conf
database.activity_read_conf = activity_read_conf
database.account_deletions_conf = account_deletions_conf
database.consent_records_conf = consent_records_conf
database.whisper_sessions_conf = whisper_sessions_conf
database.whisper_messages_conf = whisper_messages_conf
database.bonds_conf = bonds_conf
database.bond_goals_conf = bond_goals_conf
database.bond_journal_conf = bond_journal_conf
database.bond_moods_conf = bond_moods_conf
database.bond_qotd_conf = bond_qotd_conf
database.bond_habits_conf = bond_habits_conf
database.bond_countdowns_conf = bond_countdowns_conf
database.bond_events_conf = bond_events_conf
database.bond_album_photos_conf = bond_album_photos_conf
database.bond_album_music_conf = bond_album_music_conf
database.bond_bucketlist_conf = bond_bucketlist_conf
database.bond_recommendations_conf = bond_recommendations_conf
database.bond_pulses_conf = bond_pulses_conf
database.hidden_chats_conf = hidden_chats_conf
database.forms_conf = forms_conf
database.form_responses_conf = form_responses_conf
database.game_sessions_conf = game_sessions_conf
database.game_votes_conf = game_votes_conf
database.game_submissions_conf = game_submissions_conf
database.arcade_leaderboards_conf = arcade_leaderboards_conf
database.game_match_history_conf = game_match_history_conf
database.player_stats_conf = player_stats_conf
database.bond_h2h_records_conf = bond_h2h_records_conf
database.community_tournaments_conf = community_tournaments_conf


# --- Match History Recording & ELO ---
GAMES_WITH_MATCH_TRACKING = ('tic_tac_toe', 'connect_four', 'dots_and_boxes', 'ping_pong', 'slime_volleyball',
                             'gomoku', 'whack_a_mole', 'air_hockey', 'memory_match')
ELO_DEFAULT = 1200
ELO_FLOOR = 100

def _calc_elo(player_elo, opponent_elo, score, total_matches):
    """Calculate new ELO rating. score: 1.0=win, 0.5=draw, 0.0=loss."""
    k = 32 if total_matches < 30 else 16
    expected = 1.0 / (1.0 + 10 ** ((opponent_elo - player_elo) / 400.0))
    new_elo = player_elo + k * (score - expected)
    return max(ELO_FLOOR, round(new_elo))


def record_match_result(game, room_id, players, winner_id, score=None, metadata=None,
                        bond_id=None, tournament_id=None, duration_secs=None,
                        match_key=None, match_no=None):
    """Record a completed 1v1 match: history, per-game stats, ELO, and optionally bond H2H.

    Args:
        game: str – game identifier (e.g. 'tic_tac_toe')
        room_id: str – the room/match identifier
        players: list of dicts [{'user_id': str, 'username': str, 'side': str}, ...]
        winner_id: str or None (None = draw)
        score: dict – game-specific score data
        metadata: dict – extra info (difficulty, mode, etc.)
        bond_id: str or None – if this was a bond challenge
        tournament_id: str or None – if this was a tournament match
        duration_secs: int or None
        match_key: str or None – stable idempotency key for this exact match
            (e.g. 'slime_volleyball:<room>:<match_no>'). A repeated award for
            the same key returns the existing document and changes nothing.
        match_no: int or None – per-room match counter (rematch generation).

    Returns:
        The inserted (or already existing) match document, or None on error.
    """
    if game not in GAMES_WITH_MATCH_TRACKING:
        return None
    if not players or len(players) < 2:
        return None
    # Only track authenticated users
    if not all(p.get('user_id') for p in players):
        return None
    # Idempotency gate: one award per match key, ever. Reconnect retries,
    # duplicate host emits and double-submits all resolve to the same doc.
    # If match_key is not passed, auto-generate a stable fallback key from
    # game + room_id + match_no to prevent duplicate key errors on the
    # match_key unique index (and to keep rematches in the same room
    # distinct — match_no is the per-room generation counter).
    if not match_key and room_id:
        match_key = f"{game}:{room_id}:{match_no or 'default'}"
    if match_key:
        try:
            existing = game_match_history_conf.find_one({'match_key': match_key})
        except Exception:
            existing = None
        if existing:
            return existing

    now_utc = datetime.datetime.now(datetime.timezone.utc)

    # Determine result from each player's perspective and compute ELO
    p1_id = players[0]['user_id']
    p2_id = players[1]['user_id']
    if p1_id == p2_id:
        return None  # same user, skip

    # Fetch current stats for ELO calculation
    p1_stats = player_stats_conf.find_one({'user_id': p1_id, 'game': game}) or {}
    p2_stats = player_stats_conf.find_one({'user_id': p2_id, 'game': game}) or {}
    p1_elo = p1_stats.get('elo', ELO_DEFAULT)
    p2_elo = p2_stats.get('elo', ELO_DEFAULT)
    p1_total = p1_stats.get('total_matches', 0)
    p2_total = p2_stats.get('total_matches', 0)

    if winner_id:
        p1_score_val = 1.0 if winner_id == p1_id else 0.0
        p2_score_val = 1.0 if winner_id == p2_id else 0.0
    else:
        p1_score_val = 0.5
        p2_score_val = 0.5

    p1_new_elo = _calc_elo(p1_elo, p2_elo, p1_score_val, p1_total)
    p2_new_elo = _calc_elo(p2_elo, p1_elo, p2_score_val, p2_total)
    elo_changes = {p1_id: p1_new_elo - p1_elo, p2_id: p2_new_elo - p2_elo}

    loser_id = None
    if winner_id:
        loser_id = p2_id if winner_id == p1_id else p1_id

    match_doc = {
        'game': game,
        'room_id': room_id,
        'players': players,
        'match_key': match_key,
        'match_no': match_no,
        'result': 'draw' if not winner_id else 'win',
        'winner_id': winner_id,
        'loser_id': loser_id,
        'score': score or {},
        'metadata': metadata or {},
        'elo_changes': elo_changes,
        'bond_id': bond_id,
        'tournament_id': tournament_id,
        'duration_secs': duration_secs,
        'created_at': now_utc
    }

    try:
        game_match_history_conf.insert_one(match_doc)
    except Exception as e:
        app.logger.error(f"Failed to record match: {e}")
        return None

    # Upsert player stats for each participant
    for p in players:
        uid = p['user_id']
        is_winner = (winner_id == uid) if winner_id else False
        is_draw = (winner_id is None)
        new_elo = p1_new_elo if uid == p1_id else p2_new_elo

        inc_fields = {'total_matches': 1}
        if is_draw:
            inc_fields['draws'] = 1
        elif is_winner:
            inc_fields['wins'] = 1
        else:
            inc_fields['losses'] = 1

        existing = player_stats_conf.find_one({'user_id': uid, 'game': game})
        old_streak = existing.get('current_streak', 0) if existing else 0
        old_best = existing.get('best_streak', 0) if existing else 0
        old_total = existing.get('total_matches', 0) if existing else 0
        old_wins = existing.get('wins', 0) if existing else 0

        if is_winner:
            new_streak = old_streak + 1 if old_streak >= 0 else 1
        elif is_draw:
            new_streak = 0
        else:
            new_streak = old_streak - 1 if old_streak <= 0 else -1

        new_best = max(old_best, new_streak)
        new_total_wins = old_wins + (1 if is_winner else 0)
        new_total_m = old_total + 1
        new_win_rate = round(new_total_wins / new_total_m, 3) if new_total_m > 0 else 0.0

        player_stats_conf.update_one(
            {'user_id': uid, 'game': game},
            {
                '$inc': inc_fields,
                '$set': {
                    'username': p.get('username', 'Unknown'),
                    'elo': new_elo,
                    'current_streak': new_streak,
                    'best_streak': new_best,
                    'win_rate': new_win_rate,
                    'last_played_at': now_utc,
                    'updated_at': now_utc
                },
                '$setOnInsert': {'created_at': now_utc}
            },
            upsert=True
        )

    # Auto-detect bond when both players are bond partners but joined outside
    # a bond challenge (e.g. via the games page or matchmaking).
    if not bond_id:
        try:
            auto_bond = bonds_conf.find_one({
                'status': 'active',
                '$or': [
                    {'user_a_id': ObjectId(p1_id), 'user_b_id': ObjectId(p2_id)},
                    {'user_a_id': ObjectId(p2_id), 'user_b_id': ObjectId(p1_id)}
                ]
            }, {'_id': 1})
            if auto_bond:
                bond_id = str(auto_bond['_id'])
        except Exception as e:
            app.logger.warning(f"Bond auto-detect failed for match {room_id}: {e}")

    # Upsert bond head-to-head if bond_id is known (explicit or auto-detected)
    if bond_id:
        try:
            bond_oid = ObjectId(bond_id)
            h2h = bond_h2h_records_conf.find_one({'bond_id': bond_oid, 'game': game})
            if not h2h:
                bond_h2h_records_conf.insert_one({
                    'bond_id': bond_oid,
                    'game': game,
                    'user_a_id': p1_id,
                    'user_b_id': p2_id,
                    'user_a_wins': 1 if winner_id == p1_id else 0,
                    'user_b_wins': 1 if winner_id == p2_id else 0,
                    'draws': 1 if not winner_id else 0,
                    'total_matches': 1,
                    'last_played_at': now_utc
                })
            else:
                inc_h2h = {'total_matches': 1}
                if not winner_id:
                    inc_h2h['draws'] = 1
                elif winner_id == str(h2h.get('user_a_id', '')):
                    inc_h2h['user_a_wins'] = 1
                else:
                    inc_h2h['user_b_wins'] = 1
                bond_h2h_records_conf.update_one(
                    {'_id': h2h['_id']},
                    {'$inc': inc_h2h, '$set': {'last_played_at': now_utc}}
                )
        except Exception as e:
            app.logger.error(f"Failed to update bond H2H: {e}")

    return match_doc

def purge_guest_user_data(guest_id_str):
    """Purge all ephemeral data for a guest tour session.

    Covers guest-keyed records AND demo-partner/bond-scoped records seeded by
    the tour (goal/journal/habit/DMs are created under the partner's id), so no
    encrypted tour residue survives in the database.
    """
    try:
        g_oid = safe_object_id(guest_id_str)
        if not g_oid:
            return
        user_doc = users_conf.find_one({'_id': g_oid, 'is_guest': True})
        if not user_doc:
            return

        # 0. Clear in-memory & Redis user loader caches
        user_loader_cache.pop(f"user:{guest_id_str}", None)
        if redis_cache:
            try:
                redis_cache.delete(f"last_active:{guest_id_str}")
            except Exception:
                pass
        
        # 1. Notes, shares & version history
        personal_posts_conf.delete_many({'user_id': g_oid})
        note_shares_conf.delete_many({'$or': [{'owner_id': g_oid}, {'user_id': g_oid}]})
        note_versions_conf.delete_many({'$or': [{'content_owner_id': g_oid}, {'editor_id': g_oid}]})
        
        # 2. Bonds & partner data (demo partner is ephemeral too)
        bonds = list(bonds_conf.find({'$or': [{'user_a_id': g_oid}, {'user_b_id': g_oid}]}))
        partner_ids = []
        for b in bonds:
            p_id = b['user_b_id'] if b['user_a_id'] == g_oid else b['user_a_id']
            if users_conf.find_one({'_id': p_id, 'is_demo_bot': True}, {'_id': 1}):
                partner_ids.append(p_id)
                users_conf.delete_one({'_id': p_id, 'is_demo_bot': True})
            user_loader_cache.pop(f"user:{str(p_id)}", None)

        bond_ids = [b['_id'] for b in bonds]
        if bond_ids:
            by_bond = {'bond_id': {'$in': bond_ids}}
            bond_goals_conf.delete_many(by_bond)
            bond_journal_conf.delete_many(by_bond)
            bond_moods_conf.delete_many(by_bond)
            bond_qotd_conf.delete_many(by_bond)
            bond_habits_conf.delete_many(by_bond)
            bond_countdowns_conf.delete_many(by_bond)
            bond_events_conf.delete_many(by_bond)
            bond_album_photos_conf.delete_many(by_bond)
            bond_album_music_conf.delete_many(by_bond)
            bond_bucketlist_conf.delete_many(by_bond)
            bond_recommendations_conf.delete_many(by_bond)
            bond_pulses_conf.delete_many(by_bond)

        bonds_conf.delete_many({'$or': [{'user_a_id': g_oid}, {'user_b_id': g_oid}]})
        bond_goals_conf.delete_many({'proposed_by': g_oid})
        bond_journal_conf.delete_many({'user_id': g_oid})
        bond_moods_conf.delete_many({'user_id': g_oid})
        bond_habits_conf.delete_many({'created_by': g_oid})
        bond_countdowns_conf.delete_many({'created_by': g_oid})
        bond_events_conf.delete_many({'created_by': g_oid})
        bond_album_photos_conf.delete_many({'uploaded_by': g_oid})
        bond_bucketlist_conf.delete_many({'proposed_by': g_oid})
        bond_recommendations_conf.delete_many({'recommended_by': g_oid})
        bond_pulses_conf.delete_many({'user_id': g_oid})

        # 3. Messages & Communities (guest- and demo-partner-keyed)
        ids_or = [{'sender_id': g_oid}, {'recipient_id': g_oid},
                  {'sender_id': {'$in': partner_ids}}, {'recipient_id': {'$in': partner_ids}}]
        direct_messages_conf.delete_many({'$or': ids_or})
        dm_permissions_conf.delete_many({'$or': [
            {'requester_id': g_oid}, {'target_id': g_oid},
            {'requester_id': {'$in': partner_ids}}, {'target_id': {'$in': partner_ids}},
        ]})
        community_memberships_conf.delete_many({'user_id': g_oid})

        # Demo partner's own records (bot user doc already removed above)
        for p_id in partner_ids:
            personal_posts_conf.delete_many({'user_id': p_id})
            note_shares_conf.delete_many({'$or': [{'owner_id': p_id}, {'user_id': p_id}]})
            note_versions_conf.delete_many({'$or': [{'content_owner_id': p_id}, {'editor_id': p_id}]})

        # Whisper (self-destructing chat) sessions between guest/partner
        w_or = [{'initiator_id': g_oid}, {'recipient_id': g_oid}]
        if partner_ids:
            w_or += [{'initiator_id': {'$in': partner_ids}}, {'recipient_id': {'$in': partner_ids}}]
        w_sessions = list(whisper_sessions_conf.find({'$or': w_or}, {'_id': 1}))
        w_ids = [s['_id'] for s in w_sessions]
        if w_ids:
            whisper_messages_conf.delete_many({'session_id': {'$in': w_ids}})
            whisper_sessions_conf.delete_many({'_id': {'$in': w_ids}})
        whisper_messages_conf.delete_many({'sender_id': guest_id_str})

        # 4. User record
        users_conf.delete_one({'_id': g_oid})
        consent_records_conf.delete_many({'user_id': g_oid})
        app.logger.info(f"Purged guest tour session: {guest_id_str}")
    except Exception as e:
        app.logger.error(f"Error purging guest user data: {e}")


def cleanup_expired_guest_sessions():
    """Background cleanup for guest sessions older than 20 minutes."""
    try:
        now = datetime.datetime.now(datetime.timezone.utc)
        twenty_mins_ago = now - datetime.timedelta(minutes=20)

        # Query for expired guest sessions with guest_expires_at <= now
        expired_guests = list(users_conf.find(
            {'is_guest': True, 'guest_expires_at': {'$exists': True, '$ne': None, '$lt': now}},
            {'_id': 1}
        ))
        # Fallback query: guests missing guest_expires_at created > 20 mins ago
        orphaned_guests = list(users_conf.find(
            {'is_guest': True, 'guest_expires_at': None, 'join_date': {'$lt': twenty_mins_ago}},
            {'_id': 1}
        ))

        all_expired_ids = set(str(g['_id']) for g in (expired_guests + orphaned_guests))
        for guest_id_str in all_expired_ids:
            purge_guest_user_data(guest_id_str)
        
        if all_expired_ids:
            app.logger.info(f"Purged {len(all_expired_ids)} expired guest session(s).")
    except Exception as e:
        app.logger.error(f"Error during expired guest cleanup: {e}")
database.deleted_items_conf = deleted_items_conf
database.vault_items_conf = vault_items_conf
database.payment_grants_conf = payment_grants_conf
database.redis_cache = redis_cache

# --- Encryption utilities for personal notes ---
# v2: Per-user key derivation with increased iterations (OWASP 2024 recommendation).
# Backward-compatible: falls back to v1 global key for notes encrypted before the upgrade.



# --- Community Encryption Utilities ---



# --- Typesense setup for fast full-text search ---
# Import Typesense client module (shared between main.py and api.py)
import typesense_client as _t
_t.start_init()

# Typesense state — always resolved from _t.<attr> to avoid stale capture at import




_last_guest_cleanup_time = 0

@app.before_request
def check_guest_expiration():
    """Ensure expired guest tour sessions are invalidated and purged immediately on any user request."""
    if current_user.is_authenticated and getattr(current_user, 'is_guest', False):
        if getattr(current_user, 'is_guest_expired', False):
            guest_id = str(current_user.id)
            logout_user()
            session.clear()
            purge_guest_user_data(guest_id)
            if request.path.startswith('/api/'):
                return jsonify({
                    'error': 'guest_session_expired',
                    'message': 'Your 20-minute guest tour session has expired.'
                }), 401
            flash('Your 20-minute interactive tour session has expired.', 'info')
            return redirect(url_for('auth.login'))


@app.before_request
def enforce_age_assurance():
    """Gate accounts that signed up without age verification (e.g. Google) until a DOB is provided."""
    if not current_user.is_authenticated:
        return
    if getattr(current_user, 'is_guest', False):
        return
    if not getattr(current_user, 'age_assurance_pending', False):
        return
    allowed_prefixes = (
        '/age-confirmation', '/logout', '/login', '/register', '/confirm/',
        '/forgot_password', '/reset_password', '/google_login', '/google_callback',
        '/parental_consent', '/mobile_auth', '/mobile_redirect', '/static/',
        '/favicon.ico', '/socket.io', '/privacy', '/terms', '/faq', '/about',
        '/api/consent', '/api/logout',
    )
    if request.path.startswith(allowed_prefixes):
        return
    if request.path.startswith('/api/'):
        return jsonify({
            'error': 'age_verification_required',
            'message': 'Please confirm your date of birth to continue.'
        }), 403
    flash('Please confirm your date of birth to continue.', 'info')
    return redirect(url_for('auth.age_confirmation'))


@app.before_request
def periodic_guest_cleanup():
    """Periodically trigger background guest session cleanup every 60 seconds on incoming web traffic."""
    global _last_guest_cleanup_time
    now_ts = time.time()
    if now_ts - _last_guest_cleanup_time > 60:
        _last_guest_cleanup_time = now_ts
        try:
            executor.submit(cleanup_expired_guest_sessions)
        except Exception:
            cleanup_expired_guest_sessions()


@app.before_request
def update_last_active():
    """Update a user's last active timestamp with debouncing (every 5 minutes) to reduce DB load."""
    # Skip high-frequency polling and background endpoints — they don't represent meaningful user activity
    # /api/notifications/unread-count is called by the service worker on push events (user may be asleep)
    # /api/push/ covers subscription status checks
    # /api/sessions covers the active sessions validation check
    if request.path.startswith(('/api/messages/unread_count', '/api/notifications/badge-counts',
                                '/api/notifications/unread-count', '/api/push/',
                                '/api/sessions', '/socket.io/', '/static/', '/favicon.ico')):
        return
    if current_user.is_authenticated:
        user_id = current_user.id
        cache_key = f"last_active:{user_id}"

        # Check if we recently updated (within 5 minutes)
        should_update = True
        if redis_cache:
            try:
                if redis_cache.exists(cache_key):
                    should_update = False
            except Exception:
                pass  # Redis error, fall through to DB check

        if not should_update:
            # Skip DB queries entirely if recently updated
            return

        # Fetch the full user document to check for ban status
        user_doc = users_conf.find_one({'_id': ObjectId(user_id)}, {'is_banned': 1})

        # If user is banned, log them out immediately.
        if user_doc and user_doc.get('is_banned'):
            logout_user()
            flash('Your account has been suspended. Please contact support.', 'danger')
            return redirect(url_for('auth.login'))

        # Update last active time and set cache to prevent frequent updates
        if user_doc:
            users_conf.update_one(
                {'_id': ObjectId(user_id)},
                {'$set': {'last_active': datetime.datetime.now(datetime.timezone.utc)}}
            )
            # Set cache key with 5 minute expiry to debounce updates
            # (5 minutes is the industry standard for "active now" — Discord, Slack, etc.)
            if redis_cache:
                try:
                    redis_cache.setex(cache_key, 300, '1')  # 300 seconds = 5 minutes
                except Exception:
                    pass


@app.before_request
def enforce_canonical_domain_and_https():
    # Skip for API calls and static assets — they're already on the canonical domain
    # and don't benefit from a redirect (saves CPU on high-frequency polling endpoints)
    if request.path.startswith(('/api/', '/static/', '/favicon.ico', '/socket.io/')):
        return

    host = request.headers.get('X-Forwarded-Host', request.host)
    scheme = request.headers.get('X-Forwarded-Proto', request.scheme)

    canonical_host = os.environ.get("CANONICAL_HOST", "echowithin.xyz")
    canonical_scheme = "https"

    needs_redirect = False

    # Fix host (remove www)
    if host != canonical_host:
        host = canonical_host
        needs_redirect = True

    # Fix scheme
    if scheme != canonical_scheme:
        scheme = canonical_scheme
        needs_redirect = True

    if needs_redirect:
        new_url = f"{scheme}://{host}{request.full_path}"
        return redirect(new_url, code=301)


@app.after_request
def add_security_headers(response):
    """Add security headers to all responses."""
    # Prevent clickjacking. Skipped for theme_view: its CSP frame-ancestors
    # supersedes X-Frame-Options, and sending both makes browsers warn it is ignored.
    if not getattr(g, 'custom_csp_applied', False):
        response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    # Prevent MIME type sniffing
    response.headers['X-Content-Type-Options'] = 'nosniff'
    # Referrer policy
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    # Permissions policy (restrict features)
    # Note: microphone is NOT blocked here so the PWA can request it for voice messages (user consent via browser prompt)
    response.headers['Permissions-Policy'] = 'geolocation=()'
    # HSTS - enforce HTTPS (1 year) with preload
    # Emit on every HTTPS response (including /api, /static, /socket.io),
    # not just when request.is_secure is set by the WSGI server, because
    # reverse-proxied requests carry the real scheme in X-Forwarded-Proto.
    effective_scheme = request.headers.get('X-Forwarded-Proto', request.scheme)
    if request.is_secure or effective_scheme == 'https':
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains; preload'
    # Content-Security-Policy — mitigates XSS, data injection, and click-jacking
    # NOTE: nonce infrastructure (g.csp_nonce, context processor, base.html nonce
    # attributes) is in place for a staged migration to nonce-based CSP.
    # Set CSP_STRICT_NONCES=true in production once ALL inline scripts in EVERY
    # template include nonce="{{ csp_nonce }}" AND inline event handlers
    # (onclick, onsubmit etc.) are replaced with addEventListener.
    _use_nonces = os.environ.get('CSP_STRICT_NONCES', '').lower() in ('1', 'true', 'yes')
    if _use_nonces:
        nonce = getattr(g, 'csp_nonce', '')
        script_src = (
            f"'self' 'nonce-{nonce}' https://cdn.socket.io https://cdn.jsdelivr.net "
            f"https://cdnjs.cloudflare.com https://js.stripe.com https://www.googletagmanager.com "
            f"https://static.cloudflareinsights.com"
        ) if nonce else (
            "'self' 'unsafe-inline' https://cdn.socket.io https://cdn.jsdelivr.net "
            "https://cdnjs.cloudflare.com https://js.stripe.com https://www.googletagmanager.com "
            "https://static.cloudflareinsights.com"
        )
    else:
        script_src = (
            "'self' 'unsafe-inline' https://cdn.socket.io https://cdn.jsdelivr.net "
            "https://cdnjs.cloudflare.com https://js.stripe.com https://www.googletagmanager.com "
            "https://static.cloudflareinsights.com"
        )
    if not getattr(g, 'custom_csp_applied', False):
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; "
            f"script-src {script_src}; "
            "worker-src 'self'; "
            "object-src 'none'; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com https://maxcdn.bootstrapcdn.com; "
            "img-src 'self' https: data: blob:; "
            "font-src 'self' https://fonts.gstatic.com https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://maxcdn.bootstrapcdn.com; "
            "media-src 'self' blob: https://res.cloudinary.com; "
            "frame-src 'self'; "
            "connect-src 'self' https://accounts.google.com https://oauth2.googleapis.com wss://echowithin.xyz https://cdn.socket.io https://cdn.jsdelivr.net https://fonts.googleapis.com https://fonts.gstatic.com https://cdnjs.cloudflare.com https://cloudflareinsights.com https://static.cloudflareinsights.com; "
            "frame-ancestors 'self'; "
            "base-uri 'self'; "
            "form-action 'self' https://accounts.google.com; "
            "upgrade-insecure-requests;"
        )

    # Prevent indexing of private/auth/interactive routes without triggering GSC blocked warnings
    noindex_paths = (
        '/admin', '/api', '/logout', '/login', '/register', '/dashboard',
        '/messages', '/personal_space', '/shared/', '/share/', '/search',
        '/profile_settings', '/reset_password', '/create_post', '/edit_post',
        '/tour', '/forgot_password', '/confirm', '/offline'
    )
    if getattr(request, 'path', '').startswith(noindex_paths):
        response.headers['X-Robots-Tag'] = 'noindex, nofollow'

    # --- Static asset caching ---
    if request.path.startswith('/static/'):
        # Immutable assets (fonts, logos, images) or versioned assets (?v=) — cache for 1 year
        if request.args.get('v') or any(request.path.endswith(ext) for ext in ('.woff', '.woff2', '.ttf', '.eot', '.png', '.ico', '.svg')):
            response.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
        else:
            # CSS/JS — cache for 1 hour, revalidate after
            response.headers['Cache-Control'] = 'public, max-age=3600, must-revalidate'

    return response


@app.after_request
def compress_response(response):
    """Compress HTML, CSS, JS, and JSON responses with gzip when supported by the client."""
    import gzip
    if (
        response.status_code < 200
        or response.status_code >= 300
        or response.direct_passthrough
        or 'Content-Encoding' in response.headers
    ):
        return response

    if app.testing:
        return response

    accept_encoding = request.headers.get('Accept-Encoding', '').lower()
    if 'gzip' not in accept_encoding:
        return response

    content_type = response.headers.get('Content-Type', '')
    if any(ct in content_type for ct in ('text/html', 'text/css', 'text/plain', 'text/xml', 'application/json', 'application/javascript', 'application/xml', 'image/svg+xml')):
        data = response.get_data()
        if len(data) >= 500:
            compressed = gzip.compress(data, compresslevel=6)
            if len(compressed) < len(data):
                response.set_data(compressed)
                response.headers['Content-Encoding'] = 'gzip'
                response.headers['Content-Length'] = len(compressed)
                response.headers['Vary'] = 'Accept-Encoding'
    return response



def invalidate_pinned_announcements_cache():
    """Invalidates the in-memory and Redis caches for pinned announcements."""
    _pinned_announcement_cache.clear()
    if redis_cache:
        try:
            redis_cache.delete('pinned_announcements')
            redis_cache.delete('pinned_announcement')
        except Exception:
            pass


@app.context_processor
def inject_pinned_announcement():
    """Makes pinned announcements available to all templates (cached for 60s).
    
    PERF: Check in-memory cache FIRST (zero-latency, per-process) before Redis.
    This saves ~1ms per request by avoiding a Redis round-trip when the cache is warm.
    Supports multiple pinned announcements, ordered by creation date descending.
    """
    cache_key = 'pinned_announcements'

    # Try in-memory cache FIRST (zero-latency)
    cached_val = _pinned_announcement_cache.get(cache_key)
    if cached_val is not None:
        docs = [] if cached_val == '__none__' else cached_val
        return dict(pinned_announcements=docs, pinned_announcement=docs[0] if docs else None)

    # Try Redis cache second
    if redis_cache:
        try:
            cached = redis_cache.get(cache_key)
            if cached:
                if cached == b'__none__' or cached == '__none__':
                    _pinned_announcement_cache[cache_key] = '__none__'
                    return dict(pinned_announcements=[], pinned_announcement=None)
                parsed = json.loads(cached)
                _pinned_announcement_cache[cache_key] = parsed
                return dict(pinned_announcements=parsed, pinned_announcement=parsed[0] if parsed else None)
        except Exception:
            pass

    # Fetch from DB (cache miss on both levels)
    cursor = announcements_conf.find({'is_pinned': True}).sort('created_at', -1)
    cache_docs = []
    for doc in cursor:
        cache_docs.append({k: str(v) if isinstance(v, ObjectId) else v for k, v in doc.items()})

    # Cache the result in both layers
    if cache_docs:
        _pinned_announcement_cache[cache_key] = cache_docs
        if redis_cache:
            try:
                redis_cache.setex(cache_key, 60, json.dumps(cache_docs, default=str))
            except Exception:
                pass
    else:
        _pinned_announcement_cache[cache_key] = '__none__'
        if redis_cache:
            try:
                redis_cache.setex(cache_key, 60, '__none__')
            except Exception:
                pass

    return dict(pinned_announcements=cache_docs, pinned_announcement=cache_docs[0] if cache_docs else None)

@app.context_processor
def inject_template_globals():
    """Makes common variables available to all templates."""
    ctx = {
        'current_year': datetime.date.today().year,
        'now': datetime.datetime.now(datetime.timezone.utc),
        'TIER_LIMITS': TIER_LIMITS,
        'PREMIUM_PRICE_KSH': PREMIUM_PRICE_KSH,
        'csp_nonce': getattr(g, 'csp_nonce', ''),
    }
    from flask import has_request_context
    if has_request_context() and current_user and getattr(current_user, 'is_authenticated', False):
        ctx['user_is_premium'] = current_user.is_premium
        ctx['user_is_trial'] = current_user.is_trial
        ctx['user_tier'] = current_user.account_tier
        ctx['trial_days_remaining'] = current_user.trial_days_remaining
        ctx['user_max_notes'] = current_user.get_limit('max_notes')
        ctx['user_max_chars'] = current_user.get_limit('max_chars_per_note')
        ctx['user_max_shares'] = current_user.get_limit('max_share_links_per_note')
        # Theme preference for dark mode
        # PERF: served from the cached User object (no DB round-trip per request)
        ctx['theme_preference'] = getattr(current_user, 'theme_preference', 'light')
    else:
        ctx['user_is_premium'] = False
        ctx['user_is_trial'] = False
        ctx['user_tier'] = 'free'
        ctx['trial_days_remaining'] = 0
        ctx['user_max_notes'] = TIER_LIMITS['free']['max_notes']
        ctx['user_max_chars'] = TIER_LIMITS['free']['max_chars_per_note']
        ctx['user_max_shares'] = TIER_LIMITS['free']['max_share_links_per_note']
    return ctx


@rq.job
def reindex_typesense_job():
    """Background job to reindex all posts into Typesense."""
    try:
        total = reindex_all_posts_to_typesense()
        app.logger.info(f'Typesense posts reindex job finished ({total} docs)')
    except Exception as e:
        app.logger.error(f'Typesense reindex job failed: {e}', exc_info=True)




@rq.job
def process_post_media(post_id_str, temp_image_paths, temp_video_path):
    """
    Background job to upload media to Cloudinary, update the post,
    and trigger subsequent jobs.
    """
    app.logger.info(f"Starting media processing job for post {post_id_str}")
    image_urls = []
    image_public_ids = []
    video_url = None
    video_public_id = None

    try:
        # 1. Resize (simple) and upload Images
        for path in temp_image_paths:
            try:
                # Resize image to max width/height while preserving aspect ratio to save bandwidth/storage
                try:
                    with Image.open(path) as im:
                        # Convert PNG with transparency to RGB if necessary for JPEG optimization
                        max_size = (1600, 1600)
                        im.thumbnail(max_size, Image.Resampling.LANCZOS)
                        # Overwrite temp file with optimized WebP version (~30% smaller than JPEG)
                        if im.mode in ("RGBA", "LA"):
                            # Preserve transparency for formats that support it
                            im.save(path, format='WEBP', quality=80, method=6)
                        else:
                            im = im.convert('RGB')
                            im.save(path, format='WEBP', quality=80, method=6)
                except Exception as ie:
                    app.logger.debug(f"Image resize/optimize skipped for {path}: {ie}")

                upload_result = cloudinary.uploader.upload(path, folder="echowithin_posts")
                url = optimize_cloudinary_url(upload_result.get('secure_url'))
                pid = upload_result.get('public_id')
                if url: image_urls.append(url)
                if pid: image_public_ids.append(pid)
            except Exception as e:
                app.logger.error(f"Cloudinary image upload failed for {path} in job for post {post_id_str}: {e}")

        # 2. Upload Video
        if temp_video_path:
            try:
                upload_result = cloudinary.uploader.upload(
                    temp_video_path,
                    resource_type='video',
                    folder='echowithin_posts',
                    eager=[{"quality": "auto", "fetch_format": "mp4"}],
                    eager_async=True
                )
                video_url = optimize_cloudinary_url(upload_result.get('secure_url'))
                video_public_id = upload_result.get('public_id')
            except Exception as e:
                app.logger.error(f"Cloudinary video upload failed for {temp_video_path} in job for post {post_id_str}: {e}")

        # 3. Update Post in DB
        update_data = {
            'image_urls': image_urls,
            'image_public_ids': image_public_ids,
            'video_url': video_url,
            'video_public_id': video_public_id,
            'status': 'published', # Mark post as fully processed
            'image_status': 'safe' if image_urls else 'none',
            'video_status': 'uploaded' if video_url else 'none',
        }
        # For backward compatibility
        if image_urls:
            update_data['image_url'] = image_urls[0]
            update_data['image_public_id'] = image_public_ids[0]

        posts_conf.update_one({'_id': ObjectId(post_id_str)}, {'$set': update_data})
        app.logger.info(f"Successfully processed media and updated post {post_id_str}")

        # Index post into Typesense after media processing so image fields are present
        try:
            if _t.ts_posts:
                index_post_to_typesense(post_id_str)
                app.logger.info(f"Indexed post {post_id_str} to Typesense after media processing")
        except Exception as e:
            app.logger.error(f"Failed to index post {post_id_str} after media processing: {e}")

        # 4. Trigger subsequent jobs (NSFW check, notifications)
        if image_urls:
            # Check all uploaded images for NSFW content
            for url, pid in zip(image_urls, image_public_ids):
                try:
                    process_image_for_nsfw.queue(post_id_str, url, pid)
                    app.logger.info(f"Enqueued NSFW check job for post {post_id_str} on image {pid}")
                except redis.exceptions.ConnectionError as e:
                    app.logger.warning(f"Redis connection failed. Falling back to thread for NSFW check. Error: {e}")
                    with app.app_context():
                        executor.submit(process_image_for_nsfw, post_id_str, url, pid)
                except Exception as e:
                    app.logger.error(f"Failed to enqueue NSFW job for post {post_id_str} on image {pid}: {e}")

        try:
            send_new_post_notifications.queue(post_id_str)
            app.logger.info(f"Enqueued notification job for post {post_id_str}")
        except redis.exceptions.ConnectionError as e:
            app.logger.warning(f"Redis connection failed. Falling back to thread for notifications. Error: {e}")
            with app.app_context():
                executor.submit(send_new_post_notifications, post_id_str)
        except Exception as e:
            app.logger.error(f"Failed to enqueue notification job for post {post_id_str}: {e}", exc_info=True)

    except Exception as e:
        app.logger.error(f"Error in process_post_media job for {post_id_str}: {e}", exc_info=True)
        # Mark post as failed
        posts_conf.update_one({'_id': ObjectId(post_id_str)}, {'$set': {'status': 'processing_failed'}})
    finally:
        # 5. Cleanup temporary files
        for path in temp_image_paths:
            if os.path.exists(path):
                os.remove(path)
        if temp_video_path and os.path.exists(temp_video_path):
            os.remove(temp_video_path)
        app.logger.info(f"Cleaned up temporary files for post {post_id_str}")


def authenticated_only(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            return
        return f(*args, **kwargs)
    return wrapped


def _note_share_access(share_id):
    """Return the share doc if a logged-in user may access this note room.

    The share_id doubles as the secret link, but rooms must still only be
    joinable when the share actually exists and hasn't expired/deactivated,
    otherwise any authenticated user could join rooms for guessed share_ids.
    """
    if not share_id:
        return None
    share = note_shares_conf.find_one({'share_id': share_id})
    if not share:
        return None
    if share.get('deactivated'):
        return None
    if share.get('expires_at'):
        expires_at = share['expires_at']
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
        if datetime.datetime.now(datetime.timezone.utc) > expires_at:
            return None
    return share


# --- WebSocket Real-time collaboration ---
@socketio.on('join_note')
@authenticated_only
def handle_join_note(data=None, *args, **kwargs):
    if not data or not isinstance(data, dict):
        return
    share_id = data.get('share_id')
    user_name = getattr(current_user, 'username', 'Anonymous')
    user_id = str(current_user.id)
    
    if share_id:
        # SECURITY: only allow joining the room if the share exists and hasn't
        # expired or been deactivated (share_id doubles as the secret link).
        share = _note_share_access(share_id)
        if not share:
            emit('join_note_denied', {'message': 'This shared note is no longer available.'}, room=request.sid)
            return
        join_room(share_id)
        
        # Track presence
        if share_id not in active_note_viewers:
            active_note_viewers[share_id] = {}
        
        active_note_viewers[share_id][user_id] = {
            'name': user_name,
            'avatar': getattr(current_user, 'profile_image_url', None),
            'id': user_id
        }
        
        # Broadcast updated presence list
        emit('presence_update', {'users': list(active_note_viewers[share_id].values())}, room=share_id)
        
        # Check if note is currently locked
        lock_info = note_locks.get(share_id)
        if lock_info:
            emit('lock_status', lock_info, room=request.sid)
            
        # PRIVACY: share_id IS the secret link — never log it in plaintext.
        share_fp = hashlib.sha256(str(share_id).encode('utf-8')).hexdigest()[:10]
        app.logger.info(f"User {user_id} joined note room: fp={share_fp}")

@socketio.on('leave_note')
@authenticated_only
def handle_leave_note(data=None, *args, **kwargs):
    if not data or not isinstance(data, dict):
        return
    share_id = data.get('share_id')
    user_id = str(current_user.id)
    
    if share_id:
        leave_room(share_id)
        if share_id in active_note_viewers:
            active_note_viewers[share_id].pop(user_id, None)
            emit('presence_update', {'users': list(active_note_viewers[share_id].values())}, room=share_id)
            
        # If this user held the lock, release it
        lock_info = note_locks.get(share_id)
        if lock_info and lock_info.get('user_id') == user_id:
            note_locks.pop(share_id, None)
            emit('lock_released', {'share_id': share_id}, room=share_id)
            
        # PRIVACY: share_id IS the secret link — never log it in plaintext.
        share_fp = hashlib.sha256(str(share_id).encode('utf-8')).hexdigest()[:10]
        app.logger.info(f"User left note room: fp={share_fp}")

@socketio.on('acquire_lock')
@authenticated_only
def handle_acquire_lock(data=None, *args, **kwargs):
    if not data or not isinstance(data, dict):
        return
    share_id = data.get('share_id')
    user_name = getattr(current_user, 'username', 'Anonymous')
    user_id = str(current_user.id)
    
    if not share_id: return

    # SECURITY: only holders with edit permission (or the owner) may acquire
    # the edit lock; view-only collaborators must not be able to lock a note.
    share = _note_share_access(share_id)
    if not share:
        emit('lock_denied', {'message': 'This shared note is no longer available.'}, room=request.sid)
        return
    if str(share.get('owner_id', '')) != user_id and share.get('permissions') != 'edit':
        emit('lock_denied', {'message': 'You have view-only access to this note.'}, room=request.sid)
        return

    now = time.time()
    existing_lock = note_locks.get(share_id)
    
    # If lock exists and hasn't expired (3 mins)
    if existing_lock and (now - existing_lock['timestamp'] < 180) and existing_lock['user_id'] != user_id:
        emit('lock_denied', {
            'message': f"Note is currently being edited by {existing_lock['user_name']}",
            'user_name': existing_lock['user_name']
        })
        return

    # Grant lock
    lock_info = {
        'user_id': user_id,
        'user_name': user_name,
        'timestamp': now,
        'share_id': share_id
    }
    note_locks[share_id] = lock_info
    emit('lock_acquired', lock_info, room=share_id)

@socketio.on('release_lock')
@authenticated_only
def handle_release_lock(data=None, *args, **kwargs):
    if not data or not isinstance(data, dict):
        return
    share_id = data.get('share_id')
    user_id = str(current_user.id)
    
    if not share_id: return
    if _note_share_access(share_id) is None:
        return
    if share_id in note_locks and note_locks[share_id]['user_id'] == user_id:
        note_locks.pop(share_id)
        emit('lock_released', {'share_id': share_id}, room=share_id)

@socketio.on('note_update')
@authenticated_only
def handle_note_update(data=None, *args, **kwargs):
    if not data or not isinstance(data, dict):
        return
    share_id = data.get('share_id')
    content = data.get('content')
    user_id = str(current_user.id)
    if share_id and content:
        # SECURITY: view-only users must not broadcast content edits. Only the
        # owner or edit-permission holders may push note changes to the room.
        share = _note_share_access(share_id)
        if not share:
            return
        if str(share.get('owner_id', '')) != user_id and share.get('permissions') != 'edit':
            emit('note_update_denied', {'message': 'You have view-only access to this note.'}, room=request.sid)
            return
        # Broadcast the update to others in the same room
        emit('note_changed', {'content': content}, room=share_id, include_self=False)

@socketio.on('discussion_new_comment')
@authenticated_only
def handle_discussion_new_comment(data=None, *args, **kwargs):
    if not data or not isinstance(data, dict):
        return
    share_id = data.get('share_id')
    comment_data = data.get('comment')
    if not share_id or not comment_data:
        return
    # SECURITY: verify caller can access this share before broadcasting.
    share = _note_share_access(share_id)
    if not share:
        emit('discussion_error', {'message': 'Share not found or access denied.'}, room=request.sid)
        return
    emit('discussion_updated', {'comment': comment_data}, room=share_id, include_self=False)


# --- Game Lobbies (2+ players, anytime — poll/trivia on-demand) ---
def _game_access(lobby_id):
    if not lobby_id:
        return None
    lobby = game_sessions_conf.find_one({'lobby_id': lobby_id})
    if not lobby:
        return None
    if lobby.get('deactivated'):
        return None
    if lobby.get('expires_at'):
        exp = lobby['expires_at']
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=datetime.timezone.utc)
        if datetime.datetime.now(datetime.timezone.utc) > exp:
            return None
    return lobby

@socketio.on('join_game')
def handle_join_game(data=None, *args, **kwargs):
    lobby_id = (data or {}).get('lobby_id') if isinstance(data, dict) else None
    lobby = _game_access(lobby_id)
    if not lobby:
        emit('game_error', {'message': 'Lobby not found or expired.'}, room=request.sid)
        return
    if not lobby.get('allow_anonymous', True) and not current_user.is_authenticated:
        emit('game_error', {'message': 'Authentication required for this lobby.'}, room=request.sid)
        return
    # 2+ players guard: max 30
    players = active_game_players.get(lobby_id, {})
    if current_user.is_authenticated:
        user_id = str(current_user.id)
        player_name = current_user.username
        player_avatar = getattr(current_user, 'profile_image_url', None)
    else:
        user_id = str((data or {}).get('player_id') or session.get('game_player_id') or request.sid)
        player_name = str((data or {}).get('nickname') or session.get('game_nickname') or 'Player')[:30]
        player_avatar = None

    if len(players) >= 30 and user_id not in players:
        emit('game_error', {'message': 'Lobby full (30 max).'}, room=request.sid)
        return
    join_room(lobby_id)
    players[user_id] = {'name': player_name, 'avatar': player_avatar, 'id': user_id}
    active_game_players[lobby_id] = players
    emit('game_presence_update', {'players': list(players.values()), 'count': len(players)}, room=lobby_id)

@socketio.on('leave_game')
def handle_leave_game(data=None, *args, **kwargs):
    lobby_id = (data or {}).get('lobby_id') if isinstance(data, dict) else None
    if not lobby_id:
        return
    user_id = str(current_user.id) if current_user.is_authenticated else str((data or {}).get('player_id') or session.get('game_player_id') or request.sid)
    try:
        leave_room(lobby_id)
    except: pass
    players = active_game_players.get(lobby_id, {})
    if user_id in players:
        players.pop(user_id, None)

    now = datetime.datetime.now(datetime.timezone.utc)
    lobby = game_sessions_conf.find_one({'lobby_id': lobby_id})
    is_host = lobby and (str(lobby.get('host_id')) == user_id)

    if is_host or not players:
        # Host left or lobby unattended: void immediately, no coming back
        active_game_players.pop(lobby_id, None)
        game_sessions_conf.update_one(
            {'lobby_id': lobby_id},
            {'$set': {'deactivated': True, 'status': 'closed', 'closed_at': now}}
        )
        emit('game_lobby_closed', {
            'lobby_id': lobby_id,
            'message': 'Host has left or lobby was closed. Please start a fresh game.'
        }, room=lobby_id)
    else:
        active_game_players[lobby_id] = players
        emit('game_presence_update', {'players': list(players.values()), 'count': len(players)}, room=lobby_id)


# --- Lightweight Partner Game Sessions (This or That, Memory Match) ---
active_tot_rooms = {}
active_memory_rooms = {}


def _clean_room_id(value, max_len=64):
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip()[:max_len]
    return cleaned or None


def _socket_user_name():
    return getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'


def _socket_user_id():
    return str(current_user.id) if current_user.is_authenticated else request.sid


# --- Duel room anti-spam: anyone may JOIN a room, but only members may OPEN one.
def _room_creation_allowed(room_info):
    """True unless this call would open a brand-new room as a guest."""
    return room_info is not None or current_user.is_authenticated


def _duel_member(room_info, sid):
    """True if sid is the seated host or guest of a duel/co-op room."""
    return bool(room_info) and sid in (room_info.get('host_sid'), room_info.get('guest_sid'))


def _seat_of(room_info, sid):
    """'host' | 'guest' | None for an already-joined sid."""
    if not room_info:
        return None
    if room_info.get('host_sid') == sid:
        return 'host'
    if room_info.get('guest_sid') == sid:
        return 'guest'
    return None


def _guest_room_error(event, message='Log in to start a room.'):
    """Refuse room creation by guests without subscribing them to the room."""
    emit(event, {'message': message}, room=request.sid)


def _norm_word(value):
    return ''.join(ch for ch in str(value or '').lower() if ch.isalnum())


def _safe_int(value, default=None, lo=None, hi=None):
    """Coerce client-supplied data to int; return default on failure.

    Used for every int()/float() cast of socket payload data so a malformed
    event is dropped instead of raising out of the handler.
    """
    try:
        number = int(value)
    except (ValueError, TypeError):
        return default
    if lo is not None and number < lo:
        return default
    if hi is not None and number > hi:
        return default
    return number


def _seat_status(room_info, sid, user_uid, client_token=None):
    """Resolve a 2-player join to 'host' | 'guest' | 'full' | 'new_guest'.

    Reconnect is the previously seated sid, matching client token, or the same
    authenticated user on a fresh transport (caller refreshes the stored sid).
    Any other sid while the guest seat is taken is a third party -> 'full'.
    """
    if not room_info:
        return 'new_guest'
    if room_info.get('host_sid') == sid:
        return 'host'
    if room_info.get('guest_sid') == sid:
        return 'guest'
    if client_token:
        if client_token == room_info.get('host_token'):
            return 'host'
        if client_token == room_info.get('guest_token'):
            return 'guest'
    if user_uid and user_uid == room_info.get('host_user_id'):
        return 'host'
    if user_uid and user_uid == room_info.get('guest_user_id'):
        return 'guest'
    if room_info.get('guest_sid') is not None:
        return 'full'
    return 'new_guest'


@socketio.on('tot_join_room')
def handle_tot_join_room(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = _clean_room_id(data.get('room') or data.get('room_id'))
    if not room_id:
        emit('tot_error', {'message': 'Missing room id.'}, room=request.sid)
        return

    bond_id = str(data.get('bond_id') or '')
    pair_key = bond_id or room_id
    user_uid = str(current_user.id) if current_user.is_authenticated else None
    client_token = str(data.get('client_token') or '')[:96] or None

    room_info = active_tot_rooms.get(room_id)
    if not room_info and not _room_creation_allowed(room_info):
        _guest_room_error('tot_error')
        return
    rejoined = False
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    if not room_info:
        content = build_session_content('this_or_that', pair_key=pair_key)
        room_info = {
            'host_sid': request.sid,
            'host_user_id': user_uid,
            'host_token': client_token,
            'guest_sid': None,
            'guest_user_id': None,
            'guest_token': None,
            'bond_id': bond_id,
            'content': content,
            'choices': {},
            'created_at': now_utc,
            'touched_at': now_utc
        }
        active_tot_rooms[room_id] = room_info
        player_num = 1
    else:
        room_info['touched_at'] = now_utc
        seat = _seat_status(room_info, request.sid, user_uid, client_token=client_token)
        if seat == 'host':
            if room_info.get('host_sid') != request.sid:
                room_info['host_sid'] = request.sid
            if client_token and not room_info.get('host_token'):
                room_info['host_token'] = client_token
            room_info.pop('host_disconnected_at', None)
            player_num = 1
            rejoined = True
        elif seat == 'guest':
            if room_info.get('guest_sid') != request.sid:
                room_info['guest_sid'] = request.sid
            if client_token and not room_info.get('guest_token'):
                room_info['guest_token'] = client_token
            room_info['guest_user_id'] = user_uid
            room_info.pop('guest_disconnected_at', None)
            active_tot_rooms[room_id] = room_info
            player_num = 2
            rejoined = True
        elif seat == 'full':
            emit('tot_error', {'message': 'Room is already full.'}, room=request.sid)
            return
        else:
            room_info['guest_sid'] = request.sid
            if client_token:
                room_info['guest_token'] = client_token
            room_info['guest_user_id'] = user_uid
            room_info.pop('guest_disconnected_at', None)
            active_tot_rooms[room_id] = room_info
            player_num = 2

    join_room(room_id)
    emit('tot_room_joined', {
        'room': room_id,
        'player_num': player_num,
        'pairs': room_info['content'].get('pairs', []),
        'seed': room_info['content'].get('seed'),
        'partner_connected': bool(room_info.get('host_sid') and room_info.get('guest_sid')),
        'rejoined': rejoined
    }, room=request.sid)
    emit('tot_partner_update', {
        'partner_connected': bool(room_info.get('host_sid') and room_info.get('guest_sid'))
    }, room=room_id)


@socketio.on('tot_choice')
def handle_tot_choice(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = _clean_room_id(data.get('room') or data.get('room_id'))
    room_info = active_tot_rooms.get(room_id)
    if not room_id or not room_info:
        emit('tot_error', {'message': 'Session not found. Start a fresh challenge.'}, room=request.sid)
        return
    room_info['touched_at'] = datetime.datetime.now(datetime.timezone.utc)
    try:
        round_idx = max(0, min(9, int(data.get('round', 0))))
    except (TypeError, ValueError):
        round_idx = 0
    choice = data.get('choice')
    if choice not in ('A', 'B', None):
        choice = None
    seat = _seat_of(room_info, request.sid)
    if not seat:
        emit('tot_error', {'message': 'You are not in this session.'}, room=request.sid)
        return
    # Keyed by seat, not sid: a reconnect changes the sid and would otherwise
    # leave a stale entry that counts as the partner's answer.
    choices = room_info.setdefault('choices', {}).setdefault(str(round_idx), {})
    choices[seat] = choice
    payload = {
        'round': round_idx,
        'choice_count': len(choices),
        'ready': 'host' in choices and 'guest' in choices,
    }
    if payload['ready']:
        payload.update({
            'p1_choice': choices.get('host'),
            'p2_choice': choices.get('guest'),
        })
    emit('tot_choice_update', payload, room=room_id)


def _memory_payload(room_id, room_info, player_num, rejoined=False):
    content = room_info.get('content') or {}
    round_no = room_info.get('round_no', 0)
    matched = list(room_info.get('matched', set()))
    scores = room_info.get('scores', {'1': 0, '2': 0})
    started = bool(round_no > 0 or matched or (scores.get('1', 0) > 0) or (scores.get('2', 0) > 0))
    return {
        'room_id': room_id,
        'player_num': player_num,
        'host': player_num == 1,
        'size': content.get('size', 16),
        'cards': content.get('cards', []),
        'labels': content.get('labels', {}),
        'scores': scores,
        'turn': room_info.get('turn', 1),
        'matched': matched,
        'partner_connected': bool(room_info.get('host_sid') and room_info.get('guest_sid')),
        'round_no': round_no,
        'started': started,
        'rejoined': rejoined,
    }


@socketio.on('memory_join_room')
def handle_memory_join_room(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = _clean_room_id(data.get('room') or data.get('room_id'))
    if not room_id:
        emit('memory_error', {'message': 'Missing room id.'}, room=request.sid)
        return
    bond_id = str(data.get('bond_id') or '')
    pair_key = bond_id or room_id
    user_uid = str(current_user.id) if current_user.is_authenticated else None
    client_token = str(data.get('client_token') or '')[:96] or None

    room_info = active_memory_rooms.get(room_id)
    if not room_info and not _room_creation_allowed(room_info):
        _guest_room_error('memory_error')
        return
    rejoined = False
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    if not room_info:
        room_info = {
            'host_sid': request.sid,
            'host_user_id': user_uid,
            'host_token': client_token,
            'guest_sid': None,
            'guest_user_id': None,
            'guest_token': None,
            'host_name': _socket_user_name(),
            'guest_name': None,
            'content': build_session_content('memory_match', pair_key=pair_key, size=16),
            'scores': {'1': 0, '2': 0},
            'turn': 1,
            'round_no': 0,
            'flipped': [],
            'matched': set(),
            'bond_id': bond_id,
            'created_at': now_utc,
            'touched_at': now_utc
        }
        active_memory_rooms[room_id] = room_info
        player_num = 1
    else:
        room_info['touched_at'] = now_utc
        seat = _seat_status(room_info, request.sid, user_uid, client_token=client_token)
        if seat == 'host':
            if room_info.get('host_sid') != request.sid:
                room_info['host_sid'] = request.sid
            if client_token and not room_info.get('host_token'):
                room_info['host_token'] = client_token
            room_info.pop('host_disconnected_at', None)
            player_num = 1
            rejoined = True
        elif seat == 'guest':
            if room_info.get('guest_sid') != request.sid:
                room_info['guest_sid'] = request.sid
            if client_token and not room_info.get('guest_token'):
                room_info['guest_token'] = client_token
            room_info['guest_user_id'] = user_uid
            room_info['guest_name'] = _socket_user_name()
            room_info.pop('guest_disconnected_at', None)
            active_memory_rooms[room_id] = room_info
            player_num = 2
            rejoined = True
        elif seat == 'full':
            emit('memory_error', {'message': 'Room is already full.'}, room=request.sid)
            return
        else:
            room_info['guest_sid'] = request.sid
            if client_token:
                room_info['guest_token'] = client_token
            room_info['guest_user_id'] = user_uid
            room_info['guest_name'] = _socket_user_name()
            room_info.pop('guest_disconnected_at', None)
            active_memory_rooms[room_id] = room_info
            player_num = 2

    join_room(room_id)
    emit('memory_room_joined', _memory_payload(room_id, room_info, player_num, rejoined=rejoined), room=request.sid)
    emit('memory_partner_update', {
        'partner_connected': bool(room_info.get('host_sid') and room_info.get('guest_sid'))
    }, room=room_id)


@socketio.on('memory_start_game')
def handle_memory_start_game(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = _clean_room_id(data.get('room') or data.get('room_id'))
    room_info = active_memory_rooms.get(room_id)
    if not room_info:
        emit('memory_error', {'message': 'Session not found.'}, room=request.sid)
        return
    room_info['touched_at'] = datetime.datetime.now(datetime.timezone.utc)
    if room_info.get('host_sid') != request.sid:
        emit('memory_error', {'message': 'Only the host can restart the board.'}, room=request.sid)
        return
    try:
        size = int(data.get('size', 16))
    except (TypeError, ValueError):
        size = 16
    size = 36 if size >= 36 else 16
    pair_key = room_info.get('bond_id') or room_id
    room_info['content'] = build_session_content('memory_match', pair_key=pair_key, size=size)
    room_info['scores'] = {'1': 0, '2': 0}
    room_info['turn'] = 1
    room_info['round_no'] = _safe_int(room_info.get('round_no'), default=0, lo=0) + 1
    room_info['flipped'] = []
    room_info['matched'] = set()
    emit('memory_start_game', {
        'size': room_info['content']['size'],
        'cards': room_info['content']['cards'],
        'labels': room_info['content']['labels'],
        'turn': room_info['turn'],
        'scores': room_info['scores'],
    }, room=room_id)


@socketio.on('memory_flip_card')
def handle_memory_flip_card(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = _clean_room_id(data.get('room') or data.get('room_id'))
    room_info = active_memory_rooms.get(room_id)
    if not room_info:
        emit('memory_error', {'message': 'Session not found.'}, room=request.sid)
        return
    room_info['touched_at'] = datetime.datetime.now(datetime.timezone.utc)
    player_num = 1 if room_info.get('host_sid') == request.sid else 2 if room_info.get('guest_sid') == request.sid else None
    if player_num is None:
        emit('memory_error', {'message': 'You are not in this room.'}, room=request.sid)
        return
    if player_num != room_info.get('turn'):
        emit('memory_error', {'message': 'Waiting for your turn.'}, room=request.sid)
        return
    try:
        index = int(data.get('index'))
    except (TypeError, ValueError):
        return
    cards = room_info.get('content', {}).get('cards', [])
    if index < 0 or index >= len(cards) or index in room_info.get('matched', set()):
        return
    flipped = room_info.setdefault('flipped', [])
    if index in flipped or len(flipped) >= 2:
        return
    flipped.append(index)
    emit('memory_flip_card', {'index': index, 'player_num': player_num}, room=room_id)
    if len(flipped) < 2:
        return

    c1, c2 = flipped
    is_match = cards[c1] == cards[c2]
    if is_match:
        room_info.setdefault('matched', set()).update([c1, c2])
        room_info['scores'][str(player_num)] = room_info['scores'].get(str(player_num), 0) + 1
    else:
        room_info['turn'] = 2 if player_num == 1 else 1
    room_info['flipped'] = []
    complete = len(room_info.get('matched', set())) >= len(cards)
    emit('memory_card_result', {
        'match': is_match,
        'c1': c1,
        'c2': c2,
        'scores': room_info['scores'],
        'turn': room_info['turn'],
        'complete': complete,
    }, room=room_id)
    if not is_match:
        emit('memory_turn_change', {'turn': room_info['turn']}, room=room_id)

    # Record the finished board once. Keyed by room + round number, the same
    # way Connect Four keys its rounds: every completed board is its own match
    # (one H2H point / ELO result) instead of collapsing into the first one.
    round_no = _safe_int(room_info.get('round_no'), default=0, lo=0)
    if complete and room_info.get('host_user_id') and room_info.get('guest_user_id') \
            and room_info.get('recorded_match_no') != round_no:
        scores = room_info.get('scores', {})
        s1, s2 = scores.get('1', 0), scores.get('2', 0)
        winner_id = None
        if s1 != s2:
            winner_id = room_info['host_user_id'] if s1 > s2 else room_info['guest_user_id']
        room_info['recorded_match_no'] = round_no
        record_match_result(
            game='memory_match', room_id=room_id,
            players=[
                {'user_id': room_info['host_user_id'], 'username': room_info.get('host_name', 'P1'), 'side': '1'},
                {'user_id': room_info['guest_user_id'], 'username': room_info.get('guest_name', 'P2'), 'side': '2'}
            ],
            winner_id=winner_id,
            score={'p1': s1, 'p2': s2},
            metadata={'mode': 'online', 'round': round_no},
            bond_id=room_info.get('bond_id'),
            match_key=f'memory_match:{room_id}:{round_no}',
            match_no=round_no
        )

# --- Multiplayer Matchmaking Helper ---
def broadcast_matchmaking_queue(queue, event_name):
    """Broadcasts available waiting opponents and their live stats to all players waiting in a game queue."""
    for item in queue:
        opponents = [
            {
                'sid': q['sid'],
                'user_name': q.get('user_name', 'Player'),
                'streak': q.get('streak', 0),
                'score': q.get('score', 0)
            }
            for q in queue if q['sid'] != item['sid']
        ]
        try:
            # NOTE: 'queue' is a legacy alias of 'opponents'. All game clients
            # (pong, slime, ttt, c4, dnb) read `data.queue`; keep both keys.
            emit(event_name, {'opponents': opponents, 'queue': opponents, 'total_waiting': len(queue)}, room=item['sid'])
        except Exception:
            pass

# --- Slime Volleyball 1v1 Real-Time Handlers ---
active_slime_rooms = {}
slime_matchmaking_queue = []
# Must match WIN_SCORE in static/slime_volleyball.js.
SLIME_WIN_SCORE = 5

@socketio.on('join_slime_room')
def handle_join_slime_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id or not isinstance(room_id, str):
        return
    room_id = room_id.strip()[:32]
    if not room_id:
        return

    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    sid = request.sid
    user_uid = str(current_user.id) if current_user.is_authenticated else None

    room_info = active_slime_rooms.get(room_id)
    if not room_info and not _room_creation_allowed(room_info):
        _guest_room_error('slime_room_error')
        return
    if not room_info:
        # First player is Host
        join_room(room_id)
        room_info = {
            'host_sid': sid,
            'host_name': user_name,
            'host_user_id': user_uid,
            'guest_sid': None,
            'guest_name': None,
            'guest_user_id': None,
            'match_no': 0,
            'scores': [0, 0],
            'bond_id': (data or {}).get('bond_id') if isinstance(data, dict) else None,
            'tournament_id': (data or {}).get('tournament_id') if isinstance(data, dict) else None,
            'created_at': datetime.datetime.now(datetime.timezone.utc),
        }
        active_slime_rooms[room_id] = room_info
        emit('slime_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'host_name': user_name,
            'guest_name': None,
            'match_no': 0
        }, room=sid)
        return
    seat = _seat_status(room_info, sid, user_uid)
    if seat == 'full':
        emit('slime_room_error', {'message': 'Room is already full.'}, room=sid)
        return
    join_room(room_id)
    if seat == 'host':
        # Re-joining host (transport refresh or reconnect): refresh state.
        room_info['host_sid'] = sid
        room_info['host_name'] = user_name
        if user_uid:
            room_info['host_user_id'] = user_uid
        emit('slime_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'host_name': room_info['host_name'],
            'guest_name': room_info.get('guest_name'),
            'match_no': room_info.get('match_no', 0),
            'scores': list(room_info.get('scores', [0, 0])),
            'rejoined': True
        }, room=sid)
    elif seat == 'guest':
        # Re-joining guest: refresh state.
        room_info['guest_sid'] = sid
        room_info['guest_name'] = user_name
        if user_uid:
            room_info['guest_user_id'] = user_uid
        emit('slime_room_joined', {
            'room_id': room_id,
            'is_host': False,
            'host_name': room_info['host_name'],
            'guest_name': room_info['guest_name'],
            'match_no': room_info.get('match_no', 0),
            'scores': list(room_info.get('scores', [0, 0])),
            'rejoined': True
        }, room=sid)
    else:
        # Second player is Guest
        room_info['guest_sid'] = sid
        room_info['guest_name'] = user_name
        room_info['guest_user_id'] = user_uid
        serving = secrets.choice([-1, 1])
        room_info['serving'] = serving
        room_info['match_no'] = 0
        room_info['scores'] = [0, 0]
        active_slime_rooms[room_id] = room_info
        # Notify Guest
        emit('slime_room_joined', {
            'room_id': room_id,
            'is_host': False,
            'host_name': room_info['host_name'],
            'guest_name': user_name,
            'serving': serving,
            'match_no': 0
        }, room=sid)
        # Notify Host that opponent joined
        emit('slime_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'host_name': room_info['host_name'],
            'guest_name': user_name,
            'serving': serving,
            'match_no': 0
        }, room=room_info['host_sid'])

@socketio.on('leave_slime_room')
def handle_leave_slime_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id:
        return
    sid = request.sid
    try:
        leave_room(room_id)
    except Exception:
        pass
    room_info = active_slime_rooms.get(room_id)
    if room_info:
        if room_info.get('host_sid') == sid or room_info.get('guest_sid') == sid:
            emit('slime_player_left', {'room_id': room_id}, room=room_id)
            active_slime_rooms.pop(room_id, None)

@socketio.on('slime_host_sync')
def handle_slime_host_sync(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    if not room_id:
        return
    room_info = active_slime_rooms.get(room_id)
    if not room_info or request.sid != room_info.get('host_sid'):
        return
    if not room_info.get('guest_sid'):
        return
    # Track the authoritative score/match generation so match-end awards can
    # be validated server-side instead of trusting a bare claim.
    scores = data.get('scores')
    if isinstance(scores, list) and len(scores) >= 2:
        try:
            room_info['scores'] = [max(0, int(scores[0])), max(0, int(scores[1]))]
        except (TypeError, ValueError):
            pass
    emit('slime_host_sync', data, room=room_id, include_self=False)

@socketio.on('slime_player_input')
def handle_slime_player_input(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    if not room_id:
        return
    room_info = active_slime_rooms.get(room_id)
    if not room_info or request.sid != room_info.get('guest_sid'):
        return
    emit('slime_player_input', data, room=room_id, include_self=False)

@socketio.on('slime_restart')
def handle_slime_restart(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    if not room_id:
        return
    room_info = active_slime_rooms.get(room_id)
    if not _duel_member(room_info, request.sid):
        return
    serving = secrets.choice([-1, 1])
    room_info['serving'] = serving
    # New match generation: scores reset here (authoritative) and every award
    # is keyed by (room, match_no), so a rematch can never double-pay or
    # reuse the previous match's id. Broadcast includes the sender so both
    # clients reset from the same server-assigned generation.
    room_info['match_no'] = int(room_info.get('match_no', 0) or 0) + 1
    room_info['scores'] = [0, 0]
    emit('slime_restart', {
        'serving': serving,
        'match_no': room_info['match_no']
    }, room=room_id)

@socketio.on('slime_match_end')
def handle_slime_match_end(data=None, *args, **kwargs):
    """Record a completed Slime Volleyball match result (host-reported)."""
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    if not room_id:
        return
    room_info = active_slime_rooms.get(room_id)
    if not room_info:
        return
    # Only the host may report the result
    if request.sid != room_info.get('host_sid'):
        return
    winner_side = data.get('winner')  # 'host' or 'guest'
    if winner_side not in ('host', 'guest'):
        return

    # The report must belong to the current (server-assigned) match
    # generation. A late report from an older match is dropped.
    match_no = _safe_int(data.get('match_no'), default=None, lo=0)
    if match_no is None or match_no != int(room_info.get('match_no', 0) or 0):
        return
    # Idempotent: one award per match number, regardless of retries.
    if room_info.get('recorded_match_no') == match_no:
        return

    # Validate the claimed result against the synced score. A bare winner
    # claim (e.g. one injected by a client) is not enough.
    scores = data.get('score')
    if isinstance(scores, dict):
        scores = [scores.get('host'), scores.get('guest')]
    try:
        final_scores = [max(0, int(scores[0])), max(0, int(scores[1]))]
    except (TypeError, ValueError, IndexError, KeyError):
        return
    winner_index = 0 if winner_side == 'host' else 1
    loser_index = 1 - winner_index
    # A match ends the moment one side reaches the win score, so a valid
    # report is exactly WIN_SCORE for the winner and below it for the loser.
    if final_scores[winner_index] != SLIME_WIN_SCORE:
        return
    if final_scores[loser_index] >= SLIME_WIN_SCORE:
        return

    host_uid = room_info.get('host_user_id')
    guest_uid = room_info.get('guest_user_id')
    if not (host_uid and guest_uid):
        return

    room_info['recorded_match_no'] = match_no
    room_info['scores'] = final_scores
    winner_id = host_uid if winner_side == 'host' else guest_uid
    record_match_result(
        game='slime_volleyball', room_id=room_id,
        players=[
            {'user_id': host_uid, 'username': room_info.get('host_name', 'Host'), 'side': 'host'},
            {'user_id': guest_uid, 'username': room_info.get('guest_name', 'Guest'), 'side': 'guest'}
        ],
        winner_id=winner_id,
        score={'host': final_scores[0], 'guest': final_scores[1]},
        metadata={'mode': 'online'},
        bond_id=room_info.get('bond_id'),
        match_key=f'slime_volleyball:{room_id}:{match_no}',
        match_no=match_no
    )
 
@socketio.on('find_slime_match')
def handle_find_slime_match(data=None, *args, **kwargs):
    sid = request.sid
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    req_data = data if isinstance(data, dict) else {}
    streak = _safe_int(req_data.get('streak', 0) or 0, default=0)
    score = _safe_int(req_data.get('score', 0) or 0, default=0)
    mode = req_data.get('mode', 'auto')

    global slime_matchmaking_queue
    # Filter out self or dead sids
    slime_matchmaking_queue = [q for q in slime_matchmaking_queue if q['sid'] != sid]

    if mode == 'auto' and slime_matchmaking_queue:
        # Match with first waiting player
        opponent = slime_matchmaking_queue.pop(0)
        room_id = f"duel_{secrets.token_hex(4)}"

        user_id = str(current_user.id) if current_user.is_authenticated else None
        serving = secrets.choice([-1, 1])
        active_slime_rooms[room_id] = {
            'host_sid': opponent['sid'],
            'host_name': opponent['user_name'],
            'host_user_id': opponent.get('user_id'),
            'guest_sid': sid,
            'guest_name': user_name,
            'guest_user_id': user_id,
            'serving': serving,
            'match_no': 0,
            'scores': [0, 0],
            'created_at': datetime.datetime.now(datetime.timezone.utc),
        }
        # Automatically join both sockets into the room
        try:
            join_room(room_id, sid=opponent['sid'])
            join_room(room_id, sid=sid)
        except Exception:
            pass

        # Notify waiting host
        emit('slime_match_found', {
            'room_id': room_id,
            'is_host': True,
            'host_name': opponent['user_name'],
            'guest_name': user_name,
            'serving': serving,
            'match_no': 0
        }, room=opponent['sid'])

        # Notify joining guest
        emit('slime_match_found', {
            'room_id': room_id,
            'is_host': False,
            'host_name': opponent['user_name'],
            'guest_name': user_name,
            'serving': serving,
            'match_no': 0
        }, room=sid)

        broadcast_matchmaking_queue(slime_matchmaking_queue, 'slime_queue_updated')
    else:
        slime_matchmaking_queue.append({
            'sid': sid,
            'user_name': user_name,
            'user_id': str(current_user.id) if current_user.is_authenticated else None,
            'streak': streak,
            'score': score,
            'created_at': datetime.datetime.now(datetime.timezone.utc)
        })
        broadcast_matchmaking_queue(slime_matchmaking_queue, 'slime_queue_updated')
        emit('slime_matchmaking_waiting', {'status': 'waiting'}, room=sid)

@socketio.on('cancel_slime_matchmaking')
def handle_cancel_slime_matchmaking(data=None, *args, **kwargs):
    sid = request.sid
    global slime_matchmaking_queue
    slime_matchmaking_queue = [q for q in slime_matchmaking_queue if q['sid'] != sid]
    broadcast_matchmaking_queue(slime_matchmaking_queue, 'slime_queue_updated')
    emit('slime_matchmaking_cancelled', {'status': 'cancelled'}, room=sid)


# --- Ping Pong 1v1 Real-Time Handlers ---
active_pong_rooms = {}
pong_matchmaking_queue = []

@socketio.on('net_ping')
def handle_net_ping(data=None, *args, **kwargs):
    """Echo a client timestamp so clients can measure RTT for the quality chip."""
    t = data.get('t') if isinstance(data, dict) else None
    emit('net_pong', {'t': t}, room=request.sid)


def _prune_unattended_game_rooms():
    """Drop any in-memory game rooms that have been left unattended for > 1 hour."""
    now = datetime.datetime.now(datetime.timezone.utc)
    one_hour_ago = now - datetime.timedelta(hours=1)
    for store in (active_pong_rooms, active_slime_rooms, active_ttt_rooms,
                  active_c4_rooms, active_dnb_rooms, active_duet_rooms,
                  active_emoji_rooms, active_crossword_rooms, active_tot_rooms,
                  active_memory_rooms, active_chain_rooms, active_gomoku_rooms,
                  active_whack_rooms, active_sudoku_rooms, active_air_rooms):
        for rid, rinfo in list(store.items()):
            touched = rinfo.get('touched_at') or rinfo.get('last_active_at') or rinfo.get('created_at')
            if touched:
                if touched.tzinfo is None:
                    touched = touched.replace(tzinfo=datetime.timezone.utc)
                if touched < one_hour_ago:
                    store.pop(rid, None)


def _pong_joined_payload(room_id, room_info, is_host, rejoined=False):
    """Shared pong_room_joined payload; always carries live scores + target."""
    return {
        'room_id': room_id,
        'is_host': is_host,
        'host_name': room_info.get('host_name'),
        'guest_name': room_info.get('guest_name'),
        'player': 0 if is_host else 1,
        'scores': list(room_info.get('scores', [0, 0])),
        'target': room_info.get('target'),
        'serving_player': room_info.get('serving_player', 0),
        'match_no': room_info.get('match_no', 0),
        'rejoined': rejoined,
    }


@socketio.on('join_pong_room')
def handle_join_pong_room(data=None, *args, **kwargs):
    payload = data if isinstance(data, dict) else {}
    room_id = payload.get('room_id')
    if not room_id or not isinstance(room_id, str):
        return
    room_id = room_id.strip()[:32]
    if not room_id:
        return

    _prune_unattended_game_rooms()
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    sid = request.sid

    room_info = active_pong_rooms.get(room_id)
    user_uid = str(current_user.id) if current_user.is_authenticated else None
    if not room_info and not _room_creation_allowed(room_info):
        _guest_room_error('pong_room_error')
        return
    if not room_info:
        join_room(room_id)
        room_info = {
            'host_sid': sid,
            'host_name': user_name,
            'host_user_id': user_uid,
            'guest_sid': None,
            'guest_name': None,
            'guest_user_id': None,
            'scores': [0, 0],
            'target': None,
            'serving_player': 0,
            'match_no': 0,
            'created_at': datetime.datetime.now(datetime.timezone.utc),
            'bond_id': payload.get('bond_id'),
            'tournament_id': payload.get('tournament_id'),
        }
        active_pong_rooms[room_id] = room_info
        emit('pong_room_joined', _pong_joined_payload(room_id, room_info, True), room=sid)
        return
    seat = _seat_status(room_info, sid, user_uid)
    if seat == 'full':
        emit('pong_room_error', {'message': 'Room is already full.'}, room=sid)
        return
    join_room(room_id)
    if seat == 'host':
        room_info['host_sid'] = sid
        room_info['host_name'] = user_name
        if user_uid:
            room_info['host_user_id'] = user_uid
        emit('pong_room_joined', _pong_joined_payload(room_id, room_info, True, rejoined=True), room=sid)
    elif seat == 'guest':
        room_info['guest_sid'] = sid
        room_info['guest_name'] = user_name
        if user_uid:
            room_info['guest_user_id'] = user_uid
        emit('pong_room_joined', _pong_joined_payload(room_id, room_info, False, rejoined=True), room=sid)
    else:
        serving_player = secrets.choice([0, 1])
        room_info['guest_sid'] = sid
        room_info['guest_name'] = user_name
        room_info['guest_user_id'] = user_uid
        room_info['serving_player'] = serving_player
        active_pong_rooms[room_id] = room_info

        emit('pong_room_joined', _pong_joined_payload(room_id, room_info, False), room=sid)
        emit('pong_room_joined', _pong_joined_payload(room_id, room_info, True), room=room_info['host_sid'])

@socketio.on('leave_pong_room')
def handle_leave_pong_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id:
        return
    sid = request.sid
    try:
        leave_room(room_id)
    except Exception:
        pass
    room_info = active_pong_rooms.get(room_id)
    if room_info:
        if room_info.get('host_sid') == sid or room_info.get('guest_sid') == sid:
            # Explicit leave voids the match (no-contest): no score is recorded.
            emit('pong_player_left', {'room_id': room_id, 'reason': 'left'}, room=room_id)
            active_pong_rooms.pop(room_id, None)

@socketio.on('pong_paddle_sync')
def handle_pong_paddle_sync(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    if not room_id:
        return
    room_info = active_pong_rooms.get(room_id)
    if not room_info:
        return
    # Each side may only sync its own paddle: host -> 0, guest -> 1.
    expected = 0 if request.sid == room_info.get('host_sid') else (
        1 if request.sid == room_info.get('guest_sid') else None)
    if expected is None or data.get('player') != expected:
        return
    emit('pong_paddle_sync', data, room=room_id, include_self=False)

@socketio.on('pong_ball_sync')
def handle_pong_ball_sync(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    if not room_id:
        return
    room_info = active_pong_rooms.get(room_id)
    if not room_info or request.sid != room_info.get('host_sid'):
        return
    emit('pong_ball_sync', data, room=room_id, include_self=False)

@socketio.on('pong_score_update')
def handle_pong_score_update(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    if not room_id:
        return
    room_info = active_pong_rooms.get(room_id)
    if not room_info or request.sid != room_info.get('host_sid'):
        return
    if not room_info.get('guest_sid'):
        return
    if 'scores' in data:
        try:
            room_info['scores'] = [max(0, int(data['scores'][0])), max(0, int(data['scores'][1]))]
        except Exception:
            pass
    winner = data.get('winner')
    if winner in (1, 2):
        # Only relay a winner backed by an actually reached score. A phantom
        # or default winner claim is stripped; scores still relay.
        try:
            claimed = [max(0, int(data['scores'][0])), max(0, int(data['scores'][1]))]
        except Exception:
            claimed = None
        target = (room_info or {}).get('target')
        reached = (claimed is not None and claimed[winner - 1] > 0
                   and claimed[winner - 1] >= claimed[1 - (winner - 1)]
                   and (target is None or claimed[winner - 1] >= target))
        if not reached:
            data = {k: v for k, v in data.items() if k != 'winner'}
    elif winner is not None:
        data = {k: v for k, v in data.items() if k != 'winner'}
    # NOTE: include_self=False is load-bearing here. Without it the host
    # receives its own score echo, re-runs finishMatch, re-emits, and the
    # match self-resolves in a runaway loop. See commit.md.
    emit('pong_score_update', data, room=room_id, include_self=False)

    # Record match when a validated winner is relayed. Keyed by the server
    # match generation: re-emits within the same match, reconnect retries and
    # duplicate reports all resolve to one idempotent award.
    match_no = _safe_int(data.get('match_no'), default=None, lo=0)
    if match_no is None:
        match_no = _safe_int(room_info.get('match_no'), default=0, lo=0)
    current_no = _safe_int(room_info.get('match_no'), default=0, lo=0)
    if data.get('winner') in (1, 2) and room_info and match_no == current_no \
            and room_info.get('recorded_match_no') != match_no:
        w = data['winner']
        host_uid = room_info.get('host_user_id')
        guest_uid = room_info.get('guest_user_id')
        if host_uid and guest_uid:
            winner_id = host_uid if w == 1 else guest_uid
            room_info['recorded_match_no'] = match_no
            record_match_result(
                game='ping_pong', room_id=room_id,
                players=[
                    {'user_id': host_uid, 'username': room_info.get('host_name', 'P1'), 'side': 'host'},
                    {'user_id': guest_uid, 'username': room_info.get('guest_name', 'P2'), 'side': 'guest'}
                ],
                winner_id=winner_id,
                score={'host': room_info['scores'][0], 'guest': room_info['scores'][1]},
                metadata={'mode': 'online', 'target': room_info.get('target')},
                bond_id=room_info.get('bond_id'),
                match_key=f'ping_pong:{room_id}:{match_no}',
                match_no=match_no
            )

@socketio.on('pong_restart')
def handle_pong_restart(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    if not room_id:
        return
    room_info = active_pong_rooms.get(room_id)
    if not _duel_member(room_info, request.sid):
        return
    serving_player = secrets.choice([0, 1])
    room_info['scores'] = [0, 0]
    room_info['serving_player'] = serving_player
    room_info['match_no'] = int(room_info.get('match_no', 0) or 0) + 1
    emit('pong_restart', {
        'serving_player': serving_player,
        'match_no': room_info['match_no']
    }, room=room_id)

@socketio.on('pong_target_update')
def handle_pong_target_update(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    if not room_id:
        return
    room_info = active_pong_rooms.get(room_id)
    if not room_info:
        return
    if request.sid != room_info.get('host_sid'):
        emit('pong_room_error', {'message': 'Only the host can modify match settings.'}, room=request.sid)
        return
    raw_target = data.get('target')
    try:
        target = int(raw_target) if raw_target is not None and str(raw_target).isdigit() else None
        if target is not None and (target <= 0 or target > 99):
            target = None
    except (TypeError, ValueError):
        target = None
    room_info['target'] = target
    emit('pong_target_updated', {'target': target}, room=room_id)

@socketio.on('find_pong_match')
def handle_find_pong_match(data=None, *args, **kwargs):
    sid = request.sid
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    req_data = data if isinstance(data, dict) else {}
    streak = _safe_int(req_data.get('streak', 0) or 0, default=0)
    score = _safe_int(req_data.get('score', 0) or 0, default=0)
    mode = req_data.get('mode', 'auto')
    try:
        target = int(req_data.get('target', 0) or 0)
        if target <= 0 or target > 99:
            target = None
    except (TypeError, ValueError):
        target = None

    global pong_matchmaking_queue
    pong_matchmaking_queue = [q for q in pong_matchmaking_queue if q['sid'] != sid]

    if mode == 'auto' and pong_matchmaking_queue:
        opponent = pong_matchmaking_queue.pop(0)
        room_id = f"pong_{secrets.token_hex(4)}"

        # Shared first-to-N comes from the host (queued opponent) so both
        # clients validate the winner against the same actually-reached score.
        serving_player = secrets.choice([0, 1])
        room_target = opponent.get('target')
        user_id = str(current_user.id) if current_user.is_authenticated else None
        active_pong_rooms[room_id] = {
            'host_sid': opponent['sid'],
            'host_name': opponent['user_name'],
            'host_user_id': opponent.get('user_id'),
            'guest_sid': sid,
            'guest_name': user_name,
            'guest_user_id': user_id,
            'scores': [0, 0],
            'target': room_target,
            'serving_player': serving_player,
            'match_no': 0,
            'disconnected_at': None,
            'disconnected_side': None,
            'just_rejoined': False,
            'created_at': datetime.datetime.now(datetime.timezone.utc),
        }
        try:
            join_room(room_id, sid=opponent['sid'])
            join_room(room_id, sid=sid)
        except Exception:
            pass

        emit('pong_match_found', {
            'room_id': room_id,
            'is_host': True,
            'host_name': opponent['user_name'],
            'guest_name': user_name,
            'player': 0,
            'target': room_target,
            'serving_player': serving_player,
            'match_no': 0,
        }, room=opponent['sid'])

        emit('pong_match_found', {
            'room_id': room_id,
            'is_host': False,
            'host_name': opponent['user_name'],
            'guest_name': user_name,
            'player': 1,
            'target': room_target,
            'serving_player': serving_player,
            'match_no': 0,
        }, room=sid)

        broadcast_matchmaking_queue(pong_matchmaking_queue, 'pong_queue_updated')
    else:
        pong_matchmaking_queue.append({
            'sid': sid,
            'user_name': user_name,
            'user_id': str(current_user.id) if current_user.is_authenticated else None,
            'streak': streak,
            'score': score,
            'target': target,
            'created_at': datetime.datetime.now(datetime.timezone.utc)
        })
        broadcast_matchmaking_queue(pong_matchmaking_queue, 'pong_queue_updated')
        emit('pong_matchmaking_waiting', {'status': 'waiting'}, room=sid)

@socketio.on('cancel_pong_matchmaking')
def handle_cancel_pong_matchmaking(data=None, *args, **kwargs):
    sid = request.sid
    global pong_matchmaking_queue
    pong_matchmaking_queue = [q for q in pong_matchmaking_queue if q['sid'] != sid]
    broadcast_matchmaking_queue(pong_matchmaking_queue, 'pong_queue_updated')
    emit('pong_matchmaking_cancelled', {'status': 'cancelled'}, room=sid)


# --- Tic-Tac-Toe 1v1 Real-Time Handlers ---
active_ttt_rooms = {}
ttt_matchmaking_queue = []

TTT_WIN_PATTERNS = [
    (0, 1, 2), (3, 4, 5), (6, 7, 8),
    (0, 3, 6), (1, 4, 7), (2, 5, 8),
    (0, 4, 8), (2, 4, 6)
]

def check_ttt_win(board, symbol):
    for a, b, c in TTT_WIN_PATTERNS:
        if board[a] == symbol and board[b] == symbol and board[c] == symbol:
            return [a, b, c]
    return None

@socketio.on('join_ttt_room')
def handle_join_ttt_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id or not isinstance(room_id, str):
        return
    room_id = room_id.strip()[:32]
    if not room_id:
        return

    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    sid = request.sid

    room_info = active_ttt_rooms.get(room_id)
    user_uid = str(current_user.id) if current_user.is_authenticated else None
    if not _room_creation_allowed(room_info):
        return
    if not room_info:
        join_room(room_id)
        room_info = {
            'host_sid': sid,
            'host_name': user_name,
            'host_user_id': user_uid,
            'guest_sid': None,
            'guest_name': None,
            'guest_user_id': None,
            'board': [''] * 9,
            'starter': 'x',
            'turn': 'x',
            'scores': {'x': 0, 'o': 0, 'ties': 0},
            'match_no': 0,
            'recorded_match_no': -1,
            'bond_id': (data or {}).get('bond_id') if isinstance(data, dict) else None,
            'tournament_id': (data or {}).get('tournament_id') if isinstance(data, dict) else None,
            'created_at': datetime.datetime.now(datetime.timezone.utc),
        }
        active_ttt_rooms[room_id] = room_info
        emit('ttt_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'host_name': user_name,
            'guest_name': None,
            'symbol': 'x',
            'turn': 'x'
        }, room=sid)
        return
    seat = _seat_status(room_info, sid, user_uid)
    if seat == 'full':
        emit('ttt_room_error', {'message': 'Room is already full.'}, room=sid)
        return
    join_room(room_id)
    if seat == 'host':
        if room_info.get('host_sid') != sid:
            room_info['host_sid'] = sid
        room_info.pop('host_disconnected_at', None)
        emit('ttt_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'host_name': room_info['host_name'],
            'guest_name': room_info.get('guest_name'),
            'symbol': 'x',
            'turn': room_info.get('turn', 'x'),
            'board': list(room_info.get('board', [''] * 9)),
            'scores': dict(room_info.get('scores', {'x': 0, 'o': 0, 'ties': 0})),
            'rejoined': True
        }, room=sid)
    elif seat == 'guest':
        if room_info.get('guest_sid') != sid:
            room_info['guest_sid'] = sid
        room_info.pop('guest_disconnected_at', None)
        emit('ttt_room_joined', {
            'room_id': room_id,
            'is_host': False,
            'host_name': room_info['host_name'],
            'guest_name': room_info.get('guest_name'),
            'symbol': 'o',
            'turn': room_info.get('turn', 'x'),
            'board': list(room_info.get('board', [''] * 9)),
            'scores': dict(room_info.get('scores', {'x': 0, 'o': 0, 'ties': 0})),
            'rejoined': True
        }, room=sid)
    elif seat == 'full':
        emit('ttt_room_error', {'message': 'Room is already full.'}, room=sid)
    else:
        starter = secrets.choice(['x', 'o'])
        room_info['guest_sid'] = sid
        room_info['guest_name'] = user_name
        room_info['guest_user_id'] = user_uid
        room_info['starter'] = starter
        room_info['turn'] = starter
        active_ttt_rooms[room_id] = room_info

        emit('ttt_room_joined', {
            'room_id': room_id,
            'is_host': False,
            'host_name': room_info['host_name'],
            'guest_name': user_name,
            'symbol': 'o',
            'turn': starter
        }, room=sid)
        emit('ttt_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'host_name': room_info['host_name'],
            'guest_name': user_name,
            'symbol': 'x',
            'turn': starter
        }, room=room_info['host_sid'])

@socketio.on('leave_ttt_room')
def handle_leave_ttt_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id:
        return
    sid = request.sid
    try:
        leave_room(room_id)
    except Exception:
        pass
    room_info = active_ttt_rooms.get(room_id)
    if room_info:
        if room_info.get('host_sid') == sid or room_info.get('guest_sid') == sid:
            emit('ttt_player_left', {'room_id': room_id}, room=room_id)
            active_ttt_rooms.pop(room_id, None)

@socketio.on('ttt_move')
def handle_ttt_move(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    try:
        idx = int(data.get('index'))
    except (ValueError, TypeError):
        return
    if not (0 <= idx <= 8):
        return

    room_info = active_ttt_rooms.get(room_id)
    if not room_info:
        return

    sid = request.sid
    # Verify it's the sender's turn
    turn = room_info.get('turn', 'x')
    expected_sid = room_info.get('host_sid') if turn == 'x' else room_info.get('guest_sid')
    user_uid = str(current_user.id) if current_user.is_authenticated else None

    # Re-seat reconnected authenticated player to their seat
    if user_uid:
        if turn == 'x' and user_uid == room_info.get('host_user_id'):
            if sid != room_info.get('host_sid'):
                room_info['host_sid'] = sid
                join_room(room_id)
            expected_sid = sid
        elif turn == 'o' and user_uid == room_info.get('guest_user_id'):
            if sid != room_info.get('guest_sid'):
                room_info['guest_sid'] = sid
                join_room(room_id)
            expected_sid = sid

    if sid != expected_sid:
        return

    board = room_info['board']
    if board[idx] != '':
        return

    board[idx] = turn
    win_pattern = check_ttt_win(board, turn)
    is_draw = (win_pattern is None) and all(cell != '' for cell in board)

    winner = None
    if win_pattern:
        winner = turn
        room_info['scores'][turn] += 1
    elif is_draw:
        room_info['scores']['ties'] += 1

    next_turn = 'o' if turn == 'x' else 'x'
    room_info['turn'] = next_turn

    emit('ttt_move_made', {
        'index': idx,
        'symbol': turn,
        'winner': winner,
        'win_pattern': win_pattern,
        'is_draw': is_draw,
        'next_turn': next_turn,
        'scores': room_info['scores'],
        'board': board
    }, room=room_id)

    # Record completed round
    if winner or is_draw:
        host_uid = room_info.get('host_user_id')
        guest_uid = room_info.get('guest_user_id')
        if host_uid and guest_uid:
            winner_id = None
            if winner == 'x':
                winner_id = host_uid
            elif winner == 'o':
                winner_id = guest_uid
            match_no = _safe_int(room_info.get('match_no'), default=0, lo=0)
            if room_info.get('recorded_match_no') != match_no:
                room_info['recorded_match_no'] = match_no
                record_match_result(
                    game='tic_tac_toe', room_id=room_id,
                    players=[
                        {'user_id': host_uid, 'username': room_info.get('host_name', 'X'), 'side': 'x'},
                        {'user_id': guest_uid, 'username': room_info.get('guest_name', 'O'), 'side': 'o'}
                    ],
                    winner_id=winner_id,
                    score=room_info['scores'],
                    metadata={'mode': 'online'},
                    bond_id=room_info.get('bond_id'),
                    match_key=f'tic_tac_toe:{room_id}:{match_no}',
                    match_no=match_no
                )

@socketio.on('ttt_restart')
def handle_ttt_restart(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    room_info = active_ttt_rooms.get(room_id)
    if not _duel_member(room_info, request.sid):
        return
    room_info['board'] = [''] * 9
    next_starter = secrets.choice(['x', 'o'])
    room_info['starter'] = next_starter
    room_info['turn'] = next_starter
    room_info['match_no'] = int(room_info.get('match_no', 0) or 0) + 1
    emit('ttt_restarted', {'turn': next_starter, 'match_no': room_info['match_no']}, room=room_id)

@socketio.on('find_ttt_match')
def handle_find_ttt_match(data=None, *args, **kwargs):
    sid = request.sid
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'

    global ttt_matchmaking_queue
    ttt_matchmaking_queue = [q for q in ttt_matchmaking_queue if q['sid'] != sid]

    if ttt_matchmaking_queue:
        opponent = ttt_matchmaking_queue.pop(0)
        room_id = f"ttt_{secrets.token_hex(4)}"

        swap = secrets.randbelow(2) == 1
        p1_sid, p1_name = (sid, user_name) if swap else (opponent['sid'], opponent['user_name'])
        p2_sid, p2_name = (opponent['sid'], opponent['user_name']) if swap else (sid, user_name)

        user_id = str(current_user.id) if current_user.is_authenticated else None
        p1_uid = user_id if swap else opponent.get('user_id')
        p2_uid = opponent.get('user_id') if swap else user_id
        starter = secrets.choice(['x', 'o'])
        active_ttt_rooms[room_id] = {
            'host_sid': p1_sid,
            'host_name': p1_name,
            'host_user_id': p1_uid,
            'guest_sid': p2_sid,
            'guest_name': p2_name,
            'guest_user_id': p2_uid,
            'board': [''] * 9,
            'starter': starter,
            'turn': starter,
            'scores': {'x': 0, 'o': 0, 'ties': 0},
            'created_at': datetime.datetime.now(datetime.timezone.utc),
        }
        try:
            join_room(room_id, sid=p1_sid)
            join_room(room_id, sid=p2_sid)
        except Exception:
            pass

        emit('ttt_match_found', {
            'room_id': room_id,
            'is_host': True,
            'host_name': p1_name,
            'guest_name': p2_name,
            'symbol': 'x',
            'turn': starter
        }, room=p1_sid)

        emit('ttt_match_found', {
            'room_id': room_id,
            'is_host': False,
            'host_name': p1_name,
            'guest_name': p2_name,
            'symbol': 'o',
            'turn': starter
        }, room=p2_sid)
    else:
        ttt_matchmaking_queue.append({
            'sid': sid,
            'user_name': user_name,
            'user_id': str(current_user.id) if current_user.is_authenticated else None,
            'created_at': datetime.datetime.now(datetime.timezone.utc)
        })
        emit('ttt_matchmaking_waiting', {'status': 'waiting'}, room=sid)

@socketio.on('cancel_ttt_matchmaking')
def handle_cancel_ttt_matchmaking(data=None, *args, **kwargs):
    sid = request.sid
    global ttt_matchmaking_queue
    ttt_matchmaking_queue = [q for q in ttt_matchmaking_queue if q['sid'] != sid]
    emit('ttt_matchmaking_cancelled', {'status': 'cancelled'}, room=sid)


# --- Connect Four 1v1 Real-Time Handlers ---
active_c4_rooms = {}
c4_matchmaking_queue = []

C4_ROWS = 6
C4_COLS = 7

def check_c4_win(board, r, c, player):
    dirs = [(1, 0), (0, 1), (1, 1), (1, -1)]
    for dr, dc in dirs:
        cells = [(r, c)]
        for s in (1, -1):
            nr, nc = r + dr * s, c + dc * s
            while 0 <= nr < C4_ROWS and 0 <= nc < C4_COLS and board[nr][nc] == player:
                cells.append((nr, nc))
                nr += dr * s
                nc += dc * s
        if len(cells) >= 4:
            return cells
    return None

@socketio.on('join_c4_room')
def handle_join_c4_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id or not isinstance(room_id, str):
        return
    room_id = room_id.strip()[:32]
    if not room_id:
        return

    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    sid = request.sid

    room_info = active_c4_rooms.get(room_id)
    user_uid = str(current_user.id) if current_user.is_authenticated else None
    if not _room_creation_allowed(room_info):
        return
    seat = _seat_status(room_info, sid, user_uid)
    if seat == 'full':
        emit('c4_room_error', {'message': 'Room is already full.'}, room=sid)
        return
    join_room(room_id)
    if not room_info:
        room_info = {
            'host_sid': sid,
            'host_name': user_name,
            'host_user_id': user_uid,
            'guest_sid': None,
            'guest_name': None,
            'guest_user_id': None,
            'board': [[-1] * C4_COLS for _ in range(C4_ROWS)],
            'turn': 0,
            'round_no': 0,
            'recorded_match_no': -1,
            'scores': [0, 0, 0], # [p0, p1, draws]
            'bond_id': (data or {}).get('bond_id') if isinstance(data, dict) else None,
            'tournament_id': (data or {}).get('tournament_id') if isinstance(data, dict) else None,
            'created_at': datetime.datetime.now(datetime.timezone.utc),
        }
        active_c4_rooms[room_id] = room_info
        emit('c4_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'host_name': user_name,
            'guest_name': None,
            'player': 0
        }, room=sid)
    elif seat == 'host':
        if room_info.get('host_sid') != sid:
            room_info['host_sid'] = sid
        room_info.pop('host_disconnected_at', None)
        emit('c4_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'host_name': room_info['host_name'],
            'guest_name': room_info.get('guest_name'),
            'player': 0,
            'turn': room_info.get('turn', 0),
            'board': room_info.get('board'),
            'scores': room_info.get('scores', [0, 0, 0]),
            'rejoined': True
        }, room=sid)
    elif seat == 'guest':
        if room_info.get('guest_sid') != sid:
            room_info['guest_sid'] = sid
        room_info.pop('guest_disconnected_at', None)
        emit('c4_room_joined', {
            'room_id': room_id,
            'is_host': False,
            'host_name': room_info['host_name'],
            'guest_name': room_info['guest_name'],
            'player': 1,
            'turn': room_info.get('turn', 0),
            'board': room_info.get('board'),
            'scores': room_info.get('scores', [0, 0, 0]),
            'rejoined': True
        }, room=sid)
    else:
        starter = secrets.choice([0, 1])
        room_info['guest_sid'] = sid
        room_info['guest_name'] = user_name
        room_info['guest_user_id'] = user_uid
        room_info['starter'] = starter
        room_info['turn'] = starter
        active_c4_rooms[room_id] = room_info

        emit('c4_room_joined', {
            'room_id': room_id,
            'is_host': False,
            'host_name': room_info['host_name'],
            'guest_name': user_name,
            'player': 1,
            'turn': starter
        }, room=sid)
        emit('c4_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'host_name': room_info['host_name'],
            'guest_name': user_name,
            'player': 0,
            'turn': starter
        }, room=room_info['host_sid'])

@socketio.on('leave_c4_room')
def handle_leave_c4_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id:
        return
    sid = request.sid
    try:
        leave_room(room_id)
    except Exception:
        pass
    room_info = active_c4_rooms.get(room_id)
    if room_info:
        if room_info.get('host_sid') == sid or room_info.get('guest_sid') == sid:
            emit('c4_player_left', {'room_id': room_id}, room=room_id)
            active_c4_rooms.pop(room_id, None)

@socketio.on('c4_move')
def handle_c4_move(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    try:
        col = int(data.get('col'))
    except (ValueError, TypeError):
        return
    if not (0 <= col < C4_COLS):
        return

    room_info = active_c4_rooms.get(room_id)
    if not room_info:
        return

    sid = request.sid
    turn = room_info.get('turn', 0)
    expected_sid = room_info.get('host_sid') if turn == 0 else room_info.get('guest_sid')
    user_uid = str(current_user.id) if current_user.is_authenticated else None

    # Re-seat reconnected authenticated player to their seat
    if user_uid:
        if turn == 0 and user_uid == room_info.get('host_user_id'):
            if sid != room_info.get('host_sid'):
                room_info['host_sid'] = sid
                join_room(room_id)
            expected_sid = sid
        elif turn == 1 and user_uid == room_info.get('guest_user_id'):
            if sid != room_info.get('guest_sid'):
                room_info['guest_sid'] = sid
                join_room(room_id)
            expected_sid = sid

    if sid != expected_sid:
        return

    board = room_info['board']
    # Find lowest available row in column
    drop_row = -1
    for r in range(C4_ROWS - 1, -1, -1):
        if board[r][col] == -1:
            drop_row = r
            break
    if drop_row == -1:
        return

    board[drop_row][col] = turn
    win_line = check_c4_win(board, drop_row, col, turn)
    is_draw = (win_line is None) and all(board[0][c] != -1 for c in range(C4_COLS))

    winner = None
    if win_line:
        winner = turn
        room_info['scores'][turn] += 1
    elif is_draw:
        room_info['scores'][2] += 1

    next_turn = 1 - turn
    room_info['turn'] = next_turn

    emit('c4_move_made', {
        'row': drop_row,
        'col': col,
        'player': turn,
        'winner': winner,
        'win_line': win_line,
        'is_draw': is_draw,
        'next_turn': next_turn,
        'scores': room_info['scores'],
        'board': board
    }, room=room_id)

    # Record completed round. Keyed by room + round number so a duplicate or
    # retried move can never write a second award for the same round.
    if winner is not None or is_draw:
        host_uid = room_info.get('host_user_id')
        guest_uid = room_info.get('guest_user_id')
        if host_uid and guest_uid:
            round_no = _safe_int(room_info.get('round_no'), default=0, lo=0)
            winner_id = None
            if winner == 0:
                winner_id = host_uid
            elif winner == 1:
                winner_id = guest_uid
            if room_info.get('recorded_match_no') != round_no:
                room_info['recorded_match_no'] = round_no
                record_match_result(
                    game='connect_four', room_id=room_id,
                    players=[
                        {'user_id': host_uid, 'username': room_info.get('host_name', 'P1'), 'side': 'host'},
                        {'user_id': guest_uid, 'username': room_info.get('guest_name', 'P2'), 'side': 'guest'}
                    ],
                    winner_id=winner_id,
                    score={'host': room_info['scores'][0], 'guest': room_info['scores'][1], 'draws': room_info['scores'][2]},
                    metadata={'mode': 'online', 'round': round_no},
                    bond_id=room_info.get('bond_id'),
                    match_key=f'connect_four:{room_id}:{round_no}',
                    match_no=round_no
                )

@socketio.on('c4_restart')
def handle_c4_restart(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    room_info = active_c4_rooms.get(room_id)
    if not _duel_member(room_info, request.sid):
        return
    room_info['board'] = [[-1] * C4_COLS for _ in range(C4_ROWS)]
    next_starter = secrets.choice([0, 1])
    room_info['starter'] = next_starter
    room_info['turn'] = next_starter
    room_info['round_no'] = int(room_info.get('round_no', 0) or 0) + 1
    emit('c4_restarted', {'turn': next_starter, 'round_no': room_info['round_no']}, room=room_id)

@socketio.on('find_c4_match')
def handle_find_c4_match(data=None, *args, **kwargs):
    sid = request.sid
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    req_data = data if isinstance(data, dict) else {}
    streak = _safe_int(req_data.get('streak', 0) or 0, default=0)
    score = _safe_int(req_data.get('score', 0) or 0, default=0)
    mode = req_data.get('mode', 'auto')

    global c4_matchmaking_queue
    c4_matchmaking_queue = [q for q in c4_matchmaking_queue if q['sid'] != sid]

    if mode == 'auto' and c4_matchmaking_queue:
        opponent = c4_matchmaking_queue.pop(0)
        room_id = f"c4_{secrets.token_hex(4)}"

        starter = secrets.choice([0, 1])
        user_id = str(current_user.id) if current_user.is_authenticated else None
        active_c4_rooms[room_id] = {
            'host_sid': opponent['sid'],
            'host_name': opponent['user_name'],
            'host_user_id': opponent.get('user_id'),
            'guest_sid': sid,
            'guest_name': user_name,
            'guest_user_id': user_id,
            'board': [[-1] * C4_COLS for _ in range(C4_ROWS)],
            'starter': starter,
            'turn': starter,
            'round_no': 0,
            'recorded_match_no': -1,
            'scores': [0, 0, 0],
            'created_at': datetime.datetime.now(datetime.timezone.utc),
        }
        try:
            join_room(room_id, sid=opponent['sid'])
            join_room(room_id, sid=sid)
        except Exception:
            pass

        emit('c4_match_found', {
            'room_id': room_id,
            'is_host': True,
            'host_name': opponent['user_name'],
            'guest_name': user_name,
            'player': 0,
            'turn': starter
        }, room=opponent['sid'])

        emit('c4_match_found', {
            'room_id': room_id,
            'is_host': False,
            'host_name': opponent['user_name'],
            'guest_name': user_name,
            'player': 1,
            'turn': starter
        }, room=sid)

        broadcast_matchmaking_queue(c4_matchmaking_queue, 'c4_queue_updated')
    else:
        c4_matchmaking_queue.append({
            'sid': sid,
            'user_name': user_name,
            'user_id': str(current_user.id) if current_user.is_authenticated else None,
            'streak': streak,
            'score': score,
            'created_at': datetime.datetime.now(datetime.timezone.utc)
        })
        broadcast_matchmaking_queue(c4_matchmaking_queue, 'c4_queue_updated')
        emit('c4_matchmaking_waiting', {'status': 'waiting'}, room=sid)

@socketio.on('cancel_c4_matchmaking')
def handle_cancel_c4_matchmaking(data=None, *args, **kwargs):
    sid = request.sid
    global c4_matchmaking_queue
    c4_matchmaking_queue = [q for q in c4_matchmaking_queue if q['sid'] != sid]
    broadcast_matchmaking_queue(c4_matchmaking_queue, 'c4_queue_updated')
    emit('c4_matchmaking_cancelled', {'status': 'cancelled'}, room=sid)


# --- Gomoku 15x15 1v1 Handlers (server-authoritative, mirrors Connect Four) ---
active_gomoku_rooms = {}
gomoku_matchmaking_queue = []

GOMOKU_SIZE = 15
GOMOKU_CELLS = GOMOKU_SIZE * GOMOKU_SIZE

def check_gomoku_win(board, r, c, player):
    """Return the winning line (5+ stones) through (r, c), or None."""
    n = GOMOKU_SIZE
    for dr, dc in ((0, 1), (1, 0), (1, 1), (1, -1)):
        line = [(r, c)]
        nr, nc = r + dr, c + dc
        while 0 <= nr < n and 0 <= nc < n and board[nr * n + nc] == player:
            line.append((nr, nc))
            nr += dr
            nc += dc
        nr, nc = r - dr, c - dc
        while 0 <= nr < n and 0 <= nc < n and board[nr * n + nc] == player:
            line.insert(0, (nr, nc))
            nr -= dr
            nc -= dc
        if len(line) >= 5:
            return line
    return None


def _gomoku_new_room(sid, user_name, user_uid, bond_id=None):
    return {
        'host_sid': sid,
        'host_name': user_name,
        'host_user_id': user_uid,
        'guest_sid': None,
        'guest_name': None,
        'guest_user_id': None,
        'board': [-1] * GOMOKU_CELLS,
        'turn': 0,
        'moves': 0,
        'scores': [0, 0, 0],
        'match_no': 0,
        'recorded_match_no': -1,
        'bond_id': bond_id,
        'tournament_id': None,
        'created_at': datetime.datetime.now(datetime.timezone.utc),
    }


@socketio.on('join_gomoku_room')
def handle_join_gomoku_room(data=None, *args, **kwargs):
    payload = data if isinstance(data, dict) else {}
    room_id = payload.get('room_id')
    if not room_id or not isinstance(room_id, str):
        return
    room_id = room_id.strip()[:32]
    if not room_id:
        return
    _prune_unattended_game_rooms()
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    sid = request.sid
    user_uid = str(current_user.id) if current_user.is_authenticated else None
    room_info = active_gomoku_rooms.get(room_id)
    if not _room_creation_allowed(room_info):
        return
    seat = _seat_status(room_info, sid, user_uid)
    if seat == 'full':
        emit('gomoku_room_error', {'message': 'Room is already full.'}, room=sid)
        return
    join_room(room_id)
    if not room_info:
        room_info = _gomoku_new_room(sid, user_name, user_uid, payload.get('bond_id'))
        active_gomoku_rooms[room_id] = room_info
        emit('gomoku_room_joined', {'room_id': room_id, 'is_host': True, 'host_name': user_name,
                                    'guest_name': None, 'player': 0}, room=sid)
    elif seat == 'host':
        if room_info.get('host_sid') != sid:
            room_info['host_sid'] = sid
        emit('gomoku_room_joined', {'room_id': room_id, 'is_host': True, 'host_name': room_info['host_name'],
                                    'guest_name': room_info.get('guest_name'), 'player': 0,
                                    'turn': room_info.get('turn', 0), 'board': list(room_info.get('board', [None]*225)),
                                    'scores': list(room_info.get('scores', [0, 0])), 'rejoined': True}, room=sid)
    elif seat == 'guest':
        if room_info.get('guest_sid') != sid:
            room_info['guest_sid'] = sid
        emit('gomoku_room_joined', {'room_id': room_id, 'is_host': False, 'host_name': room_info['host_name'],
                                    'guest_name': room_info['guest_name'], 'player': 1,
                                    'turn': room_info.get('turn', 0), 'board': list(room_info.get('board', [None]*225)),
                                    'scores': list(room_info.get('scores', [0, 0])), 'rejoined': True}, room=sid)
    else:
        starter = secrets.choice([0, 1])
        room_info.update({'guest_sid': sid, 'guest_name': user_name, 'guest_user_id': user_uid,
                          'starter': starter, 'turn': starter})
        emit('gomoku_room_joined', {'room_id': room_id, 'is_host': False, 'host_name': room_info['host_name'],
                                    'guest_name': user_name, 'player': 1, 'turn': starter}, room=sid)
        emit('gomoku_room_joined', {'room_id': room_id, 'is_host': True, 'host_name': room_info['host_name'],
                                    'guest_name': user_name, 'player': 0, 'turn': starter}, room=room_info['host_sid'])

@socketio.on('leave_gomoku_room')
def handle_leave_gomoku_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id:
        return
    sid = request.sid
    try:
        leave_room(room_id)
    except Exception:
        pass
    room_info = active_gomoku_rooms.get(room_id)
    if room_info and (room_info.get('host_sid') == sid or room_info.get('guest_sid') == sid):
        emit('gomoku_player_left', {'room_id': room_id}, room=room_id)
        active_gomoku_rooms.pop(room_id, None)

@socketio.on('gomoku_move')
def handle_gomoku_move(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    try:
        idx = int(data.get('idx'))
    except (ValueError, TypeError):
        return
    if not (0 <= idx < GOMOKU_CELLS):
        return
    room_info = active_gomoku_rooms.get(room_id)
    if not room_info:
        return
    sid = request.sid
    turn = room_info.get('turn', 0)
    expected_sid = room_info.get('host_sid') if turn == 0 else room_info.get('guest_sid')
    user_uid = str(current_user.id) if current_user.is_authenticated else None

    # Re-seat reconnected authenticated player to their seat
    if user_uid:
        if turn == 0 and user_uid == room_info.get('host_user_id'):
            if sid != room_info.get('host_sid'):
                room_info['host_sid'] = sid
                join_room(room_id)
            expected_sid = sid
        elif turn == 1 and user_uid == room_info.get('guest_user_id'):
            if sid != room_info.get('guest_sid'):
                room_info['guest_sid'] = sid
                join_room(room_id)
            expected_sid = sid

    if sid != expected_sid or room_info['board'][idx] != -1:
        return
    room_info['board'][idx] = turn
    room_info['moves'] += 1
    r, c = divmod(idx, GOMOKU_SIZE)
    win_line = check_gomoku_win(room_info['board'], r, c, turn)
    is_draw = (win_line is None) and room_info['moves'] >= GOMOKU_CELLS
    winner = None
    if win_line:
        winner = turn
        room_info['scores'][turn] += 1
    elif is_draw:
        room_info['scores'][2] += 1
    room_info['turn'] = 1 - turn
    emit('gomoku_move_made', {'idx': idx, 'r': r, 'c': c, 'player': turn, 'winner': winner,
                              'win_line': win_line, 'is_draw': is_draw, 'next_turn': room_info['turn'],
                              'scores': room_info['scores']}, room=room_id)
    if winner is not None or is_draw:
        host_uid = room_info.get('host_user_id')
        guest_uid = room_info.get('guest_user_id')
        if host_uid and guest_uid:
            winner_id = host_uid if winner == 0 else (guest_uid if winner == 1 else None)
            match_no = _safe_int(room_info.get('match_no'), default=0, lo=0)
            if room_info.get('recorded_match_no') != match_no:
                room_info['recorded_match_no'] = match_no
                record_match_result(
                    game='gomoku', room_id=room_id,
                    players=[{'user_id': host_uid, 'username': room_info.get('host_name', 'P1'), 'side': 'host'},
                             {'user_id': guest_uid, 'username': room_info.get('guest_name', 'P2'), 'side': 'guest'}],
                    winner_id=winner_id,
                    score={'host': room_info['scores'][0], 'guest': room_info['scores'][1], 'draws': room_info['scores'][2]},
                    metadata={'mode': 'online'}, bond_id=room_info.get('bond_id'),
                    match_key=f'gomoku:{room_id}:{match_no}',
                    match_no=match_no
                )

@socketio.on('gomoku_restart')
def handle_gomoku_restart(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_info = active_gomoku_rooms.get(data.get('room_id'))
    if not _duel_member(room_info, request.sid):
        return
    room_info['board'] = [-1] * GOMOKU_CELLS
    room_info['moves'] = 0
    room_info['turn'] = secrets.choice([0, 1])
    room_info['match_no'] = int(room_info.get('match_no', 0) or 0) + 1
    emit('gomoku_restarted', {'turn': room_info['turn'], 'match_no': room_info['match_no']}, room=data.get('room_id'))

@socketio.on('find_gomoku_match')
def handle_find_gomoku_match(data=None, *args, **kwargs):
    sid = request.sid
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    req_data = data if isinstance(data, dict) else {}
    global gomoku_matchmaking_queue
    gomoku_matchmaking_queue = [q for q in gomoku_matchmaking_queue if q['sid'] != sid]
    if req_data.get('mode', 'auto') == 'auto' and gomoku_matchmaking_queue:
        opponent = gomoku_matchmaking_queue.pop(0)
        room_id = f"gomoku_{secrets.token_hex(4)}"
        user_id = str(current_user.id) if current_user.is_authenticated else None
        starter = secrets.choice([0, 1])
        active_gomoku_rooms[room_id] = _gomoku_new_room(opponent['sid'], opponent['user_name'], opponent.get('user_id'))
        active_gomoku_rooms[room_id].update({'guest_sid': sid, 'guest_name': user_name, 'guest_user_id': user_id,
                                             'starter': starter, 'turn': starter})
        try:
            join_room(room_id, sid=opponent['sid'])
            join_room(room_id, sid=sid)
        except Exception:
            pass
        emit('gomoku_match_found', {'room_id': room_id, 'is_host': True, 'host_name': opponent['user_name'],
                                    'guest_name': user_name, 'player': 0, 'turn': starter}, room=opponent['sid'])
        emit('gomoku_match_found', {'room_id': room_id, 'is_host': False, 'host_name': opponent['user_name'],
                                    'guest_name': user_name, 'player': 1, 'turn': starter}, room=sid)
        broadcast_matchmaking_queue(gomoku_matchmaking_queue, 'gomoku_queue_updated')
    else:
        gomoku_matchmaking_queue.append({'sid': sid, 'user_name': user_name,
                                         'user_id': str(current_user.id) if current_user.is_authenticated else None,
                                         'created_at': datetime.datetime.now(datetime.timezone.utc)})
        broadcast_matchmaking_queue(gomoku_matchmaking_queue, 'gomoku_queue_updated')
        emit('gomoku_matchmaking_waiting', {'status': 'waiting'}, room=sid)

@socketio.on('cancel_gomoku_matchmaking')
def handle_cancel_gomoku_matchmaking(data=None, *args, **kwargs):
    sid = request.sid
    global gomoku_matchmaking_queue
    gomoku_matchmaking_queue = [q for q in gomoku_matchmaking_queue if q['sid'] != sid]
    broadcast_matchmaking_queue(gomoku_matchmaking_queue, 'gomoku_queue_updated')
    emit('gomoku_matchmaking_cancelled', {'status': 'cancelled'}, room=sid)


# --- Whack-'Em-All Score-Duel Handlers (same-seed rounds, scores only) ---
# Plausibility ceiling for a 30s round (~16 taps/s, generous). Anything above
# is forged; legit play never reaches it. Confirm the number on real devices.
WHACK_MAX_ROUND_SCORE = 500
active_whack_rooms = {}
whack_matchmaking_queue = []

WHACK_ROUND_SECS = 30

@socketio.on('join_whack_room')
def handle_join_whack_room(data=None, *args, **kwargs):
    payload = data if isinstance(data, dict) else {}
    room_id = payload.get('room_id')
    if not room_id or not isinstance(room_id, str):
        return
    room_id = room_id.strip()[:32]
    if not room_id:
        return
    _prune_unattended_game_rooms()
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    sid = request.sid
    user_uid = str(current_user.id) if current_user.is_authenticated else None
    room_info = active_whack_rooms.get(room_id)
    if not _room_creation_allowed(room_info):
        return
    seat = _seat_status(room_info, sid, user_uid)
    if seat == 'full':
        emit('whack_room_error', {'message': 'Room is already full.'}, room=sid)
        return
    join_room(room_id)
    if not room_info:
        try:
            seed = int(payload.get('seed', 0)) or secrets.randbelow(2 ** 31)
        except (ValueError, TypeError):
            seed = secrets.randbelow(2 ** 31)
        room_info = {
            'host_sid': sid, 'host_name': user_name, 'host_user_id': user_uid,
            'guest_sid': None, 'guest_name': None, 'guest_user_id': None,
            'seed': seed, 'scores': [0, 0], 'finished': [False, False],
            'bond_id': payload.get('bond_id'),
            'created_at': datetime.datetime.now(datetime.timezone.utc),
        }
        active_whack_rooms[room_id] = room_info
        emit('whack_room_joined', {'room_id': room_id, 'is_host': True, 'player': 0,
                                   'seed': seed, 'host_name': user_name, 'guest_name': None}, room=sid)
    elif seat == 'host':
        if room_info.get('host_sid') != sid:
            room_info['host_sid'] = sid
        emit('whack_room_joined', {'room_id': room_id, 'is_host': True, 'player': 0,
                                   'seed': room_info['seed'], 'host_name': room_info['host_name'],
                                   'guest_name': room_info.get('guest_name')}, room=sid)
    elif seat == 'guest':
        if room_info.get('guest_sid') != sid:
            room_info['guest_sid'] = sid
        emit('whack_room_joined', {'room_id': room_id, 'is_host': False, 'player': 1,
                                   'seed': room_info['seed'], 'host_name': room_info['host_name'],
                                   'guest_name': room_info['guest_name']}, room=sid)
    else:
        room_info.update({'guest_sid': sid, 'guest_name': user_name, 'guest_user_id': user_uid})
        emit('whack_room_joined', {'room_id': room_id, 'is_host': False, 'player': 1,
                                   'seed': room_info['seed'], 'host_name': room_info['host_name'],
                                   'guest_name': user_name}, room=sid)
        emit('whack_room_joined', {'room_id': room_id, 'is_host': True, 'player': 0,
                                   'seed': room_info['seed'], 'host_name': room_info['host_name'],
                                   'guest_name': user_name}, room=room_info['host_sid'])

@socketio.on('leave_whack_room')
def handle_leave_whack_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id:
        return
    sid = request.sid
    try:
        leave_room(room_id)
    except Exception:
        pass
    room_info = active_whack_rooms.get(room_id)
    if room_info and (room_info.get('host_sid') == sid or room_info.get('guest_sid') == sid):
        emit('whack_player_left', {'room_id': room_id}, room=room_id)
        active_whack_rooms.pop(room_id, None)

@socketio.on('whack_score')
def handle_whack_score(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    room_info = active_whack_rooms.get(room_id)
    if not room_info:
        return
    sid = request.sid
    score = _safe_int(data.get('score', 0), default=None, lo=0, hi=WHACK_MAX_ROUND_SCORE)
    if score is None:
        return
    if sid == room_info.get('host_sid'):
        room_info['scores'][0] = score
    elif sid == room_info.get('guest_sid'):
        room_info['scores'][1] = score
    else:
        return
    emit('whack_state', {'scores': room_info['scores']}, room=room_id, include_self=False)

@socketio.on('whack_finish')
def handle_whack_finish(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    room_info = active_whack_rooms.get(room_id)
    if not room_info:
        return
    sid = request.sid
    score = _safe_int(data.get('score', 0), default=None, lo=0, hi=WHACK_MAX_ROUND_SCORE)
    if score is None:
        return
    idx = 0 if sid == room_info.get('host_sid') else (1 if sid == room_info.get('guest_sid') else None)
    if idx is None:
        return
    room_info['scores'][idx] = score
    room_info['finished'][idx] = True
    if all(room_info['finished']):
        scores = room_info['scores']
        winner_id = None
        host_uid = room_info.get('host_user_id')
        guest_uid = room_info.get('guest_user_id')
        if scores[0] != scores[1]:
            winner_id = host_uid if scores[0] > scores[1] else guest_uid
        emit('whack_result', {'scores': scores, 'winner': 0 if scores[0] > scores[1] else (1 if scores[1] > scores[0] else None)}, room=room_id)
        if host_uid and guest_uid:
            match_no = _safe_int(room_info.get('match_no'), default=0, lo=0)
            if room_info.get('recorded_match_no') != match_no:
                room_info['recorded_match_no'] = match_no
                record_match_result(
                    game='whack_a_mole', room_id=room_id,
                    players=[{'user_id': host_uid, 'username': room_info.get('host_name', 'P1'), 'side': 'host'},
                             {'user_id': guest_uid, 'username': room_info.get('guest_name', 'P2'), 'side': 'guest'}],
                    winner_id=winner_id, score={'host': scores[0], 'guest': scores[1]},
                    metadata={'mode': 'online'}, bond_id=room_info.get('bond_id'),
                    match_key=f'whack_a_mole:{room_id}:{match_no}',
                    match_no=match_no
                )
    else:
        emit('whack_state', {'scores': room_info['scores']}, room=room_id, include_self=False)

@socketio.on('find_whack_match')
def handle_find_whack_match(data=None, *args, **kwargs):
    sid = request.sid
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    req_data = data if isinstance(data, dict) else {}
    global whack_matchmaking_queue
    whack_matchmaking_queue = [q for q in whack_matchmaking_queue if q['sid'] != sid]
    if req_data.get('mode', 'auto') == 'auto' and whack_matchmaking_queue:
        opponent = whack_matchmaking_queue.pop(0)
        room_id = f"whack_{secrets.token_hex(4)}"
        user_id = str(current_user.id) if current_user.is_authenticated else None
        seed = secrets.randbelow(2 ** 31)
        active_whack_rooms[room_id] = {
            'host_sid': opponent['sid'], 'host_name': opponent['user_name'], 'host_user_id': opponent.get('user_id'),
            'guest_sid': sid, 'guest_name': user_name, 'guest_user_id': user_id,
            'seed': seed, 'scores': [0, 0], 'finished': [False, False],
            'match_no': 0,
            'recorded_match_no': -1,
            'created_at': datetime.datetime.now(datetime.timezone.utc),
        }
        try:
            join_room(room_id, sid=opponent['sid'])
            join_room(room_id, sid=sid)
        except Exception:
            pass
        emit('whack_match_found', {'room_id': room_id, 'seed': seed, 'is_host': True,
                                   'host_name': opponent['user_name'], 'guest_name': user_name, 'player': 0}, room=opponent['sid'])
        emit('whack_match_found', {'room_id': room_id, 'seed': seed, 'is_host': False,
                                   'host_name': opponent['user_name'], 'guest_name': user_name, 'player': 1}, room=sid)
        broadcast_matchmaking_queue(whack_matchmaking_queue, 'whack_queue_updated')
    else:
        whack_matchmaking_queue.append({'sid': sid, 'user_name': user_name,
                                        'user_id': str(current_user.id) if current_user.is_authenticated else None,
                                        'created_at': datetime.datetime.now(datetime.timezone.utc)})
        broadcast_matchmaking_queue(whack_matchmaking_queue, 'whack_queue_updated')
        emit('whack_matchmaking_waiting', {'status': 'waiting'}, room=sid)

@socketio.on('cancel_whack_matchmaking')
def handle_cancel_whack_matchmaking(data=None, *args, **kwargs):
    sid = request.sid
    global whack_matchmaking_queue
    whack_matchmaking_queue = [q for q in whack_matchmaking_queue if q['sid'] != sid]
    broadcast_matchmaking_queue(whack_matchmaking_queue, 'whack_queue_updated')
    emit('whack_matchmaking_cancelled', {'status': 'cancelled'}, room=sid)


# --- Sudoku Together Co-op Handlers (shared grid, mirrors Team Crossword) ---
active_sudoku_rooms = {}
SUDOKU_ROOM_TTL_HOURS = 6


def _prune_sudoku_rooms():
    """Drop rooms nobody has touched for a long while (crashed tabs, lost links)."""
    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=SUDOKU_ROOM_TTL_HOURS)
    for room_id, info in list(active_sudoku_rooms.items()):
        touched = info.get('touched_at') or info.get('created_at')
        try:
            stale = bool(touched) and touched < cutoff
        except TypeError:
            stale = False  # mixed naive/aware timestamps: leave the room alone
        if stale:
            active_sudoku_rooms.pop(room_id, None)


@socketio.on('join_sudoku_room')
def handle_join_sudoku_room(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    if not room_id or not isinstance(room_id, str):
        return
    room_id = room_id.strip()[:32]
    if not room_id:
        return
    sid = request.sid
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Partner'
    user_uid = str(current_user.id) if current_user.is_authenticated else None
    client_token = str(data.get('client_token') or '')[:96]
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    _prune_sudoku_rooms()
    room_info = active_sudoku_rooms.get(room_id)
    if not room_info:
        if not _room_creation_allowed(room_info):
            emit('sudoku_room_error', {'message': 'Log in to start a room.'}, room=sid)
            return
        room_info = {
            'host_sid': sid, 'host_name': user_name, 'host_user_id': user_uid,
            'host_token': client_token or None,
            'guest_sid': None, 'guest_name': None, 'guest_user_id': None,
            'guest_token': None,
            'grid': [0] * 81, 'puzzle': None, 'restarter_sid': None,
            'bond_id': data.get('bond_id'),
            'created_at': now_utc, 'touched_at': now_utc,
        }
        active_sudoku_rooms[room_id] = room_info
        join_room(room_id)
        emit('sudoku_room_joined', {'room_id': room_id, 'is_host': True, 'grid': room_info['grid'],
                                    'partner_name': None, 'has_puzzle': False}, room=sid)
        return
    # A stable per-room token reclaims a seat after a reconnect, which changes
    # the sid; without it a refreshed guest would look like a third player.
    seat = None
    if client_token and client_token == room_info.get('host_token'):
        seat = 'host'
    elif client_token and client_token == room_info.get('guest_token'):
        seat = 'guest'
    if seat is None:
        seat = _seat_status(room_info, sid, user_uid)
    if seat == 'full':
        emit('sudoku_room_error', {'message': 'Room is already full.'}, room=sid)
        return
    room_info['touched_at'] = now_utc
    if seat == 'host':
        room_info['host_sid'] = sid
        room_info['host_name'] = user_name
        room_info['host_user_id'] = user_uid
        if client_token:
            room_info['host_token'] = client_token
    else:
        is_new_partner = room_info.get('guest_sid') != sid
        room_info['guest_sid'] = sid
        room_info['guest_name'] = user_name
        room_info['guest_user_id'] = user_uid
        if client_token:
            room_info['guest_token'] = client_token
        if is_new_partner and room_info.get('host_sid'):
            emit('sudoku_room_joined', {'room_id': room_id, 'is_host': True,
                                        'grid': room_info['grid'],
                                        'has_puzzle': bool(room_info.get('puzzle')),
                                        'partner_name': user_name}, room=room_info['host_sid'])
    join_room(room_id)
    partner_name = room_info.get('guest_name') if seat == 'host' else room_info.get('host_name')
    emit('sudoku_room_joined', {'room_id': room_id, 'is_host': seat == 'host',
                                'grid': room_info['grid'],
                                'has_puzzle': bool(room_info.get('puzzle')),
                                'partner_name': partner_name}, room=sid)
    if room_info.get('puzzle'):
        emit('sudoku_puzzle', room_info['puzzle'], room=sid)

@socketio.on('sudoku_puzzle_share')
def handle_sudoku_puzzle_share(data=None, *args, **kwargs):
    """First share wins: one shared puzzle per room so partners never diverge.

    The board must be a real sudoku with exactly one solution — a bogus
    solution would mark a partner's correct digits as mistakes.
    """
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    room_info = active_sudoku_rooms.get(room_id)
    if not room_info or not _duel_member(room_info, request.sid):
        return
    if room_info.get('puzzle') is not None:
        return
    from blueprints.game import _sudoku_valid_board
    puzzle = data.get('puzzle')
    solution = data.get('solution')
    if not _sudoku_valid_board(puzzle, solution):
        return
    flat_p = [int(x) for row in puzzle for x in row]
    flat_s = [int(x) for row in solution for x in row]
    room_info['puzzle'] = {
        'puzzle': [flat_p[i * 9:(i + 1) * 9] for i in range(9)],
        'solution': [flat_s[i * 9:(i + 1) * 9] for i in range(9)],
        'difficulty': _sudoku_normalized_difficulty(data.get('difficulty')),
        'source': 'partner',
    }
    # Seed the room grid with the givens so "solved" can compare the whole board.
    room_info['grid'] = list(flat_p)
    room_info['touched_at'] = datetime.datetime.now(datetime.timezone.utc)
    emit('sudoku_puzzle', room_info['puzzle'], room=room_id, include_self=False)


def _sudoku_normalized_difficulty(value):
    label = str(value or 'medium').strip().lower()
    return label if label in ('easy', 'medium', 'hard') else 'medium'

@socketio.on('sudoku_cell_update')
def handle_sudoku_cell_update(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    try:
        r, c, v = int(data.get('r', -1)), int(data.get('c', -1)), int(data.get('v', -1))
    except (ValueError, TypeError):
        return
    if not (0 <= r < 9 and 0 <= c < 9 and 0 <= v <= 9):
        return
    room_info = active_sudoku_rooms.get(room_id)
    if not room_info or not _duel_member(room_info, request.sid):
        return
    # Only accept edits on playable cells, and only the correct digit: the
    # sender keeps wrong taps local, so a relayed write must be a real move.
    shared = room_info.get('puzzle')
    if not shared:
        return
    if shared['puzzle'][r][c] != 0:
        return
    if v != 0 and v != shared['solution'][r][c]:
        return
    room_info['grid'][r * 9 + c] = v
    room_info['touched_at'] = datetime.datetime.now(datetime.timezone.utc)
    emit('sudoku_cell_update', {'r': r, 'c': c, 'v': v}, room=room_id, include_self=False)

@socketio.on('sudoku_cursor_move')
def handle_sudoku_cursor_move(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    try:
        r, c = int(data.get('r', -1)), int(data.get('c', -1))
    except (ValueError, TypeError):
        return
    room_info = active_sudoku_rooms.get(room_id)
    if room_info and _duel_member(room_info, request.sid) and 0 <= r < 9 and 0 <= c < 9:
        emit('sudoku_cursor_move', {'r': r, 'c': c}, room=room_id, include_self=False)

@socketio.on('sudoku_restart')
def handle_sudoku_restart(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_info = active_sudoku_rooms.get(data.get('room_id'))
    if not room_info or not _duel_member(room_info, request.sid):
        return
    if room_info.get('host_sid') != request.sid:
        return
    room_info['grid'] = [0] * 81
    room_info['puzzle'] = None
    room_info['restarter_sid'] = request.sid
    room_info['touched_at'] = datetime.datetime.now(datetime.timezone.utc)
    emit('sudoku_restarted', {'restarter': request.sid}, room=data.get('room_id'))

@socketio.on('sudoku_solved')
def handle_sudoku_solved(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_info = active_sudoku_rooms.get(data.get('room_id'))
    if not room_info or not _duel_member(room_info, request.sid):
        return
    shared = room_info.get('puzzle')
    if not shared:
        return
    # The room grid is the shared truth; only announce a genuinely finished board.
    grid = room_info.get('grid') or []
    solution = shared.get('solution') or []
    if len(grid) != 81 or len(solution) != 9:
        return
    for r in range(9):
        for c in range(9):
            if grid[r * 9 + c] != solution[r][c]:
                return
    emit('sudoku_solved', {}, room=data.get('room_id'), include_self=False)

@socketio.on('leave_sudoku_room')
def handle_leave_sudoku_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id:
        return
    sid = request.sid
    try:
        leave_room(room_id)
    except Exception:
        pass
    room_info = active_sudoku_rooms.get(room_id)
    if not room_info:
        return
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    if room_info.get('host_sid') == sid:
        guest_sid = room_info.get('guest_sid')
        if not guest_sid:
            active_sudoku_rooms.pop(room_id, None)
            return
        # Promote the remaining player instead of deleting the room, otherwise
        # their writes would be rejected and the shared board would be gone.
        room_info['host_sid'] = guest_sid
        room_info['host_name'] = room_info.get('guest_name') or 'Host'
        room_info['host_user_id'] = room_info.get('guest_user_id')
        room_info['host_token'] = room_info.get('guest_token')
        room_info['guest_sid'] = None
        room_info['guest_name'] = None
        room_info['guest_user_id'] = None
        room_info['guest_token'] = None
        room_info['touched_at'] = now_utc
        emit('sudoku_partner_left', {'room_id': room_id, 'reason': 'left'}, room=room_id)
        emit('sudoku_room_joined', {'room_id': room_id, 'is_host': True,
                                    'grid': room_info['grid'],
                                    'has_puzzle': bool(room_info.get('puzzle')),
                                    'partner_name': None}, room=guest_sid)
    elif room_info.get('guest_sid') == sid:
        room_info['guest_sid'] = None
        room_info['guest_name'] = None
        room_info['guest_user_id'] = None
        room_info['guest_token'] = None
        room_info['touched_at'] = now_utc
        emit('sudoku_partner_left', {'room_id': room_id, 'reason': 'left'}, room=room_id)


# --- Air Hockey 1v1 Handlers (host-authoritative relay, mirrors Pong) ---
active_air_rooms = {}
air_matchmaking_queue = []
AIR_TARGET = 7

def _air_new_room(sid, user_name, user_uid, bond_id=None):
    return {
        'host_sid': sid, 'host_name': user_name, 'host_user_id': user_uid,
        'guest_sid': None, 'guest_name': None, 'guest_user_id': None,
        'scores': [0, 0], 'target': AIR_TARGET, 'bond_id': bond_id,
        'tournament_id': None,
        'match_no': 0,
        'recorded_match_no': -1,
        'created_at': datetime.datetime.now(datetime.timezone.utc),
    }

@socketio.on('join_air_room')
def handle_join_air_room(data=None, *args, **kwargs):
    payload = data if isinstance(data, dict) else {}
    room_id = payload.get('room_id')
    if not room_id or not isinstance(room_id, str):
        return
    room_id = room_id.strip()[:32]
    if not room_id:
        return
    _prune_unattended_game_rooms()
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    sid = request.sid
    user_uid = str(current_user.id) if current_user.is_authenticated else None
    room_info = active_air_rooms.get(room_id)
    if not room_info and not _room_creation_allowed(room_info):
        _guest_room_error('air_room_error')
        return
    if not room_info:
        join_room(room_id)
        room_info = _air_new_room(sid, user_name, user_uid, payload.get('bond_id'))
        active_air_rooms[room_id] = room_info
        emit('air_room_joined', {'room_id': room_id, 'is_host': True, 'player': 0, 'target': AIR_TARGET,
                                 'host_name': user_name, 'guest_name': None}, room=sid)
        return
    seat = _seat_status(room_info, sid, user_uid)
    if seat == 'full':
        emit('air_room_error', {'message': 'Room is already full.'}, room=sid)
        return
    join_room(room_id)
    if seat == 'host':
        room_info['host_sid'] = sid
        room_info['host_name'] = user_name
        if user_uid:
            room_info['host_user_id'] = user_uid
        emit('air_room_joined', {'room_id': room_id, 'is_host': True, 'player': 0, 'target': room_info.get('target', AIR_TARGET),
                                 'host_name': room_info['host_name'], 'guest_name': room_info.get('guest_name'),
                                 'scores': list(room_info.get('scores', [0, 0])), 'rejoined': True}, room=sid)
    elif seat == 'guest':
        room_info['guest_sid'] = sid
        room_info['guest_name'] = user_name
        if user_uid:
            room_info['guest_user_id'] = user_uid
        emit('air_room_joined', {'room_id': room_id, 'is_host': False, 'player': 1, 'target': room_info.get('target', AIR_TARGET),
                                 'host_name': room_info['host_name'], 'guest_name': room_info['guest_name'],
                                 'scores': list(room_info.get('scores', [0, 0])), 'rejoined': True}, room=sid)
    else:
        room_info.update({'guest_sid': sid, 'guest_name': user_name, 'guest_user_id': user_uid})
        emit('air_room_joined', {'room_id': room_id, 'is_host': False, 'player': 1, 'target': room_info.get('target', AIR_TARGET),
                                 'host_name': room_info['host_name'], 'guest_name': user_name}, room=sid)
        emit('air_room_joined', {'room_id': room_id, 'is_host': True, 'player': 0, 'target': room_info.get('target', AIR_TARGET),
                                 'host_name': room_info['host_name'], 'guest_name': user_name}, room=room_info['host_sid'])

@socketio.on('leave_air_room')
def handle_leave_air_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id:
        return
    sid = request.sid
    try:
        leave_room(room_id)
    except Exception:
        pass
    room_info = active_air_rooms.get(room_id)
    if room_info and (room_info.get('host_sid') == sid or room_info.get('guest_sid') == sid):
        emit('air_player_left', {'room_id': room_id}, room=room_id)
        active_air_rooms.pop(room_id, None)

@socketio.on('air_input')
def handle_air_input(data=None, *args, **kwargs):
    """Guest paddle input relayed to the host simulator only."""
    if not isinstance(data, dict):
        return
    room_info = active_air_rooms.get(data.get('room_id'))
    if not room_info or request.sid != room_info.get('guest_sid') or not room_info.get('host_sid'):
        return
    try:
        x, y = float(data.get('x', 0)), float(data.get('y', 0))
    except (ValueError, TypeError):
        return
    emit('air_input', {'x': max(-1.0, min(1.0, x)), 'y': max(-1.0, min(1.0, y))}, room=room_info['host_sid'])

@socketio.on('air_state')
def handle_air_state(data=None, *args, **kwargs):
    """Host physics snapshot broadcast to the room."""
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    room_info = active_air_rooms.get(room_id)
    if not room_info or request.sid != room_info.get('host_sid'):
        return
    if not room_info.get('guest_sid'):
        return
    emit('air_state', {'puck': data.get('puck'), 'p1': data.get('p1'), 'p2': data.get('p2'),
                       'scores': room_info.get('scores', [0, 0])}, room=room_id, include_self=False)

@socketio.on('air_score')
def handle_air_score(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    room_info = active_air_rooms.get(room_id)
    if not room_info or request.sid != room_info.get('host_sid'):
        return
    if not room_info.get('guest_sid'):
        return
    try:
        scores = [max(0, min(int(data.get('scores', [0, 0])[0]), 99)),
                  max(0, min(int(data.get('scores', [0, 0])[1]), 99))]
    except (ValueError, TypeError, IndexError):
        return
    room_info['scores'] = scores
    emit('air_score_update', {'scores': scores, 'target': room_info.get('target', AIR_TARGET)}, room=room_id)
    if max(scores) >= room_info.get('target', AIR_TARGET):
        if scores[0] == scores[1]:
            # Tied at target: void, never a guest win and never ranked.
            emit('air_result', {'scores': scores, 'winner': None}, room=room_id)
            return
        host_uid = room_info.get('host_user_id')
        guest_uid = room_info.get('guest_user_id')
        winner_id = None
        if host_uid and guest_uid:
            winner_id = host_uid if scores[0] > scores[1] else guest_uid
            match_no = _safe_int(room_info.get('match_no'), default=0, lo=0)
            if room_info.get('recorded_match_no') != match_no:
                room_info['recorded_match_no'] = match_no
                record_match_result(
                    game='air_hockey', room_id=room_id,
                    players=[{'user_id': host_uid, 'username': room_info.get('host_name', 'P1'), 'side': 'host'},
                             {'user_id': guest_uid, 'username': room_info.get('guest_name', 'P2'), 'side': 'guest'}],
                    winner_id=winner_id, score={'host': scores[0], 'guest': scores[1]},
                    metadata={'mode': 'online'}, bond_id=room_info.get('bond_id'),
                    match_key=f'air_hockey:{room_id}:{match_no}',
                    match_no=match_no
                )
        emit('air_result', {'scores': scores, 'winner': 0 if scores[0] > scores[1] else 1}, room=room_id)

@socketio.on('air_restart')
def handle_air_restart(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_info = active_air_rooms.get(data.get('room_id'))
    if not _duel_member(room_info, request.sid):
        return
    room_info['scores'] = [0, 0]
    room_info['match_no'] = int(room_info.get('match_no', 0) or 0) + 1
    emit('air_restarted', {'target': room_info.get('target', AIR_TARGET), 'match_no': room_info['match_no']}, room=data.get('room_id'))

@socketio.on('find_air_match')
def handle_find_air_match(data=None, *args, **kwargs):
    sid = request.sid
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    req_data = data if isinstance(data, dict) else {}
    global air_matchmaking_queue
    air_matchmaking_queue = [q for q in air_matchmaking_queue if q['sid'] != sid]
    if req_data.get('mode', 'auto') == 'auto' and air_matchmaking_queue:
        opponent = air_matchmaking_queue.pop(0)
        room_id = f"air_{secrets.token_hex(4)}"
        user_id = str(current_user.id) if current_user.is_authenticated else None
        active_air_rooms[room_id] = _air_new_room(opponent['sid'], opponent['user_name'], opponent.get('user_id'))
        active_air_rooms[room_id].update({'guest_sid': sid, 'guest_name': user_name, 'guest_user_id': user_id})
        try:
            join_room(room_id, sid=opponent['sid'])
            join_room(room_id, sid=sid)
        except Exception:
            pass
        emit('air_match_found', {'room_id': room_id, 'is_host': True, 'player': 0, 'target': AIR_TARGET,
                                 'host_name': opponent['user_name'], 'guest_name': user_name}, room=opponent['sid'])
        emit('air_match_found', {'room_id': room_id, 'is_host': False, 'player': 1, 'target': AIR_TARGET,
                                 'host_name': opponent['user_name'], 'guest_name': user_name}, room=sid)
        broadcast_matchmaking_queue(air_matchmaking_queue, 'air_queue_updated')
    else:
        air_matchmaking_queue.append({'sid': sid, 'user_name': user_name,
                                      'user_id': str(current_user.id) if current_user.is_authenticated else None,
                                      'created_at': datetime.datetime.now(datetime.timezone.utc)})
        broadcast_matchmaking_queue(air_matchmaking_queue, 'air_queue_updated')
        emit('air_matchmaking_waiting', {'status': 'waiting'}, room=sid)

@socketio.on('cancel_air_matchmaking')
def handle_cancel_air_matchmaking(data=None, *args, **kwargs):
    sid = request.sid
    global air_matchmaking_queue
    air_matchmaking_queue = [q for q in air_matchmaking_queue if q['sid'] != sid]
    broadcast_matchmaking_queue(air_matchmaking_queue, 'air_queue_updated')
    emit('air_matchmaking_cancelled', {'status': 'cancelled'}, room=sid)


# --- Dots and Boxes 1v1 Real-Time Handlers ---
active_dnb_rooms = {}
dnb_matchmaking_queue = []

DNB_ROWS = 5 # 5x5 dots -> 4x4 boxes (16 total boxes)
DNB_COLS = 5

def check_dnb_box_complete(h_edges, v_edges, r, c):
    """Returns True if the 1x1 box at (r, c) has all 4 surrounding edges drawn."""
    top = h_edges[r][c] is not None
    bottom = h_edges[r + 1][c] is not None
    left = v_edges[r][c] is not None
    right = v_edges[r][c + 1] is not None
    return top and bottom and left and right

@socketio.on('join_dnb_room')
def handle_join_dnb_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id or not isinstance(room_id, str):
        return
    room_id = room_id.strip()[:32]
    if not room_id:
        return

    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    sid = request.sid

    room_info = active_dnb_rooms.get(room_id)
    user_uid = str(current_user.id) if current_user.is_authenticated else None
    if not room_info and not _room_creation_allowed(room_info):
        _guest_room_error('dnb_room_error')
        return
    if not room_info:
        join_room(room_id)
        room_info = {
            'host_sid': sid,
            'host_name': user_name,
            'host_user_id': user_uid,
            'guest_sid': None,
            'guest_name': None,
            'guest_user_id': None,
            'h_edges': [[None] * (DNB_COLS - 1) for _ in range(DNB_ROWS)],
            'v_edges': [[None] * DNB_COLS for _ in range(DNB_ROWS - 1)],
            'boxes': [[None] * (DNB_COLS - 1) for _ in range(DNB_ROWS - 1)],
            'turn': 0,
            'scores': [0, 0], # [p0, p1]
            'match_no': 0,
            'recorded_match_no': -1,
            'bond_id': (data or {}).get('bond_id') if isinstance(data, dict) else None,
            'tournament_id': (data or {}).get('tournament_id') if isinstance(data, dict) else None,
            'created_at': datetime.datetime.now(datetime.timezone.utc),
        }
        active_dnb_rooms[room_id] = room_info
        emit('dnb_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'host_name': user_name,
            'guest_name': None,
            'player': 0
        }, room=sid)
        return
    seat = _seat_status(room_info, sid, user_uid)
    if seat == 'full':
        emit('dnb_room_error', {'message': 'Room is already full.'}, room=sid)
        return
    join_room(room_id)
    if seat == 'host':
        room_info['host_sid'] = sid
        room_info['host_name'] = user_name
        if user_uid:
            room_info['host_user_id'] = user_uid
        room_info.pop('host_disconnected_at', None)
        emit('dnb_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'host_name': room_info['host_name'],
            'guest_name': room_info.get('guest_name'),
            'player': 0,
            'turn': room_info.get('turn', 0),
            'h_edges': room_info.get('h_edges'),
            'v_edges': room_info.get('v_edges'),
            'boxes': room_info.get('boxes'),
            'scores': list(room_info.get('scores', [0, 0])),
            'rejoined': True
        }, room=sid)
    elif seat == 'guest':
        room_info['guest_sid'] = sid
        room_info['guest_name'] = user_name
        if user_uid:
            room_info['guest_user_id'] = user_uid
        room_info.pop('guest_disconnected_at', None)
        emit('dnb_room_joined', {
            'room_id': room_id,
            'is_host': False,
            'host_name': room_info['host_name'],
            'guest_name': room_info['guest_name'],
            'player': 1,
            'turn': room_info.get('turn', 0),
            'h_edges': room_info.get('h_edges'),
            'v_edges': room_info.get('v_edges'),
            'boxes': room_info.get('boxes'),
            'scores': list(room_info.get('scores', [0, 0])),
            'rejoined': True
        }, room=sid)
    else:
        starter = secrets.choice([0, 1])
        room_info['guest_sid'] = sid
        room_info['guest_name'] = user_name
        room_info['guest_user_id'] = user_uid
        room_info['starter'] = starter
        room_info['turn'] = starter
        active_dnb_rooms[room_id] = room_info

        emit('dnb_room_joined', {
            'room_id': room_id,
            'is_host': False,
            'host_name': room_info['host_name'],
            'guest_name': user_name,
            'player': 1,
            'turn': starter
        }, room=sid)
        emit('dnb_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'host_name': room_info['host_name'],
            'guest_name': user_name,
            'player': 0,
            'turn': starter
        }, room=room_info['host_sid'])

@socketio.on('leave_dnb_room')
def handle_leave_dnb_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id:
        return
    sid = request.sid
    try:
        leave_room(room_id)
    except Exception:
        pass
    room_info = active_dnb_rooms.get(room_id)
    if room_info:
        if room_info.get('host_sid') == sid or room_info.get('guest_sid') == sid:
            emit('dnb_player_left', {'room_id': room_id}, room=room_id)
            active_dnb_rooms.pop(room_id, None)

@socketio.on('dnb_line')
def handle_dnb_line(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    edge_type = data.get('type') # 'h' or 'v'
    try:
        r = int(data.get('row'))
        c = int(data.get('col'))
    except (ValueError, TypeError):
        return

    room_info = active_dnb_rooms.get(room_id)
    if not room_info:
        return

    sid = request.sid
    turn = room_info.get('turn', 0)
    expected_sid = room_info.get('host_sid') if turn == 0 else room_info.get('guest_sid')
    user_uid = str(current_user.id) if current_user.is_authenticated else None

    # Re-seat reconnected authenticated player to their seat
    if user_uid:
        if turn == 0 and user_uid == room_info.get('host_user_id'):
            if sid != room_info.get('host_sid'):
                room_info['host_sid'] = sid
                join_room(room_id)
            expected_sid = sid
        elif turn == 1 and user_uid == room_info.get('guest_user_id'):
            if sid != room_info.get('guest_sid'):
                room_info['guest_sid'] = sid
                join_room(room_id)
            expected_sid = sid

    if sid != expected_sid:
        return

    h_edges = room_info['h_edges']
    v_edges = room_info['v_edges']
    boxes = room_info['boxes']

    # Validate and set line
    if edge_type == 'h':
        if not (0 <= r < DNB_ROWS and 0 <= c < DNB_COLS - 1):
            return
        if h_edges[r][c] is not None:
            return
        h_edges[r][c] = turn
    elif edge_type == 'v':
        if not (0 <= r < DNB_ROWS - 1 and 0 <= c < DNB_COLS):
            return
        if v_edges[r][c] is not None:
            return
        v_edges[r][c] = turn
    else:
        return

    # Check for newly completed boxes
    completed_boxes = []
    if edge_type == 'h':
        # Check top box (r - 1, c)
        if r > 0 and boxes[r - 1][c] is None and check_dnb_box_complete(h_edges, v_edges, r - 1, c):
            boxes[r - 1][c] = turn
            completed_boxes.append({'row': r - 1, 'col': c, 'owner': turn})
        # Check bottom box (r, c)
        if r < DNB_ROWS - 1 and boxes[r][c] is None and check_dnb_box_complete(h_edges, v_edges, r, c):
            boxes[r][c] = turn
            completed_boxes.append({'row': r, 'col': c, 'owner': turn})
    else:
        # Check left box (r, c - 1)
        if c > 0 and boxes[r][c - 1] is None and check_dnb_box_complete(h_edges, v_edges, r, c - 1):
            boxes[r][c - 1] = turn
            completed_boxes.append({'row': r, 'col': c - 1, 'owner': turn})
        # Check right box (r, c)
        if c < DNB_COLS - 1 and boxes[r][c] is None and check_dnb_box_complete(h_edges, v_edges, r, c):
            boxes[r][c] = turn
            completed_boxes.append({'row': r, 'col': c, 'owner': turn})

    if completed_boxes:
        room_info['scores'][turn] += len(completed_boxes)
        # Player keeps turn upon completing at least one box!
        extra_turn = True
        next_turn = turn
    else:
        extra_turn = False
        next_turn = 1 - turn
        room_info['turn'] = next_turn

    total_boxes = (DNB_ROWS - 1) * (DNB_COLS - 1)
    is_game_over = (room_info['scores'][0] + room_info['scores'][1]) == total_boxes
    winner = None
    if is_game_over:
        if room_info['scores'][0] > room_info['scores'][1]:
            winner = 0
        elif room_info['scores'][1] > room_info['scores'][0]:
            winner = 1
        else:
            winner = -1 # draw

    emit('dnb_line_drawn', {
        'type': edge_type,
        'row': r,
        'col': c,
        'player': turn,
        'completed_boxes': completed_boxes,
        'extra_turn': extra_turn,
        'next_turn': next_turn,
        'scores': room_info['scores'],
        'is_game_over': is_game_over,
        'winner': winner
    }, room=room_id)

    # Record completed game
    if is_game_over:
        host_uid = room_info.get('host_user_id')
        guest_uid = room_info.get('guest_user_id')
        if host_uid and guest_uid:
            winner_id = None
            if winner == 0:
                winner_id = host_uid
            elif winner == 1:
                winner_id = guest_uid
            # winner == -1 means draw
            match_no = _safe_int(room_info.get('match_no'), default=0, lo=0)
            if room_info.get('recorded_match_no') != match_no:
                room_info['recorded_match_no'] = match_no
                record_match_result(
                    game='dots_and_boxes', room_id=room_id,
                    players=[
                        {'user_id': host_uid, 'username': room_info.get('host_name', 'P1'), 'side': 'host'},
                        {'user_id': guest_uid, 'username': room_info.get('guest_name', 'P2'), 'side': 'guest'}
                    ],
                    winner_id=winner_id,
                    score={'host': room_info['scores'][0], 'guest': room_info['scores'][1]},
                    metadata={'mode': 'online'},
                    bond_id=room_info.get('bond_id'),
                    match_key=f'dots_and_boxes:{room_id}:{match_no}',
                    match_no=match_no
                )

@socketio.on('dnb_restart')
def handle_dnb_restart(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    room_info = active_dnb_rooms.get(room_id)
    if not _duel_member(room_info, request.sid):
        return
    room_info['h_edges'] = [[None] * (DNB_COLS - 1) for _ in range(DNB_ROWS)]
    room_info['v_edges'] = [[None] * DNB_COLS for _ in range(DNB_ROWS - 1)]
    room_info['boxes'] = [[None] * (DNB_COLS - 1) for _ in range(DNB_ROWS - 1)]
    next_starter = secrets.choice([0, 1])
    room_info['starter'] = next_starter
    room_info['turn'] = next_starter
    room_info['scores'] = [0, 0]
    room_info['match_no'] = int(room_info.get('match_no', 0) or 0) + 1
    emit('dnb_restarted', {'turn': next_starter, 'match_no': room_info['match_no']}, room=room_id)

@socketio.on('find_dnb_match')
def handle_find_dnb_match(data=None, *args, **kwargs):
    sid = request.sid
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'
    req_data = data if isinstance(data, dict) else {}
    streak = _safe_int(req_data.get('streak', 0) or 0, default=0)
    score = _safe_int(req_data.get('score', 0) or 0, default=0)
    mode = req_data.get('mode', 'auto')

    global dnb_matchmaking_queue
    dnb_matchmaking_queue = [q for q in dnb_matchmaking_queue if q['sid'] != sid]

    if mode == 'auto' and dnb_matchmaking_queue:
        opponent = dnb_matchmaking_queue.pop(0)
        room_id = f"dnb_{secrets.token_hex(4)}"

        starter = secrets.choice([0, 1])
        user_id = str(current_user.id) if current_user.is_authenticated else None
        active_dnb_rooms[room_id] = {
            'host_sid': opponent['sid'],
            'host_name': opponent['user_name'],
            'host_user_id': opponent.get('user_id'),
            'guest_sid': sid,
            'guest_name': user_name,
            'guest_user_id': user_id,
            'h_edges': [[None] * (DNB_COLS - 1) for _ in range(DNB_ROWS)],
            'v_edges': [[None] * DNB_COLS for _ in range(DNB_ROWS - 1)],
            'boxes': [[None] * (DNB_COLS - 1) for _ in range(DNB_ROWS - 1)],
            'starter': starter,
            'turn': starter,
            'scores': [0, 0],
            'match_no': 0,
            'recorded_match_no': -1,
            'created_at': datetime.datetime.now(datetime.timezone.utc),
        }
        try:
            join_room(room_id, sid=opponent['sid'])
            join_room(room_id, sid=sid)
        except Exception:
            pass

        emit('dnb_match_found', {
            'room_id': room_id,
            'is_host': True,
            'host_name': opponent['user_name'],
            'guest_name': user_name,
            'player': 0,
            'turn': starter
        }, room=opponent['sid'])

        emit('dnb_match_found', {
            'room_id': room_id,
            'is_host': False,
            'host_name': opponent['user_name'],
            'guest_name': user_name,
            'player': 1,
            'turn': starter
        }, room=sid)

        broadcast_matchmaking_queue(dnb_matchmaking_queue, 'dnb_queue_updated')
    else:
        dnb_matchmaking_queue.append({
            'sid': sid,
            'user_name': user_name,
            'user_id': str(current_user.id) if current_user.is_authenticated else None,
            'streak': streak,
            'score': score,
            'created_at': datetime.datetime.now(datetime.timezone.utc)
        })
        broadcast_matchmaking_queue(dnb_matchmaking_queue, 'dnb_queue_updated')
        emit('dnb_matchmaking_waiting', {'status': 'waiting'}, room=sid)

@socketio.on('cancel_dnb_matchmaking')
def handle_cancel_dnb_matchmaking(data=None, *args, **kwargs):
    sid = request.sid
    global dnb_matchmaking_queue
    dnb_matchmaking_queue = [q for q in dnb_matchmaking_queue if q['sid'] != sid]
    broadcast_matchmaking_queue(dnb_matchmaking_queue, 'dnb_queue_updated')
    emit('dnb_matchmaking_cancelled', {'status': 'cancelled'}, room=sid)


# --- Word Bond: Duet (Cooperative Word Deduction) Handlers ---

active_duet_rooms = {}
active_chain_rooms = {}


@socketio.on('chain_join_room')
def handle_chain_join_room(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = _clean_room_id(data.get('room') or data.get('room_id'))
    if not room_id:
        emit('chain_error', {'message': 'Missing room id.'}, room=request.sid)
        return
    bond_id = str(data.get('bond_id') or '')
    pair_key = bond_id or room_id
    user_uid = str(current_user.id) if current_user.is_authenticated else None

    room_info = active_chain_rooms.get(room_id)
    if not room_info and not _room_creation_allowed(room_info):
        _guest_room_error('chain_error')
        return
    if not room_info:
        content = build_session_content('word_duet', pair_key=pair_key)
        starter = content.get('starter', 'coffee').lower()
        room_info = {
            'host_sid': request.sid,
            'host_user_id': user_uid,
            'guest_sid': None,
            'guest_user_id': None,
            'bond_id': bond_id,
            'chain': [starter],
            'used': {starter},
            'turn': 1,
            'target': int(content.get('target', 12)),
            'created_at': datetime.datetime.now(datetime.timezone.utc)
        }
        active_chain_rooms[room_id] = room_info
        player_num = 1
    else:
        seat = _seat_status(room_info, request.sid, user_uid)
        if seat == 'host':
            if room_info.get('host_sid') != request.sid:
                room_info['host_sid'] = request.sid
            player_num = 1
        elif seat == 'guest':
            if room_info.get('guest_sid') != request.sid:
                room_info['guest_sid'] = request.sid
            room_info['guest_user_id'] = user_uid
            active_chain_rooms[room_id] = room_info
            player_num = 2
        elif seat == 'full':
            emit('chain_error', {'message': 'Room is already full.'}, room=request.sid)
            return
        else:
            room_info['guest_sid'] = request.sid
            room_info['guest_user_id'] = user_uid
            active_chain_rooms[room_id] = room_info
            player_num = 2

    join_room(room_id)
    emit('chain_room_joined', {
        'room_id': room_id,
        'player_num': player_num,
        'chain': room_info['chain'],
        'turn': room_info['turn'],
        'target': room_info['target'],
        'partner_connected': bool(room_info.get('host_sid') and room_info.get('guest_sid'))
    }, room=request.sid)
    emit('chain_partner_update', {
        'partner_connected': bool(room_info.get('host_sid') and room_info.get('guest_sid'))
    }, room=room_id)


@socketio.on('chain_submit_word')
def handle_chain_submit_word(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = _clean_room_id(data.get('room') or data.get('room_id'))
    room_info = active_chain_rooms.get(room_id)
    if not room_info:
        emit('chain_error', {'message': 'Session not found. Start a fresh challenge.'}, room=request.sid)
        return
    player_num = 1 if room_info.get('host_sid') == request.sid else 2 if room_info.get('guest_sid') == request.sid else None
    if player_num is None:
        emit('chain_error', {'message': 'You are not in this room.'}, room=request.sid)
        return
    if player_num != room_info.get('turn'):
        emit('chain_error', {'message': 'It is your partner turn.'}, room=request.sid)
        return
    word = ''.join(ch for ch in str(data.get('word', '')).lower().strip() if ch.isalpha())[:24]
    if len(word) < 3:
        emit('chain_error', {'message': 'Use a word with at least 3 letters.'}, room=request.sid)
        return
    previous = room_info['chain'][-1]
    expected = previous[-1]
    if not word.startswith(expected):
        emit('chain_error', {'message': f'Your word must start with "{expected.upper()}".'}, room=request.sid)
        return
    if word in room_info['used']:
        emit('chain_error', {'message': 'That word was already used.'}, room=request.sid)
        return
    room_info['chain'].append(word)
    room_info['used'].add(word)
    room_info['turn'] = 2 if player_num == 1 else 1
    complete = len(room_info['chain']) >= room_info['target']
    emit('chain_updated', {
        'chain': room_info['chain'],
        'turn': room_info['turn'],
        'target': room_info['target'],
        'complete': complete,
        'last_player': player_num
    }, room=room_id)

@socketio.on('leave_chain_room')
def handle_leave_chain_room(data=None, *args, **kwargs):
    room_id = _clean_room_id((data or {}).get('room') or (data or {}).get('room_id')) if isinstance(data, dict) else None
    if not room_id:
        return
    try:
        leave_room(room_id)
    except Exception:
        pass
    room_info = active_chain_rooms.get(room_id)
    if not room_info:
        return
    if room_info.get('host_sid') == request.sid:
        guest_sid = room_info.get('guest_sid')
        if not guest_sid:
            active_chain_rooms.pop(room_id, None)
            return
        # Promote the remaining player: deleting the room would throw away the
        # chain they are still building.
        room_info['host_sid'] = guest_sid
        room_info['host_user_id'] = room_info.get('guest_user_id')
        room_info['guest_sid'] = None
        room_info['guest_user_id'] = None
        room_info['turn'] = 1
        emit('chain_partner_left', {'room_id': room_id}, room=room_id)
        emit('chain_room_joined', {
            'room_id': room_id,
            'player_num': 1,
            'chain': room_info['chain'],
            'turn': room_info['turn'],
            'target': room_info['target'],
            'partner_connected': False,
        }, room=guest_sid)
    elif room_info.get('guest_sid') == request.sid:
        room_info['guest_sid'] = None
        room_info['guest_user_id'] = None
        emit('chain_partner_left', {'room_id': room_id}, room=room_id)

@socketio.on('join_duet_room')
def handle_join_duet_room(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = _clean_room_id(data.get('room_id'), 64)
    if not room_id:
        return
    sid = request.sid
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Partner'
    user_uid = str(current_user.id) if current_user.is_authenticated else None

    room_info = active_duet_rooms.get(room_id)
    if not room_info and not _room_creation_allowed(room_info):
        emit('duet_room_error', {'message': 'Log in to start a room.'}, room=sid)
        return
    if not room_info:
        join_room(room_id)
        room_info = {
            'host_sid': sid,
            'host_user_id': user_uid,
            'host_name': user_name,
            'guest_sid': None,
            'guest_user_id': None,
            'guest_name': None,
            'seed': secrets.randbelow(1000000),
            'bond_id': data.get('bond_id') if isinstance(data, dict) else None,
            'created_at': datetime.datetime.now(datetime.timezone.utc)
        }
        active_duet_rooms[room_id] = room_info
        emit('duet_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'side': 'A',
            'seed': room_info['seed'],
            'partner_name': None
        }, room=sid)
        return
    seat = _seat_status(room_info, sid, user_uid)
    if seat == 'full':
        emit('duet_room_error', {'message': 'Room is already full.'}, room=sid)
        return
    seat = _seat_status(room_info, sid, user_uid)
    if seat == 'full':
        emit('emoji_room_error', {'message': 'Room is already full.'}, room=sid)
        return
    seat = _seat_status(room_info, sid, user_uid)
    if seat == 'full':
        emit('crossword_room_error', {'message': 'Room is already full.'}, room=sid)
        return
    join_room(room_id)
    if seat == 'host':
        if room_info.get('host_sid') != sid:
            room_info['host_sid'] = sid
        emit('duet_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'side': 'A',
            'seed': room_info['seed'],
            'active_giver': room_info.get('active_giver'),
            'partner_name': room_info.get('guest_name')
        }, room=sid)
    elif seat == 'guest':
        if room_info.get('guest_sid') != sid:
            room_info['guest_sid'] = sid
        room_info['guest_user_id'] = user_uid
        room_info['guest_name'] = user_name
        active_duet_rooms[room_id] = room_info
        emit('duet_room_joined', {
            'room_id': room_id,
            'is_host': False,
            'side': 'B',
            'seed': room_info['seed'],
            'active_giver': room_info.get('active_giver'),
            'partner_name': room_info.get('host_name')
        }, room=sid)
    elif seat == 'full':
        return
    else:
        active_giver = secrets.choice(['A', 'B'])
        room_info['guest_sid'] = sid
        room_info['guest_user_id'] = user_uid
        room_info['guest_name'] = user_name
        room_info['active_giver'] = active_giver
        active_duet_rooms[room_id] = room_info
        emit('duet_room_joined', {
            'room_id': room_id,
            'is_host': False,
            'side': 'B',
            'seed': room_info['seed'],
            'active_giver': active_giver,
            'partner_name': room_info['host_name']
        }, room=sid)
        if room_info.get('host_sid'):
            emit('duet_room_joined', {
                'room_id': room_id,
                'is_host': True,
                'side': 'A',
                'seed': room_info['seed'],
                'active_giver': active_giver,
                'partner_name': user_name
            }, room=room_info['host_sid'])

@socketio.on('duet_give_clue')
def handle_duet_give_clue(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    clue = str(data.get('clue', '')).strip().upper()[:25]
    count = _safe_int(data.get('count', 1), default=None, lo=0)
    room_info = active_duet_rooms.get(room_id)
    if _duel_member(room_info, request.sid) and clue and count is not None:
        emit('duet_clue_given', {'clue': clue, 'count': count}, room=room_id, include_self=False)

@socketio.on('duet_guess_card')
def handle_duet_guess_card(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    card_idx = _safe_int(data.get('card_idx', 0), default=None, lo=0)
    room_info = active_duet_rooms.get(room_id)
    if _duel_member(room_info, request.sid) and card_idx is not None:
        emit('duet_card_guessed', {'card_idx': card_idx}, room=room_id, include_self=False)

@socketio.on('duet_end_turn')
def handle_duet_end_turn(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    room_info = active_duet_rooms.get(room_id)
    if _duel_member(room_info, request.sid):
        emit('duet_turn_ended', {}, room=room_id, include_self=False)

@socketio.on('duet_restart')
def handle_duet_restart(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    room_info = active_duet_rooms.get(room_id)
    if not _duel_member(room_info, request.sid):
        return
    seed = _safe_int(data.get('seed'), default=None)
    if seed is None:
        seed = secrets.randbelow(1000000)
    active_giver = secrets.choice(['A', 'B'])
    room_info['seed'] = seed
    room_info['active_giver'] = active_giver
    emit('duet_restarted', {'seed': seed, 'active_giver': active_giver}, room=room_id)

@socketio.on('leave_duet_room')
def handle_leave_duet_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id:
        return
    sid = request.sid
    try:
        leave_room(room_id)
    except Exception:
        pass
    room_info = active_duet_rooms.get(room_id)
    if room_info and (room_info.get('host_sid') == sid or room_info.get('guest_sid') == sid):
        emit('duet_partner_left', {'room_id': room_id, 'reason': 'left'}, room=room_id)
        active_duet_rooms.pop(room_id, None)


# --- Emoji Decoder (Co-op Deduction) Handlers ---
active_emoji_rooms = {}

@socketio.on('emoji_join_room')
def handle_emoji_join_room(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room') or data.get('room_id')
    if not room_id:
        return
    room_id = str(room_id).strip()[:32]
    sid = request.sid
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Partner'
    user_uid = str(current_user.id) if current_user.is_authenticated else None

    room_info = active_emoji_rooms.get(room_id)
    if not room_info and not _room_creation_allowed(room_info):
        _guest_room_error('emoji_room_error')
        return
    if not room_info:
        join_room(room_id)
        room_info = {
            'host_sid': sid,
            'host_user_id': user_uid,
            'host_name': user_name,
            'guest_sid': None,
            'guest_user_id': None,
            'guest_name': None,
            'round': 1,
            'score': 0,
            'bond_id': data.get('bond_id'),
            'created_at': datetime.datetime.now(datetime.timezone.utc)
        }
        active_emoji_rooms[room_id] = room_info
        emit('emoji_room_joined', {
            'room_id': room_id,
            'is_creator': True,
            'player_count': 1,
            'partner_name': None
        }, room=sid)
        return
    seat = _seat_status(room_info, sid, user_uid)
    if seat == 'full':
        emit('emoji_room_error', {
            'room_id': room_id,
            'message': 'This room already has two players.'
        }, room=sid)
        return
    join_room(room_id)
    if seat == 'host':
        if room_info.get('host_sid') != sid:
            room_info['host_sid'] = sid
        emit('emoji_room_joined', {
            'room_id': room_id,
            'is_creator': True,
            'player_count': 2 if room_info.get('guest_sid') else 1,
            'partner_name': room_info.get('guest_name')
        }, room=sid)
    elif seat == 'guest':
        if room_info.get('guest_sid') != sid:
            room_info['guest_sid'] = sid
        room_info['guest_user_id'] = user_uid
        room_info['guest_name'] = user_name
        active_emoji_rooms[room_id] = room_info
        emit('emoji_room_joined', {
            'room_id': room_id,
            'is_creator': False,
            'player_count': 2,
            'partner_name': room_info['host_name']
        }, room=sid)
        if room_info.get('host_sid'):
            emit('emoji_room_joined', {
                'room_id': room_id,
                'is_creator': True,
                'player_count': 2,
                'partner_name': user_name
            }, room=room_info['host_sid'])
    elif seat == 'full':
        return
    else:
        room_info['guest_sid'] = sid
        room_info['guest_user_id'] = user_uid
        room_info['guest_name'] = user_name
        active_emoji_rooms[room_id] = room_info
        emit('emoji_room_joined', {
            'room_id': room_id,
            'is_creator': False,
            'player_count': 2,
            'partner_name': room_info['host_name']
        }, room=sid)
        if room_info.get('host_sid'):
            emit('emoji_room_joined', {
                'room_id': room_id,
                'is_creator': True,
                'player_count': 2,
                'partner_name': user_name
            }, room=room_info['host_sid'])

@socketio.on('emoji_start_round')
def handle_emoji_start_round(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room') or data.get('room_id')
    room_info = active_emoji_rooms.get(room_id)
    if not _duel_member(room_info, request.sid):
        return
    current_round = _safe_int(data.get('round', 1), default=1, lo=1)
    # The giver picks the word; keep it server-side so a guess can be checked
    # and bond credit can be issued at most once per round.
    if current_round >= _safe_int(room_info.get('round', 0), default=0):
        room_info['round'] = current_round
        word = _norm_word(data.get('word'))
        if word:
            room_info['word'] = word
    if current_round == 1 or 'p1_starts' not in room_info:
        room_info['p1_starts'] = secrets.choice([True, False])
    giver_is_p1 = room_info['p1_starts'] if (current_round % 2 != 0) else (not room_info['p1_starts'])
    emit('emoji_round_started', {
        'round': current_round,
        'word': data.get('word', ''),
        'category_label': data.get('category_label', ''),
        'hint': data.get('hint', ''),
        'suggested_emojis': data.get('suggested_emojis', []),
        'giver_is_p1': giver_is_p1
    }, room=room_id)

@socketio.on('emoji_submit_clue')
def handle_emoji_submit_clue(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room') or data.get('room_id')
    clue = data.get('clue', [])
    room_info = active_emoji_rooms.get(room_id)
    if _duel_member(room_info, request.sid) and clue:
        emit('emoji_clue_submitted', {'clue': clue}, room=room_id)

# Server-side per-guess ceiling mirrors the client formula
# (calculatePoints: base 100, min 10) so forged emits cannot inflate bonds.
EMOJI_MAX_POINTS_PER_GUESS = 100


@socketio.on('emoji_submit_guess')
def handle_emoji_submit_guess(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room') or data.get('room_id')
    room_info = active_emoji_rooms.get(room_id)
    if not _duel_member(room_info, request.sid):
        return
    correct = bool(data.get('correct', False))
    stored_word = _norm_word(room_info.get('word'))
    guess = _norm_word(data.get('guess'))
    if stored_word and guess:
        correct = guess == stored_word
    raw_points = _safe_int(data.get('points', 0), default=0, lo=0)
    points = min(raw_points, EMOJI_MAX_POINTS_PER_GUESS)
    attempts_left = _safe_int(data.get('attempts_left', 0), default=0)
    if room_id:
        emit('emoji_guess_result', {
            'correct': correct,
            'points': points,
            'attempts_left': attempts_left
        }, room=room_id)
        bond_id = data.get('bond_id')
        round_no = room_info.get('round')
        credited = room_info.setdefault('credited_rounds', set())
        if correct and bond_id and current_user.is_authenticated and round_no not in credited:
            try:
                bond = bonds_conf.find_one({'_id': ObjectId(bond_id)})
            except Exception:
                bond = None
            if bond and str(current_user.id) in (
                    str(bond.get('user_a_id')), str(bond.get('user_b_id'))):
                try:
                    bonds_conf.update_one(
                        {'_id': ObjectId(bond_id)},
                        {'$inc': {'stats.games_played': 1, 'stats.coop_score': points}}
                    )
                    credited.add(round_no)
                except Exception:
                    pass

@socketio.on('leave_emoji_room')
def handle_leave_emoji_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room') or (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id:
        return
    sid = request.sid
    try:
        leave_room(room_id)
    except Exception:
        pass
    room_info = active_emoji_rooms.get(room_id)
    if room_info and (room_info.get('host_sid') == sid or room_info.get('guest_sid') == sid):
        emit('emoji_partner_left', {'room_id': room_id, 'reason': 'left'}, room=room_id)
        active_emoji_rooms.pop(room_id, None)


# --- Team Crossword (Collaborative Mini Crossword) Handlers ---

active_crossword_rooms = {}

@socketio.on('join_crossword_room')
def handle_join_crossword_room(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    if not room_id:
        return
    puzzle_idx = _safe_int(data.get('puzzle_idx', 0), default=0, lo=0)
    sid = request.sid
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Partner'
    user_uid = str(current_user.id) if current_user.is_authenticated else None

    room_info = active_crossword_rooms.get(room_id)
    if not room_info and not _room_creation_allowed(room_info):
        _guest_room_error('crossword_room_error')
        return
    if not room_info:
        join_room(room_id)
        room_info = {
            'host_sid': sid,
            'host_user_id': user_uid,
            'host_name': user_name,
            'guest_sid': None,
            'guest_user_id': None,
            'guest_name': None,
            'puzzle_idx': puzzle_idx,
            'grid': [''] * 25,
            'bond_id': data.get('bond_id') if isinstance(data, dict) else None,
            'created_at': datetime.datetime.now(datetime.timezone.utc)
        }
        active_crossword_rooms[room_id] = room_info
        emit('crossword_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'puzzle_idx': puzzle_idx,
            'grid': room_info['grid'],
            'partner_name': None
        }, room=sid)
        return
    seat = _seat_status(room_info, sid, user_uid)
    if seat == 'full':
        emit('crossword_room_error', {
            'room_id': room_id,
            'message': 'This room already has two players.'
        }, room=sid)
        return
    join_room(room_id)
    if seat == 'host':
        if room_info.get('host_sid') != sid:
            room_info['host_sid'] = sid
        emit('crossword_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'puzzle_idx': room_info['puzzle_idx'],
            'grid': room_info['grid'],
            'partner_name': room_info.get('guest_name')
        }, room=sid)
    elif seat == 'guest':
        if room_info.get('guest_sid') != sid:
            room_info['guest_sid'] = sid
        room_info['guest_user_id'] = user_uid
        room_info['guest_name'] = user_name
        active_crossword_rooms[room_id] = room_info
        emit('crossword_room_joined', {
            'room_id': room_id,
            'is_host': False,
            'puzzle_idx': room_info['puzzle_idx'],
            'grid': room_info['grid'],
            'partner_name': room_info.get('host_name')
        }, room=sid)
    elif seat == 'full':
        return
    else:
        room_info['guest_sid'] = sid
        room_info['guest_user_id'] = user_uid
        room_info['guest_name'] = user_name
        active_crossword_rooms[room_id] = room_info
        emit('crossword_room_joined', {
            'room_id': room_id,
            'is_host': False,
            'puzzle_idx': room_info['puzzle_idx'],
            'grid': room_info['grid'],
            'partner_name': room_info['host_name']
        }, room=sid)
        if room_info.get('host_sid'):
            emit('crossword_room_joined', {
                'room_id': room_id,
                'is_host': True,
                'puzzle_idx': room_info['puzzle_idx'],
                'grid': room_info['grid'],
                'partner_name': user_name
            }, room=room_info['host_sid'])

@socketio.on('crossword_cell_update')
def handle_crossword_cell_update(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    r = _safe_int(data.get('r', 0), default=None, lo=0, hi=4)
    c = _safe_int(data.get('c', 0), default=None, lo=0, hi=4)
    if r is None or c is None:
        return
    char = str(data.get('char', '')).upper()[:1]
    if char and not ('A' <= char <= 'Z'):
        return
    room_info = active_crossword_rooms.get(room_id)
    if not room_info or not _duel_member(room_info, request.sid):
        return
    room_info['grid'][r * 5 + c] = char
    emit('crossword_cell_update', {'r': r, 'c': c, 'char': char}, room=room_id, include_self=False)

@socketio.on('crossword_cursor_move')
def handle_crossword_cursor_move(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    r = _safe_int(data.get('r', 0), default=None, lo=0, hi=4)
    c = _safe_int(data.get('c', 0), default=None, lo=0, hi=4)
    if r is None or c is None:
        return
    d = 'down' if str(data.get('dir', 'across')).lower() == 'down' else 'across'
    room_info = active_crossword_rooms.get(room_id)
    if room_info and _duel_member(room_info, request.sid):
        emit('crossword_cursor_move', {'r': r, 'c': c, 'dir': d}, room=room_id, include_self=False)

@socketio.on('crossword_restart')
def handle_crossword_restart(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    p_idx = _safe_int(data.get('puzzle_idx', 0), default=0, lo=0)
    room_info = active_crossword_rooms.get(room_id)
    if not room_info or not _duel_member(room_info, request.sid):
        return
    if room_info.get('host_sid') != request.sid:
        return
    room_info['puzzle_idx'] = p_idx
    room_info['grid'] = [''] * 25
    emit('crossword_restarted', {'puzzle_idx': p_idx}, room=room_id)

@socketio.on('crossword_solved')
def handle_crossword_solved(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    room_info = active_crossword_rooms.get(room_id)
    if room_info and _duel_member(room_info, request.sid):
        emit('crossword_solved', {}, room=room_id, include_self=False)

@socketio.on('leave_crossword_room')
def handle_leave_crossword_room(data=None, *args, **kwargs):
    room_id = (data or {}).get('room_id') if isinstance(data, dict) else None
    if not room_id:
        return
    sid = request.sid
    try:
        leave_room(room_id)
    except Exception:
        pass
    room_info = active_crossword_rooms.get(room_id)
    if not room_info:
        return
    if room_info.get('host_sid') == sid:
        guest_sid = room_info.get('guest_sid')
        if not guest_sid:
            active_crossword_rooms.pop(room_id, None)
            return
        room_info['host_sid'] = guest_sid
        room_info['host_name'] = room_info.get('guest_name') or 'Host'
        room_info['host_user_id'] = room_info.get('guest_user_id')
        room_info['guest_sid'] = None
        room_info['guest_name'] = None
        room_info['guest_user_id'] = None
        emit('crossword_partner_left', {'room_id': room_id, 'reason': 'left'}, room=room_id)
        emit('crossword_room_joined', {
            'room_id': room_id,
            'is_host': True,
            'puzzle_idx': room_info['puzzle_idx'],
            'grid': room_info['grid'],
            'partner_name': None,
        }, room=guest_sid)
    elif room_info.get('guest_sid') == sid:
        room_info['guest_sid'] = None
        room_info['guest_name'] = None
        room_info['guest_user_id'] = None
        emit('crossword_partner_left', {'room_id': room_id, 'reason': 'left'}, room=room_id)


# --- Unified 1v1 Direct Game Challenge Handlers ---

@socketio.on('send_game_challenge')
def handle_send_game_challenge(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    game = data.get('game')
    target_sid = data.get('target_sid')
    streak = _safe_int(data.get('streak', 0) or 0, default=0)
    score = _safe_int(data.get('score', 0) or 0, default=0)
    sid = request.sid
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'

    if not game or not target_sid:
        return

    emit('game_challenge_received', {
        'game': game,
        'challenger_sid': sid,
        'challenger_name': user_name,
        'streak': streak,
        'score': score
    }, room=target_sid)

@socketio.on('accept_game_challenge')
def handle_accept_game_challenge(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    game = data.get('game')
    challenger_sid = data.get('challenger_sid')
    sid = request.sid
    user_name = getattr(current_user, 'username', 'Guest') if current_user.is_authenticated else 'Guest'

    if not game or not challenger_sid:
        return

    if game == 'slime':
        global slime_matchmaking_queue
        challenger = next((q for q in slime_matchmaking_queue if q['sid'] == challenger_sid), None)
        c_name = challenger['user_name'] if challenger else 'Challenger'
        slime_matchmaking_queue = [q for q in slime_matchmaking_queue if q['sid'] not in (sid, challenger_sid)]
        room_id = f"duel_{secrets.token_hex(4)}"
        c_uid = challenger.get('user_id') if challenger else None
        user_uid = str(current_user.id) if current_user.is_authenticated else None
        serving = secrets.choice([-1, 1])
        active_slime_rooms[room_id] = {
            'host_sid': challenger_sid,
            'host_name': c_name,
            'host_user_id': c_uid,
            'guest_sid': sid,
            'guest_name': user_name,
            'guest_user_id': user_uid,
            'serving': serving
        }
        try:
            join_room(room_id, sid=challenger_sid)
            join_room(room_id, sid=sid)
        except Exception:
            pass
        emit('slime_match_found', {'room_id': room_id, 'is_host': True, 'host_name': c_name, 'guest_name': user_name, 'serving': serving}, room=challenger_sid)
        emit('slime_match_found', {'room_id': room_id, 'is_host': False, 'host_name': c_name, 'guest_name': user_name, 'serving': serving}, room=sid)
        broadcast_matchmaking_queue(slime_matchmaking_queue, 'slime_queue_updated')

    elif game == 'pong':
        global pong_matchmaking_queue
        challenger = next((q for q in pong_matchmaking_queue if q['sid'] == challenger_sid), None)
        c_name = challenger['user_name'] if challenger else 'Challenger'
        pong_matchmaking_queue = [q for q in pong_matchmaking_queue if q['sid'] not in (sid, challenger_sid)]
        room_id = f"pong_{secrets.token_hex(4)}"
        challenge_target = (challenger or {}).get('target')
        c_uid = challenger.get('user_id') if challenger else None
        user_uid = str(current_user.id) if current_user.is_authenticated else None
        serving_player = secrets.choice([0, 1])
        active_pong_rooms[room_id] = {
            'host_sid': challenger_sid,
            'host_name': c_name,
            'host_user_id': c_uid,
            'guest_sid': sid,
            'guest_name': user_name,
            'guest_user_id': user_uid,
            'scores': [0, 0],
            'target': challenge_target,
            'serving_player': serving_player,
            'match_no': 0,
            'disconnected_at': None,
            'disconnected_side': None,
            'just_rejoined': False,
        }
        try:
            join_room(room_id, sid=challenger_sid)
            join_room(room_id, sid=sid)
        except Exception:
            pass
        emit('pong_match_found', {'room_id': room_id, 'is_host': True, 'host_name': c_name, 'guest_name': user_name, 'player': 0, 'target': challenge_target, 'serving_player': serving_player, 'match_no': 0}, room=challenger_sid)
        emit('pong_match_found', {'room_id': room_id, 'is_host': False, 'host_name': c_name, 'guest_name': user_name, 'player': 1, 'target': challenge_target, 'serving_player': serving_player, 'match_no': 0}, room=sid)
        broadcast_matchmaking_queue(pong_matchmaking_queue, 'pong_queue_updated')

    elif game == 'c4':
        global c4_matchmaking_queue
        challenger = next((q for q in c4_matchmaking_queue if q['sid'] == challenger_sid), None)
        c_name = challenger['user_name'] if challenger else 'Challenger'
        c4_matchmaking_queue = [q for q in c4_matchmaking_queue if q['sid'] not in (sid, challenger_sid)]
        room_id = f"c4_{secrets.token_hex(4)}"
        c_uid = challenger.get('user_id') if challenger else None
        user_uid = str(current_user.id) if current_user.is_authenticated else None
        starter = secrets.choice([0, 1])
        active_c4_rooms[room_id] = {
            'host_sid': challenger_sid,
            'host_name': c_name,
            'host_user_id': c_uid,
            'guest_sid': sid,
            'guest_name': user_name,
            'guest_user_id': user_uid,
            'board': [[-1] * C4_COLS for _ in range(C4_ROWS)],
            'starter': starter,
            'turn': starter,
            'scores': [0, 0, 0],
            'created_at': datetime.datetime.now(datetime.timezone.utc),
        }
        try:
            join_room(room_id, sid=challenger_sid)
            join_room(room_id, sid=sid)
        except Exception:
            pass
        emit('c4_match_found', {'room_id': room_id, 'is_host': True, 'host_name': c_name, 'guest_name': user_name, 'player': 0, 'turn': starter}, room=challenger_sid)
        emit('c4_match_found', {'room_id': room_id, 'is_host': False, 'host_name': c_name, 'guest_name': user_name, 'player': 1, 'turn': starter}, room=sid)
        broadcast_matchmaking_queue(c4_matchmaking_queue, 'c4_queue_updated')

    elif game == 'dnb':
        global dnb_matchmaking_queue
        challenger = next((q for q in dnb_matchmaking_queue if q['sid'] == challenger_sid), None)
        c_name = challenger['user_name'] if challenger else 'Challenger'
        dnb_matchmaking_queue = [q for q in dnb_matchmaking_queue if q['sid'] not in (sid, challenger_sid)]
        room_id = f"dnb_{secrets.token_hex(4)}"
        c_uid = challenger.get('user_id') if challenger else None
        user_uid = str(current_user.id) if current_user.is_authenticated else None
        starter = secrets.choice([0, 1])
        active_dnb_rooms[room_id] = {
            'host_sid': challenger_sid,
            'host_name': c_name,
            'host_user_id': c_uid,
            'guest_sid': sid,
            'guest_name': user_name,
            'guest_user_id': user_uid,
            'h_edges': [[None] * (DNB_COLS - 1) for _ in range(DNB_ROWS)],
            'v_edges': [[None] * DNB_COLS for _ in range(DNB_ROWS - 1)],
            'boxes': [[None] * (DNB_COLS - 1) for _ in range(DNB_ROWS - 1)],
            'starter': starter,
            'turn': starter,
            'scores': [0, 0],
            'match_no': 0,
            'recorded_match_no': -1,
            'created_at': datetime.datetime.now(datetime.timezone.utc),
        }
        try:
            join_room(room_id, sid=challenger_sid)
            join_room(room_id, sid=sid)
        except Exception:
            pass
        emit('dnb_match_found', {'room_id': room_id, 'is_host': True, 'host_name': c_name, 'guest_name': user_name, 'player': 0, 'turn': starter}, room=challenger_sid)
        emit('dnb_match_found', {'room_id': room_id, 'is_host': False, 'host_name': c_name, 'guest_name': user_name, 'player': 1, 'turn': starter}, room=sid)
        broadcast_matchmaking_queue(dnb_matchmaking_queue, 'dnb_queue_updated')

    elif game == 'gomoku':
        global gomoku_matchmaking_queue
        challenger = next((q for q in gomoku_matchmaking_queue if q['sid'] == challenger_sid), None)
        c_name = challenger['user_name'] if challenger else 'Challenger'
        gomoku_matchmaking_queue = [q for q in gomoku_matchmaking_queue if q['sid'] not in (sid, challenger_sid)]
        room_id = f"gomoku_{secrets.token_hex(4)}"
        c_uid = challenger.get('user_id') if challenger else None
        user_uid = str(current_user.id) if current_user.is_authenticated else None
        starter = secrets.choice([0, 1])
        active_gomoku_rooms[room_id] = _gomoku_new_room(challenger_sid, c_name, c_uid)
        active_gomoku_rooms[room_id].update({'guest_sid': sid, 'guest_name': user_name, 'guest_user_id': user_uid,
                                             'starter': starter, 'turn': starter})
        try:
            join_room(room_id, sid=challenger_sid)
            join_room(room_id, sid=sid)
        except Exception:
            pass
        emit('gomoku_match_found', {'room_id': room_id, 'is_host': True, 'host_name': c_name, 'guest_name': user_name, 'player': 0, 'turn': starter}, room=challenger_sid)
        emit('gomoku_match_found', {'room_id': room_id, 'is_host': False, 'host_name': c_name, 'guest_name': user_name, 'player': 1, 'turn': starter}, room=sid)
        broadcast_matchmaking_queue(gomoku_matchmaking_queue, 'gomoku_queue_updated')

    elif game == 'whack':
        global whack_matchmaking_queue
        challenger = next((q for q in whack_matchmaking_queue if q['sid'] == challenger_sid), None)
        c_name = challenger['user_name'] if challenger else 'Challenger'
        whack_matchmaking_queue = [q for q in whack_matchmaking_queue if q['sid'] not in (sid, challenger_sid)]
        room_id = f"whack_{secrets.token_hex(4)}"
        c_uid = challenger.get('user_id') if challenger else None
        user_uid = str(current_user.id) if current_user.is_authenticated else None
        seed = secrets.randbelow(2 ** 31)
        active_whack_rooms[room_id] = {
            'host_sid': challenger_sid, 'host_name': c_name, 'host_user_id': c_uid,
            'guest_sid': sid, 'guest_name': user_name, 'guest_user_id': user_uid,
            'seed': seed, 'scores': [0, 0], 'finished': [False, False],
            'created_at': datetime.datetime.now(datetime.timezone.utc),
        }
        try:
            join_room(room_id, sid=challenger_sid)
            join_room(room_id, sid=sid)
        except Exception:
            pass
        emit('whack_match_found', {'room_id': room_id, 'seed': seed, 'is_host': True, 'host_name': c_name, 'guest_name': user_name, 'player': 0}, room=challenger_sid)
        emit('whack_match_found', {'room_id': room_id, 'seed': seed, 'is_host': False, 'host_name': c_name, 'guest_name': user_name, 'player': 1}, room=sid)
        broadcast_matchmaking_queue(whack_matchmaking_queue, 'whack_queue_updated')

    elif game == 'air':
        global air_matchmaking_queue
        challenger = next((q for q in air_matchmaking_queue if q['sid'] == challenger_sid), None)
        c_name = challenger['user_name'] if challenger else 'Challenger'
        air_matchmaking_queue = [q for q in air_matchmaking_queue if q['sid'] not in (sid, challenger_sid)]
        room_id = f"air_{secrets.token_hex(4)}"
        c_uid = challenger.get('user_id') if challenger else None
        user_uid = str(current_user.id) if current_user.is_authenticated else None
        active_air_rooms[room_id] = _air_new_room(challenger_sid, c_name, c_uid)
        active_air_rooms[room_id].update({'guest_sid': sid, 'guest_name': user_name, 'guest_user_id': user_uid})
        try:
            join_room(room_id, sid=challenger_sid)
            join_room(room_id, sid=sid)
        except Exception:
            pass
        emit('air_match_found', {'room_id': room_id, 'is_host': True, 'player': 0, 'target': AIR_TARGET,
                                 'host_name': c_name, 'guest_name': user_name}, room=challenger_sid)
        emit('air_match_found', {'room_id': room_id, 'is_host': False, 'player': 1, 'target': AIR_TARGET,
                                 'host_name': c_name, 'guest_name': user_name}, room=sid)
        broadcast_matchmaking_queue(air_matchmaking_queue, 'air_queue_updated')

@socketio.on('decline_game_challenge')
def handle_decline_game_challenge(data=None, *args, **kwargs):
    if not isinstance(data, dict):
        return
    challenger_sid = data.get('challenger_sid')
    game = data.get('game')
    user_name = getattr(current_user, 'username', 'Opponent') if current_user.is_authenticated else 'Opponent'
    if challenger_sid:
        emit('game_challenge_declined', {'game': game, 'declined_by': user_name}, room=challenger_sid)


# --- In-Game Emoji Reactions ---
GAME_REACTION_EMOJIS = {'👏', '🔥', '😱', '😂', '💀', '🎯', 'gg'}
_game_reaction_timestamps = {}  # sid -> last_reaction_time for rate limiting

@socketio.on('game_reaction')
def handle_game_reaction(data=None, *args, **kwargs):
    """Relay emoji reactions during live 1v1 games."""
    if not isinstance(data, dict):
        return
    room_id = data.get('room_id')
    emoji = data.get('emoji')
    if not room_id or emoji not in GAME_REACTION_EMOJIS:
        return
    sid = request.sid
    now = datetime.datetime.now(datetime.timezone.utc).timestamp()
    last = _game_reaction_timestamps.get(sid, 0)
    if now - last < 2.0:  # max 1 reaction per 2 seconds
        return
    _game_reaction_timestamps[sid] = now
    user_name = getattr(current_user, 'username', 'Player') if current_user.is_authenticated else 'Player'
    emit('game_reaction', {
        'emoji': emoji,
        'sender_name': user_name,
        'sender_sid': sid
    }, room=room_id, include_self=False)


# --- Direct Messaging (DM) Functionality ---

@socketio.on('join_inbox')
@authenticated_only
def handle_join_inbox(data=None, *args, **kwargs):
    """Each user joins their own private room for real-time DM delivery."""
    user_room = f"user_{current_user.id}"
    join_room(user_room)
    # PRIVACY: user_room embeds the user's ObjectId. Keep this at DEBUG to avoid
    # leaking PII in production logs.
    app.logger.debug(f"User {current_user.id} joined private inbox room")







@socketio.on('viewing_chat')
@authenticated_only
def handle_viewing_chat(data=None, *args, **kwargs):
    """Track that the user is actively viewing a specific chat for notification suppression."""
    if not data or not isinstance(data, dict):
        return
    partner_id = data.get('partner_id')
    if partner_id:
        user_id = str(current_user.id)
        partner_id_str = str(partner_id)
        sid = getattr(request, 'sid', None)
        if sid:
            old_view = sid_chat_views.get(sid)
            if old_view and old_view.get('user_id') == user_id:
                old_partner = old_view.get('partner_id')
                if old_partner and old_partner != partner_id_str:
                    other_viewing_old = any(
                        s != sid and v.get('user_id') == user_id and v.get('partner_id') == old_partner
                        for s, v in sid_chat_views.items()
                    )
                    if not other_viewing_old and user_id in active_chat_views:
                        active_chat_views[user_id].discard(old_partner)
            sid_chat_views[sid] = {'user_id': user_id, 'partner_id': partner_id_str}

        if user_id not in active_chat_views:
            active_chat_views[user_id] = set()
        active_chat_views[user_id].add(partner_id_str)

@socketio.on('leave_chat')
@authenticated_only
def handle_leave_chat(data=None, *args, **kwargs):
    """User left a specific chat view."""
    if not data or not isinstance(data, dict):
        return
    partner_id = data.get('partner_id')
    if partner_id:
        user_id = str(current_user.id)
        partner_id_str = str(partner_id)
        sid = getattr(request, 'sid', None)
        if sid and sid in sid_chat_views:
            if sid_chat_views[sid].get('user_id') == user_id and sid_chat_views[sid].get('partner_id') == partner_id_str:
                sid_chat_views.pop(sid, None)

        still_viewing = any(
            v.get('user_id') == user_id and v.get('partner_id') == partner_id_str
            for v in sid_chat_views.values()
        )
        if not still_viewing and user_id in active_chat_views:
            active_chat_views[user_id].discard(partner_id_str)
            if not active_chat_views[user_id]:
                active_chat_views.pop(user_id, None)

@socketio.on('mark_messages_read')
@authenticated_only
def handle_mark_messages_read(data=None, *args, **kwargs):
    """Mark all unread direct messages from partner as read and notify partner in real time."""
    if not data or not isinstance(data, dict):
        return
    partner_id = data.get('partner_id')
    if not partner_id:
        return
    try:
        reader_id_str = str(current_user.id)
        partner_id_str = str(partner_id)
        direct_messages_conf.update_many(
            {
                'sender_id': ObjectId(partner_id_str),
                'recipient_id': ObjectId(reader_id_str),
                'is_read': False
            },
            {'$set': {'is_read': True}}
        )
        socketio.emit(
            'messages_read',
            {'reader_id': reader_id_str, 'sender_id': partner_id_str},
            room=f"user_{partner_id_str}"
        )
    except Exception as e:
        app.logger.error(f"Error marking messages read: {e}")

@socketio.on('disconnect')
def handle_dm_disconnect(*args, **kwargs):
    """Clean up active chat and note presence on disconnect."""
    user_id = str(current_user.id) if current_user.is_authenticated else getattr(request, 'sid', 'unknown')
    sid = getattr(request, 'sid', None)

    if current_user.is_authenticated:
        if sid and sid in sid_chat_views:
            closed_view = sid_chat_views.pop(sid, None)
            if closed_view:
                closed_partner = closed_view.get('partner_id')
                still_viewing = any(
                    v.get('user_id') == user_id and v.get('partner_id') == closed_partner
                    for v in sid_chat_views.values()
                )
                if not still_viewing and user_id in active_chat_views:
                    active_chat_views[user_id].discard(closed_partner)
                    if not active_chat_views[user_id]:
                        active_chat_views.pop(user_id, None)
        elif not sid:
            active_chat_views.pop(user_id, None)
    
    # Cleanup note presence
    for share_id, viewers in list(active_note_viewers.items()):
        if user_id in viewers:
            viewers.pop(user_id, None)
            emit('presence_update', {'users': list(viewers.values())}, room=share_id)
            
            # Release lock if they held it
            if share_id in note_locks and note_locks[share_id]['user_id'] == user_id:
                note_locks.pop(share_id)
                emit('lock_released', {'share_id': share_id}, room=share_id)

    # Cleanup game lobby presence and close unattended/host-less lobbies
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    for lobby_id, players in list(active_game_players.items()):
        if user_id in players:
            players.pop(user_id, None)
            lobby = game_sessions_conf.find_one({'lobby_id': lobby_id})
            is_host = lobby and (str(lobby.get('host_id')) == user_id)
            if is_host or not players:
                active_game_players.pop(lobby_id, None)
                game_sessions_conf.update_one(
                    {'lobby_id': lobby_id},
                    {'$set': {'deactivated': True, 'status': 'closed', 'closed_at': now_utc}}
                )
                emit('game_lobby_closed', {
                    'lobby_id': lobby_id,
                    'message': 'Host disconnected or lobby closed. Please start a fresh game.'
                }, room=lobby_id)
            else:
                active_game_players[lobby_id] = players
                emit('game_presence_update', {'players': list(players.values()), 'count': len(players)}, room=lobby_id)

    # Cleanup Slime Volleyball rooms on disconnect
    for room_id, rinfo in list(active_slime_rooms.items()):
        if rinfo.get('host_sid') == request.sid or rinfo.get('guest_sid') == request.sid:
            emit('slime_player_left', {'room_id': room_id, 'reason': 'disconnected'}, room=room_id)
            active_slime_rooms.pop(room_id, None)

    # Cleanup Slime Matchmaking queue on disconnect
    global slime_matchmaking_queue
    slime_matchmaking_queue = [q for q in slime_matchmaking_queue if q['sid'] != request.sid]

    now_ts = time.time()
    # Cleanup Tic-Tac-Toe rooms on disconnect: allow reconnect grace period
    for room_id, rinfo in list(active_ttt_rooms.items()):
        if rinfo.get('host_sid') == request.sid:
            rinfo['host_disconnected_at'] = now_ts
        elif rinfo.get('guest_sid') == request.sid:
            rinfo['guest_disconnected_at'] = now_ts
        if not rinfo.get('guest_sid') or (rinfo.get('host_disconnected_at') and rinfo.get('guest_disconnected_at')):
            emit('ttt_player_left', {'room_id': room_id, 'reason': 'disconnected'}, room=room_id)
            active_ttt_rooms.pop(room_id, None)

    # Cleanup Tic-Tac-Toe Matchmaking queue on disconnect
    global ttt_matchmaking_queue
    ttt_matchmaking_queue = [q for q in ttt_matchmaking_queue if q['sid'] != request.sid]

    # Cleanup Connect Four rooms on disconnect: allow reconnect grace period
    for room_id, rinfo in list(active_c4_rooms.items()):
        if rinfo.get('host_sid') == request.sid:
            rinfo['host_disconnected_at'] = now_ts
        elif rinfo.get('guest_sid') == request.sid:
            rinfo['guest_disconnected_at'] = now_ts
        if not rinfo.get('guest_sid') or (rinfo.get('host_disconnected_at') and rinfo.get('guest_disconnected_at')):
            emit('c4_player_left', {'room_id': room_id, 'reason': 'disconnected'}, room=room_id)
            active_c4_rooms.pop(room_id, None)

    # Cleanup Connect Four Matchmaking queue on disconnect
    global c4_matchmaking_queue
    c4_matchmaking_queue = [q for q in c4_matchmaking_queue if q['sid'] != request.sid]

    # Cleanup Dots and Boxes rooms on disconnect: allow reconnect grace period
    for room_id, rinfo in list(active_dnb_rooms.items()):
        if rinfo.get('host_sid') == request.sid:
            rinfo['host_disconnected_at'] = now_ts
        elif rinfo.get('guest_sid') == request.sid:
            rinfo['guest_disconnected_at'] = now_ts
        if not rinfo.get('guest_sid') or (rinfo.get('host_disconnected_at') and rinfo.get('guest_disconnected_at')):
            emit('dnb_player_left', {'room_id': room_id, 'reason': 'disconnected'}, room=room_id)
            active_dnb_rooms.pop(room_id, None)

    # Cleanup Dots and Boxes Matchmaking queue on disconnect
    global dnb_matchmaking_queue
    dnb_matchmaking_queue = [q for q in dnb_matchmaking_queue if q['sid'] != request.sid]

    # Cleanup Ping Pong rooms on disconnect: immediately void and drop room (no coming back).
    global pong_matchmaking_queue
    for room_id, rinfo in list(active_pong_rooms.items()):
        if rinfo.get('host_sid') == request.sid or rinfo.get('guest_sid') == request.sid:
            emit('pong_player_left', {'room_id': room_id, 'reason': 'disconnected'}, room=room_id)
            active_pong_rooms.pop(room_id, None)

    # Cleanup Ping Pong Matchmaking queue on disconnect
    pong_matchmaking_queue = [q for q in pong_matchmaking_queue if q['sid'] != request.sid]

    # Cleanup Word Bond: Duet rooms on disconnect
    for room_id, rinfo in list(active_duet_rooms.items()):
        if rinfo.get('host_sid') == request.sid or rinfo.get('guest_sid') == request.sid:
            emit('duet_partner_left', {'room_id': room_id, 'reason': 'disconnected'}, room=room_id)
            active_duet_rooms.pop(room_id, None)

    # Cleanup Word Chain rooms on disconnect
    for room_id, rinfo in list(active_chain_rooms.items()):
        if rinfo.get('host_sid') == request.sid or rinfo.get('guest_sid') == request.sid:
            emit('chain_partner_left', {'room_id': room_id, 'reason': 'disconnected'}, room=room_id)
            active_chain_rooms.pop(room_id, None)

    # Cleanup This or That rooms on disconnect: allow reconnect grace period
    for room_id, rinfo in list(active_tot_rooms.items()):
        if rinfo.get('host_sid') == request.sid:
            rinfo['host_disconnected_at'] = now_ts
        elif rinfo.get('guest_sid') == request.sid:
            rinfo['guest_disconnected_at'] = now_ts
        else:
            continue
        if not rinfo.get('guest_sid') or (rinfo.get('host_disconnected_at') and rinfo.get('guest_disconnected_at')):
            emit('tot_partner_left', {'room_id': room_id, 'reason': 'disconnected'}, room=room_id)
            active_tot_rooms.pop(room_id, None)
        else:
            emit('tot_partner_left', {'room_id': room_id, 'reason': 'disconnected'}, room=room_id)

    # Cleanup Memory Match rooms on disconnect: allow reconnect grace period
    for room_id, rinfo in list(active_memory_rooms.items()):
        if rinfo.get('host_sid') == request.sid:
            rinfo['host_disconnected_at'] = now_ts
        elif rinfo.get('guest_sid') == request.sid:
            rinfo['guest_disconnected_at'] = now_ts
        else:
            continue
        if not rinfo.get('guest_sid') or (rinfo.get('host_disconnected_at') and rinfo.get('guest_disconnected_at')):
            emit('memory_partner_left', {'room_id': room_id, 'reason': 'disconnected'}, room=room_id)
            active_memory_rooms.pop(room_id, None)
        else:
            emit('memory_partner_left', {'room_id': room_id, 'reason': 'disconnected'}, room=room_id)

    # Cleanup Emoji Decoder rooms on disconnect
    for room_id, rinfo in list(active_emoji_rooms.items()):
        if rinfo.get('host_sid') == request.sid or rinfo.get('guest_sid') == request.sid:
            emit('emoji_partner_left', {'room_id': room_id, 'reason': 'disconnected'}, room=room_id)
            active_emoji_rooms.pop(room_id, None)

    # Cleanup Team Crossword rooms on disconnect
    for room_id, rinfo in list(active_crossword_rooms.items()):
        if rinfo.get('host_sid') == request.sid or rinfo.get('guest_sid') == request.sid:
            emit('crossword_partner_left', {'room_id': room_id, 'reason': 'disconnected'}, room=room_id)
            active_crossword_rooms.pop(room_id, None)

    # Cleanup Gomoku / Whack / Sudoku / Air Hockey rooms on disconnect. These used
    # to be left behind until the 1-hour prune: the other player waited with no
    # explanation. Keep the seat sid (join handlers reclaim it by user id or
    # token, and other handlers emit to host_sid) and tell the opponent now;
    # drop the room only when nobody else is seated in it.
    _disconnect_cleanup_games = (
        (active_gomoku_rooms, 'gomoku_player_left'),
        (active_whack_rooms, 'whack_player_left'),
        (active_sudoku_rooms, 'sudoku_partner_left'),
        (active_air_rooms, 'air_player_left'),
    )
    for store, left_event in _disconnect_cleanup_games:
        for room_id, rinfo in list(store.items()):
            if rinfo.get('host_sid') == request.sid:
                partner_seat = rinfo.get('guest_sid')
            elif rinfo.get('guest_sid') == request.sid:
                partner_seat = rinfo.get('host_sid')
            else:
                continue
            if not partner_seat:
                store.pop(room_id, None)
            else:
                emit(left_event, {'room_id': room_id, 'reason': 'disconnected'}, room=room_id)

    global gomoku_matchmaking_queue, whack_matchmaking_queue, air_matchmaking_queue
    gomoku_matchmaking_queue = [q for q in gomoku_matchmaking_queue if q['sid'] != request.sid]
    whack_matchmaking_queue = [q for q in whack_matchmaking_queue if q['sid'] != request.sid]
    air_matchmaking_queue = [q for q in air_matchmaking_queue if q['sid'] != request.sid]


@socketio.on('send_dm')
@authenticated_only
def handle_send_dm(data=None, *args, **kwargs):
    """
    Handles sending a direct message via Socket.IO.
    Data expected: { 'recipient_id': '...', 'content': '...', 'reply_to_id': '...', 'image_url': '...', 'message_type': 'text|image' }
    """
    if not data or not isinstance(data, dict):
        return
    recipient_id_str = data.get('recipient_id')
    content = data.get('content', '')
    reply_to_id = data.get('reply_to_id')
    image_url = data.get('image_url')
    image_public_id = data.get('image_public_id')
    mime_type = data.get('mime_type')
    media_encrypted = is_media_proxy_url(image_url)
    message_type = data.get('message_type', 'text')
    
    if not recipient_id_str or (not content and not image_url and message_type != 'game_invite'):
        return
    
    if message_type == 'game_invite' and not content:
        g_title_init = data.get('game_title') or (data.get('game_data') or {}).get('title') or 'a game'
        content = f"Invited you to play {g_title_init}"
    
    try:
        recipient_id = ObjectId(recipient_id_str)
        sender_id_str = str(current_user.id)

        # Check DM permission
        if not can_dm(sender_id_str, recipient_id_str):
            emit('dm_error', {
                'error': 'You need to send a message request first. This user has not accepted your request yet.'
            }, room=f"user_{sender_id_str}")
            return

        # Check if recipient has DMs disabled
        recipient = users_conf.find_one({'_id': recipient_id})
        if not recipient:
            return
        if recipient.get('dm_privacy') == 'nobody':
            emit('dm_error', {
                'error': 'This user has disabled direct messages.'
            }, room=f"user_{sender_id_str}")
            return

        # Handle Reply Previews
        reply_to_preview = None
        reply_to_sender = None
        if reply_to_id:
            try:
                parent_msg = direct_messages_conf.find_one({'_id': ObjectId(reply_to_id)})
                if parent_msg:
                    parent_sender_id = str(parent_msg['sender_id'])
                    is_me = parent_sender_id == sender_id_str
                    parent_sender = current_user.username if is_me else recipient.get('username', 'User')
                    
                    raw_content = parent_msg.get('content', '')
                    if parent_msg.get('encrypted') or raw_content.startswith('gAAAAA'):
                        try:
                            # Decrypt it to cache the preview
                            user1 = str(parent_msg['sender_id'])
                            user2 = str(parent_msg['recipient_id'])
                            raw_content = decrypt_dm(raw_content, user1, user2)
                        except Exception:
                            raw_content = "Encrypted message"
                            
                    reply_to_sender = parent_sender
                    
                    if parent_msg.get('message_type') == 'image':
                        reply_to_preview = "📸 Photo"
                    else:
                        reply_to_preview = raw_content[:80] + ('...' if len(raw_content) > 80 else '')
            except Exception as e:
                app.logger.warning(f"Error fetching reply parent message: {e}")

        # Handle Link Previews
        link_preview = None
        if message_type == 'text' and content:
            url_match = re.search(r'(https?://[^\s]+)', content)
            if url_match:
                link_preview = fetch_link_preview(url_match.group(1))

        # Encrypt DM content before saving
        encrypted_content = encrypt_dm(content, sender_id_str, recipient_id_str) if content else ''

        recipient_viewing = active_chat_views.get(recipient_id_str, set())
        is_actively_reading = sender_id_str in recipient_viewing

        message_doc = {
            'sender_id': ObjectId(current_user.id),
            'recipient_id': recipient_id,
            'content': encrypted_content,
            'encrypted': True,
            'timestamp': datetime.datetime.now(datetime.timezone.utc),
            'is_read': is_actively_reading,
            'message_type': message_type
        }
        
        if image_url: message_doc['image_url'] = encrypt_dm(image_url, sender_id_str, recipient_id_str)
        if media_encrypted:
            message_doc['media_encrypted'] = True
            message_doc['mime_type'] = mime_type or ('audio/webm' if message_type == 'audio' else 'image/jpeg')
        if image_public_id:
            message_doc['image_public_id'] = encrypt_dm(str(image_public_id), sender_id_str, recipient_id_str)
            message_doc['image_resource_type'] = 'video' if message_type == 'audio' else 'image'
        if reply_to_id:
            message_doc['reply_to_id'] = ObjectId(reply_to_id)
            message_doc['reply_to_preview'] = encrypt_dm(reply_to_preview, sender_id_str, recipient_id_str) if reply_to_preview else reply_to_preview
            message_doc['reply_to_sender'] = reply_to_sender
        if link_preview:
            message_doc['link_preview'] = {
                'url': encrypt_dm(link_preview.get('url', ''), sender_id_str, recipient_id_str),
                'title': encrypt_dm(link_preview.get('title', ''), sender_id_str, recipient_id_str),
                'description': encrypt_dm(link_preview.get('description', ''), sender_id_str, recipient_id_str),
                'image': encrypt_dm(link_preview.get('image', ''), sender_id_str, recipient_id_str)
            }
        if message_type == 'game_invite':
            g_data = data.get('game_data') or {}
            lobby_id = str(data.get('game_lobby_id') or g_data.get('lobby_id') or '').strip()
            g_type = str(data.get('game_type') or g_data.get('game_type') or 'game').strip()
            g_title = str(data.get('game_title') or g_data.get('title') or 'Game Lobby').strip()
            g_url = str(data.get('game_url') or g_data.get('game_url') or '').strip()
            if not g_url:
                if g_type in ('slime_volleyball', 'slime'):
                    g_url = f"/games/slime-volleyball?room={lobby_id}"
                elif g_type in ('tic_tac_toe', 'tictactoe'):
                    g_url = f"/games/tic-tac-toe?room={lobby_id}"
                elif g_type in ('connect_four', 'connectfour'):
                    g_url = f"/games/connect-four?room={lobby_id}"
                elif g_type in ('dots_and_boxes', 'dnb', 'dotsandboxes'):
                    g_url = f"/games/dots-and-boxes?room={lobby_id}"
                elif g_type in ('ping_pong', 'pong', 'pingpong'):
                    g_url = f"/games/ping-pong?room={lobby_id}"
                elif g_type in ('word_duet', 'duet'):
                    g_url = f"/games/word-duet?room={lobby_id}"
                elif g_type in ('team_crossword', 'crossword', 'xword'):
                    g_url = f"/games/team-crossword?room={lobby_id}"
                elif g_type in ('gomoku',):
                    g_url = f"/games/gomoku?room={lobby_id}"
                elif g_type in ('sudoku',):
                    g_url = f"/games/sudoku?room={lobby_id}"
                elif g_type in ('whack_a_mole', 'whack'):
                    g_url = f"/games/whack-a-mole?room={lobby_id}"
                elif g_type in ('air_hockey', 'air'):
                    g_url = f"/games/air-hockey?room={lobby_id}"
                elif lobby_id:
                    g_url = f"/g/{lobby_id}"
            message_doc['game_data'] = {
                'lobby_id': lobby_id,
                'game_type': g_type,
                'title': g_title,
                'game_url': g_url
            }
        
        # Save to DB
        direct_messages_conf.insert_one(message_doc)
        
        # Un-hide conversation for the recipient if they had deleted it
        hidden_chats_conf.delete_one({'user_id': recipient_id, 'partner_id': ObjectId(current_user.id)})
        
        # Broadcast payload
        payload = {
            'id': str(message_doc['_id']),
            'sender_id': sender_id_str,
            'recipient_id': recipient_id_str,
            'sender_username': current_user.username,
            'content': content,
            'timestamp': message_doc['timestamp'].isoformat(),
            'is_read': is_actively_reading,
            'message_type': message_type
        }
        if image_url:
            if is_media_proxy_url(image_url):
                payload['image_url'] = image_url
                payload['media_encrypted'] = True
            else:
                fresh_image_url = re_sign_cloudinary_url(
                    image_public_id,
                    resource_type='video' if message_type == 'audio' else 'image',
                    delivery_type='authenticated',
                    fallback_url=image_url
                )
                payload['image_url'] = fresh_image_url
            payload['image_public_id'] = image_public_id or ''
        if reply_to_id:
            payload['reply_to_id'] = str(reply_to_id)
            payload['reply_to_preview'] = reply_to_preview
            payload['reply_to_sender'] = reply_to_sender
        if link_preview: payload['link_preview'] = link_preview
        if 'game_data' in message_doc: payload['game_data'] = message_doc['game_data']

        # Broadcast to recipient's private room
        recipient_room = f"user_{recipient_id_str}"
        emit('new_dm', payload, room=recipient_room)

        # Confirm to sender with ID
        payload['temp_id'] = data.get('temp_id')
        emit('message_confirmed', payload, room=f"user_{sender_id_str}")
        
        if is_actively_reading:
            # Alert sender that the message was read instantly
            emit('messages_read', 
                 {'reader_id': recipient_id_str, 'sender_id': sender_id_str}, 
                 room=f"user_{sender_id_str}")
        else:
            # Send push notification only if recipient is NOT actively viewing this chat
            if message_type == 'game_invite':
                g_title = message_doc.get('game_data', {}).get('title', 'a game')
                push_body = f"🎮 Invited you to play {g_title}!"
                push_cat = 'games'
                push_tag = f'game-invite-{current_user.id}'
            elif message_type == 'image':
                push_body = "📸 Photo"
                push_cat = 'dms'
                push_tag = f'dm-{current_user.id}'
            else:
                push_body = content[:100] + ('...' if len(content) > 100 else '')
                push_cat = 'dms'
                push_tag = f'dm-{current_user.id}'

            send_push_notification_async(
                recipient_id_str,
                f"New message from {current_user.username}",
                push_body,
                url=url_for('chat.messages_page', _external=True),
                tag=push_tag,
                category=push_cat
            )
        
        # Invalidate the recipient's badge cache so the next poll picks up the new DM
        _invalidate_badge_cache(recipient_id_str)

        # Interactive Demo Bot: auto-reply for Maya_DemoPartner
        recipient_user = users_conf.find_one({'_id': recipient_id})
        if recipient_user and (recipient_user.get('is_demo_bot') or recipient_user.get('username', '').startswith('Maya_DemoPartner')):
            def _bot_reply_task(sub_sender_id_str, sub_recipient_id_str, sub_recipient_id, sub_recipient_username):
                socketio.emit('user_typing', {'sender_id': sub_recipient_id_str}, room=f"user_{sub_sender_id_str}")
                time.sleep(1.2)
                socketio.emit('user_stop_typing', {'sender_id': sub_recipient_id_str}, room=f"user_{sub_sender_id_str}")
                with app.app_context():
                    bot_replies = [
                        "Thanks for reaching out! I'm your interactive demo partner. Try checking out our shared Bond space, logging today's mood, or answering today's daily question!",
                        "Hey! I'm right here exploring EchoWithin with you. Have you tried checking out the shared habit tracker or setting up app lock?",
                        "So glad we are testing this together! You can also check out our shared countdowns and journal memory lane under Bonds.",
                        "I love testing out EchoWithin's features with you! Everything in this demo session is private and isolated to your tour.",
                        "You can try sending self-destructing messages in Whisper mode, or creating a shared note!"
                    ]
                    reply_text = random.choice(bot_replies)
                    bot_now = datetime.datetime.now(datetime.timezone.utc)
                    enc_content = encrypt_dm(reply_text, sub_recipient_id_str, sub_sender_id_str)
                    bot_msg_doc = {
                        'sender_id': sub_recipient_id,
                        'recipient_id': ObjectId(sub_sender_id_str),
                        'content': enc_content,
                        'encrypted': True,
                        'timestamp': bot_now,
                        'is_read': False,
                        'message_type': 'text'
                    }
                    direct_messages_conf.insert_one(bot_msg_doc)
                    bot_payload = {
                        'id': str(bot_msg_doc['_id']),
                        'sender_id': sub_recipient_id_str,
                        'recipient_id': sub_sender_id_str,
                        'sender_username': 'Maya (Demo Partner)',
                        'content': reply_text,
                        'timestamp': (bot_now.isoformat() + 'Z').replace('+00:00Z', 'Z'),
                        'is_read': False,
                        'message_type': 'text'
                    }
                    socketio.emit('new_dm', bot_payload, room=f"user_{sub_sender_id_str}")

            socketio.start_background_task(_bot_reply_task, sender_id_str, recipient_id_str, recipient_id, recipient_user.get('username', 'Maya_DemoPartner'))
        
    except Exception as e:
        app.logger.error(f"Error sending DM via socket: {e}")

@socketio.on('typing')
@authenticated_only
def handle_typing(data=None, *args, **kwargs):
    """Broadcasts that the current user is typing to the recipient."""
    if not data or not isinstance(data, dict):
        return
    recipient_id = data.get('recipient_id')
    if recipient_id:
        recipient_id_str = str(recipient_id)
        recipient_room = f"user_{recipient_id_str}"
        emit('user_typing', {
            'sender_id': str(current_user.id),
            'username': current_user.username
        }, room=recipient_room)

@socketio.on('stop_typing')
@authenticated_only
def handle_stop_typing(data=None, *args, **kwargs):
    """Broadcasts that the user has stopped typing."""
    if not data or not isinstance(data, dict):
        return
    recipient_id = data.get('recipient_id')
    if recipient_id:
        recipient_id_str = str(recipient_id)
        recipient_room = f"user_{recipient_id_str}"
        emit('user_stop_typing', {
            'sender_id': str(current_user.id)
        }, room=recipient_room)

@socketio.on('recording_audio')
@authenticated_only
def handle_recording_audio(data=None, *args, **kwargs):
    """Broadcasts that the current user is recording a voice note."""
    if not data or not isinstance(data, dict):
        return
    recipient_id = data.get('recipient_id')
    if recipient_id:
        recipient_room = f"user_{str(recipient_id)}"
        emit('recording_audio', {
            'sender_id': str(current_user.id),
            'username': current_user.username
        }, room=recipient_room)

@socketio.on('stop_recording')
@authenticated_only
def handle_stop_recording(data=None, *args, **kwargs):
    """Broadcasts that the user stopped recording."""
    if not data or not isinstance(data, dict):
        return
    recipient_id = data.get('recipient_id')
    if recipient_id:
        recipient_room = f"user_{str(recipient_id)}"
        emit('stop_recording', {
            'sender_id': str(current_user.id)
        }, room=recipient_room)


# --- Whisper Mode SocketIO Events ---

@socketio.on('whisper_message')
@authenticated_only
def handle_whisper_message(data=None, *args, **kwargs):
    """Handle sending a message within an active whisper session.
    
    Supports text and image messages. Image URLs are encrypted at rest
    just like text content, and auto-delete with the session TTL.
    """
    if not data or not isinstance(data, dict):
        return
    session_id = data.get('session_id')
    content = data.get('content', '').strip()
    message_type = data.get('message_type', 'text')  # 'text', 'image', or 'video'
    image_url = (data.get('video_url') or data.get('image_url') or '').strip()
    image_public_id = (data.get('video_public_id') or data.get('image_public_id') or '').strip()
    mime_type = (data.get('mime_type') or '')[:200]
    reply_to_id = (data.get('reply_to') or '').strip()

    # Require content for text messages, media url for image/video messages
    if not session_id:
        return
    if message_type in ('image', 'video') and not image_url:
        return
    if message_type == 'text' and not content:
        return
    if len(content) > 5000:
        emit('whisper_error', {'error': 'Message too long (max 5000 characters)'}, room=f"user_{current_user.id}")
        return

    try:
        session_doc = whisper_sessions_conf.find_one({
            '_id': ObjectId(session_id),
            'status': 'active'
        })
        if not session_doc:
            emit('whisper_error', {'error': 'Session not active'}, room=f"user_{current_user.id}")
            return

        user_id_str = str(current_user.id)
        initiator_str = str(session_doc['initiator_id'])
        recipient_str = str(session_doc['recipient_id'])

        if user_id_str not in (initiator_str, recipient_str):
            return

        # Check if session has expired
        now = datetime.datetime.now(datetime.timezone.utc)
        expires_at = session_doc.get('expires_at')
        if expires_at:
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
            if now >= expires_at:
                # Session expired — clean up media and messages
                try:
                    from blueprints.whisper import _cleanup_whisper_session_media
                    _cleanup_whisper_session_media(session_id, session_doc)
                except Exception as cleanup_err:
                    app.logger.warning(f"Error cleaning up whisper media on timeout: {cleanup_err}")
                whisper_messages_conf.delete_many({'session_id': ObjectId(session_id)})
                whisper_sessions_conf.update_one(
                    {'_id': ObjectId(session_id)},
                    {'$set': {'status': 'expired'}}
                )
                emit('whisper_expired', {'session_id': session_id, 'reason': 'timeout'},
                     room=f"user_{initiator_str}")
                emit('whisper_expired', {'session_id': session_id, 'reason': 'timeout'},
                     room=f"user_{recipient_str}")
                # Insert single DM system message (from initiator to recipient)
                now_str = now.isoformat().replace('+00:00', 'Z')
                end_content = 'Whisper session ended (timeout)'
                d = {'sender_id': ObjectId(initiator_str), 'recipient_id': ObjectId(recipient_str), 'content': end_content, 'encrypted': False, 'timestamp': now, 'is_read': False, 'message_type': 'whisper_system'}
                r = direct_messages_conf.insert_one(d)
                dm_payload = {'id': str(r.inserted_id), 'sender_id': initiator_str, 'content': end_content, 'timestamp': now_str, 'message_type': 'whisper_system'}
                emit('new_dm', dm_payload, room=f"user_{initiator_str}")
                emit('new_dm', dm_payload, room=f"user_{recipient_str}")
                return

        partner_id = recipient_str if user_id_str == initiator_str else initiator_str

        # Store message encrypted at rest with TTL
        msg_expires = expires_at + datetime.timedelta(minutes=5) if expires_at else now + datetime.timedelta(hours=1)

        # Encrypt content (text, image, or video URL)
        default_media_placeholder = '[Video]' if message_type == 'video' else '[Photo]'
        if message_type in ('image', 'video'):
            encrypted_image_url = encrypt_dm(image_url, user_id_str, partner_id)
            encrypted_content = encrypt_dm(content or default_media_placeholder, user_id_str, partner_id)
        else:
            encrypted_image_url = None
            encrypted_content = encrypt_dm(content, user_id_str, partner_id)

        # DM parity (F4): initialize read state explicitly instead of relying
        # on `$ne: True` matching a missing field.
        partner_viewing = active_chat_views.get(partner_id, set())
        is_actively_viewing = user_id_str in partner_viewing

        msg_doc = {
            'session_id': ObjectId(session_id),
            'sender_id': ObjectId(current_user.id),
            'content': encrypted_content,
            'timestamp': now,
            'expires_at': msg_expires,
            'is_system': False,
            'is_read': is_actively_viewing,
            'message_type': message_type
        }
        if encrypted_image_url:
            msg_doc['image_url'] = encrypted_image_url
            if message_type == 'video':
                msg_doc['video_url'] = encrypted_image_url
        if image_public_id:
            enc_pub = encrypt_dm(image_public_id, user_id_str, partner_id)
            msg_doc['image_public_id'] = enc_pub
            if message_type == 'video':
                msg_doc['video_public_id'] = enc_pub
        if is_media_proxy_url(image_url):
            msg_doc['media_encrypted'] = True
            msg_doc['mime_type'] = mime_type or ('video/mp4' if message_type == 'video' else 'image/jpeg')
        elif mime_type:
            msg_doc['mime_type'] = mime_type
        # Reply-to threading
        if reply_to_id:
            try:
                reply_msg = whisper_messages_conf.find_one({
                    '_id': ObjectId(reply_to_id),
                    'session_id': ObjectId(session_id)
                })
                if reply_msg:
                    msg_doc['reply_to'] = ObjectId(reply_to_id)
                    # Store a preview of the replied-to message for rendering
                    reply_content = reply_msg.get('content', '')
                    if reply_content and reply_content.startswith('gAAAAA'):
                        try:
                            reply_content = decrypt_dm(reply_content, user_id_str, partner_id)
                        except Exception:
                            reply_content = '[Message]'
                    msg_doc['reply_preview'] = (reply_content or default_media_placeholder)[:80]
                    reply_sender_id = str(reply_msg.get('sender_id', ''))
                    msg_doc['reply_sender_id'] = reply_sender_id
                elif data.get('reply_preview'):
                    msg_doc['reply_to'] = ObjectId(reply_to_id)
                    msg_doc['reply_preview'] = str(data.get('reply_preview', ''))[:80]
                    msg_doc['reply_sender_id'] = str(data.get('reply_sender_id', ''))[:50]
            except Exception:
                pass  # Invalid reply_to ID, skip silently
        whisper_messages_conf.insert_one(msg_doc)

        payload = {
            'id': str(msg_doc['_id']),
            'session_id': session_id,
            'sender_id': user_id_str,
            'content': content or default_media_placeholder,
            'timestamp': now.isoformat().replace('+00:00', 'Z'),
            'temp_id': data.get('temp_id'),
            'message_type': message_type,
            'is_read': is_actively_viewing
        }
        if message_type == 'image':
            payload['image_url'] = image_url
        elif message_type == 'video':
            payload['video_url'] = image_url
            payload['image_url'] = image_url
        # Include reply context in payload
        if msg_doc.get('reply_to'):
            payload['reply_to'] = str(msg_doc['reply_to'])
            payload['reply_preview'] = msg_doc.get('reply_preview', '')
            payload['reply_sender_id'] = msg_doc.get('reply_sender_id', '')

        emit('whisper_new_message', payload, room=f"user_{partner_id}")
        # Confirmation for sender (same payload — client resolves reply labels from reply_sender_id)
        confirm_payload = dict(payload)
        emit('whisper_message_confirmed', confirm_payload, room=f"user_{user_id_str}")

        if is_actively_viewing:
            emit('whisper_read_receipt', {
                'session_id': session_id,
                'reader_id': partner_id
            }, room=f"user_{user_id_str}")
        else:
            # DM parity (F4): redacted push only — never the ephemeral content
            # (push bodies are minimized repo-wide; see DISCOVERY §3.9).
            try:
                send_push_notification_async(
                    partner_id,
                    f"New whisper from {current_user.username}",
                    "A self-destructing message is waiting — open Whisper to view it",
                    url=url_for('chat.messages_page', _external=True),
                    tag=f'whisper-msg-{session_id}'
                )
            except Exception as push_err:
                app.logger.warning(f"Whisper push failed: {push_err}")

    except Exception as e:
        app.logger.error(f"Whisper message error: {e}")


@socketio.on('whisper_typing')
@authenticated_only
def handle_whisper_typing(data=None, *args, **kwargs):
    """Broadcast whisper typing indicator."""
    if not data or not isinstance(data, dict):
        return
    partner_id = data.get('partner_id')
    if partner_id:
        emit('whisper_user_typing', {
            'sender_id': str(current_user.id),
            'username': current_user.username
        }, room=f"user_{partner_id}")


@socketio.on('whisper_stop_typing')
@authenticated_only
def handle_whisper_stop_typing(data=None, *args, **kwargs):
    """Broadcast whisper stop typing."""
    if not data or not isinstance(data, dict):
        return
    partner_id = data.get('partner_id')
    if partner_id:
        emit('whisper_user_stop_typing', {
            'sender_id': str(current_user.id)
        }, room=f"user_{partner_id}")


@socketio.on('whisper_read')
@authenticated_only
def handle_whisper_read(data=None, *args, **kwargs):
    """Mark whisper messages as read and notify the sender."""
    if not data or not isinstance(data, dict):
        return
    session_id = data.get('session_id')
    if not session_id:
        return
    try:
        session_doc = whisper_sessions_conf.find_one({
            '_id': ObjectId(session_id),
            'status': 'active'
        })
        if not session_doc:
            return
        user_id_str = str(current_user.id)
        initiator_str = str(session_doc['initiator_id'])
        recipient_str = str(session_doc['recipient_id'])
        if user_id_str not in (initiator_str, recipient_str):
            return
        partner_id = recipient_str if user_id_str == initiator_str else initiator_str
        # Mark unread messages from partner as read
        whisper_messages_conf.update_many(
            {
                'session_id': ObjectId(session_id),
                'sender_id': ObjectId(partner_id),
                'is_read': {'$ne': True}
            },
            {'$set': {'is_read': True}}
        )
        emit('whisper_read_receipt', {
            'session_id': session_id,
            'reader_id': user_id_str
        }, room=f"user_{partner_id}")
    except Exception as e:
        app.logger.error(f"Whisper read error: {e}")


@socketio.on('whisper_screenshot_alert')
@authenticated_only
def handle_whisper_screenshot(data=None, *args, **kwargs):
    """Alert both parties of potential screenshot activity."""
    if not data or not isinstance(data, dict):
        return
    session_id = data.get('session_id')
    if not session_id:
        return
    try:
        session_doc = whisper_sessions_conf.find_one({
            '_id': ObjectId(session_id),
            'status': 'active'
        })
        if not session_doc:
            return

        user_id_str = str(current_user.id)
        initiator_str = str(session_doc['initiator_id'])
        recipient_str = str(session_doc['recipient_id'])

        if user_id_str not in (initiator_str, recipient_str):
            return

        partner_id = recipient_str if user_id_str == initiator_str else initiator_str
        now = datetime.datetime.now(datetime.timezone.utc)

        # 10s debounce per session to prevent alert spam
        last_alert = session_doc.get('last_screenshot_alert_at')
        if last_alert:
            if last_alert.tzinfo is None:
                last_alert = last_alert.replace(tzinfo=datetime.timezone.utc)
            if (now - last_alert).total_seconds() < 10:
                return

        whisper_sessions_conf.update_one(
            {'_id': session_doc['_id']},
            {'$set': {'last_screenshot_alert_at': now}}
        )

        trigger = data.get('trigger', 'unknown')
        trigger_labels = {
            'printscreen': 'captured the screen (desktop PrintScreen)',
            'keyboard_shortcut': 'used a screenshot keyboard shortcut',
            'visibility_change': 'switched away from the app',
            'window_blur': 'switched to another window'
        }
        label = trigger_labels.get(trigger, 'may have captured the screen')
        content = f'{current_user.username} {label}'

        # Store as system message
        expires_at = session_doc.get('expires_at')
        msg_expires = expires_at + datetime.timedelta(minutes=5) if expires_at else now + datetime.timedelta(hours=1)
        msg_oid = ObjectId()
        msg_doc = {
            '_id': msg_oid,
            'session_id': ObjectId(session_id),
            'sender_id': ObjectId(current_user.id),
            'content': content,
            'timestamp': now,
            'expires_at': msg_expires,
            'is_system': True
        }
        whisper_messages_conf.insert_one(msg_doc)

        alert_payload = {
            'session_id': session_id,
            'username': current_user.username,
            'content': content,
            'timestamp': now.isoformat().replace('+00:00', 'Z'),
            'id': str(msg_oid)
        }
        emit('whisper_screenshot_detected', alert_payload, room=f"user_{partner_id}")
        emit('whisper_screenshot_detected', alert_payload, room=f"user_{user_id_str}")

    except Exception as e:
        app.logger.error(f"Whisper screenshot alert error: {e}")


@socketio.on('whisper_react')
@authenticated_only
def handle_whisper_react(data=None, *args, **kwargs):
    """Handle emoji reaction on a whisper message."""
    if not data or not isinstance(data, dict):
        return
    session_id = data.get('session_id')
    message_id = data.get('message_id')
    emoji = data.get('emoji', '')
    if not session_id or not message_id or not emoji:
        return
    try:
        session_doc = whisper_sessions_conf.find_one({
            '_id': ObjectId(session_id),
            'status': 'active'
        })
        if not session_doc:
            return
        user_id_str = str(current_user.id)
        initiator_str = str(session_doc['initiator_id'])
        recipient_str = str(session_doc['recipient_id'])
        if user_id_str not in (initiator_str, recipient_str):
            return
        partner_id = recipient_str if user_id_str == initiator_str else initiator_str
        # Store reaction on the message (ephemeral, deleted with session)
        whisper_messages_conf.update_one(
            {'_id': ObjectId(message_id), 'session_id': ObjectId(session_id)},
            {'$set': {f'reactions.{user_id_str}': emoji}}
        )
        # DM parity (F5): fan out to BOTH rooms so the reactor's own echo
        # reconciles too (previously only the partner was notified).
        reaction_payload = {
            'session_id': session_id,
            'message_id': message_id,
            'emoji': emoji,
            'reactor_id': user_id_str
        }
        emit('whisper_reaction', reaction_payload, room=f"user_{partner_id}")
        emit('whisper_reaction', reaction_payload, room=f"user_{user_id_str}")
    except Exception as e:
        app.logger.error(f"Whisper react error: {e}")


# Minimum gap between edits of the same message (anti-spam / covert-channel).
WHISPER_EDIT_MIN_INTERVAL_SECONDS = 5
WHISPER_MAX_CONTENT_LENGTH = 5000


def _whisper_image_serve_url(msg_doc, user_id_str, partner_id):
    """Resolve a whisper image message to a fresh, viewable URL (DM parity, F5).

    Mirrors the DM history logic in `blueprints/chat.py:api_message_history`:
    media-proxy bytes are re-served via capability URL, legacy Cloudinary
    `authenticated` assets are re-signed, otherwise the stored URL is used.
    Returns '' when the bytes were destroyed (view-once) or undecryptable.
    """
    try:
        u1, u2 = str(user_id_str or ''), str(partner_id or '')
        # Defensive: if IDs are identical or missing, resolve from the session document
        if (not u1 or not u2 or u1 == u2) and msg_doc.get('session_id'):
            sess = whisper_sessions_conf.find_one({'_id': ObjectId(msg_doc['session_id'])})
            if sess:
                u1 = str(sess.get('initiator_id', ''))
                u2 = str(sess.get('recipient_id', ''))

        def _clean_val(val):
            if not val or str(val).startswith('[Content unavailable'):
                return ''
            return str(val)

        raw_img = msg_doc.get('video_url') or msg_doc.get('image_url', '')
        plain_url = ''
        if raw_img:
            if raw_img.startswith('gAAAAA') and u1 and u2:
                try:
                    plain_url = decrypt_dm(raw_img, u1, u2)
                except Exception:
                    plain_url = ''
                if not plain_url or str(plain_url).startswith('[Content unavailable'):
                    try:
                        plain_url = decrypt_dm(raw_img, u2, u1)
                    except Exception:
                        plain_url = ''
            else:
                plain_url = raw_img
        plain_url = _clean_val(plain_url)

        raw_pub = msg_doc.get('video_public_id') or msg_doc.get('image_public_id', '')
        plain_pub = ''
        if raw_pub:
            if raw_pub.startswith('gAAAAA') and u1 and u2:
                try:
                    plain_pub = decrypt_dm(raw_pub, u1, u2)
                except Exception:
                    plain_pub = ''
                if not plain_pub or str(plain_pub).startswith('[Content unavailable'):
                    try:
                        plain_pub = decrypt_dm(raw_pub, u2, u1)
                    except Exception:
                        plain_pub = ''
            else:
                plain_pub = raw_pub
        plain_pub = _clean_val(plain_pub)

        # If public ID is not directly stored or decrypted, extract from URL
        if not plain_pub and plain_url:
            plain_pub = extract_cloudinary_public_id(plain_url) or ''
        plain_pub = _clean_val(plain_pub)

        if msg_doc.get('media_encrypted') and plain_pub:
            serve = build_media_serve_url(plain_pub, msg_doc.get('mime_type', 'application/octet-stream'))
            if serve:
                return serve
            return plain_url or ''
        if plain_pub:
            res_type = 'video' if msg_doc.get('message_type') == 'video' else 'image'
            return re_sign_cloudinary_url(plain_pub, resource_type=res_type, delivery_type='authenticated', fallback_url=(plain_url or None)) or plain_url or ''
        return plain_url or ''
    except Exception as e:
        app.logger.warning(f"Whisper image serve-URL error: {e}")
        return ''


@socketio.on('whisper_edit')
@authenticated_only
def handle_whisper_edit(data=None, *args, **kwargs):
    """Edit own whisper text message in place (F6, semantics in W.5).

    Overwrites the ciphertext, sets `edited`, keeps NO history, and does NOT
    touch `expires_at` — the self-destruct window is fixed at session scope so
    rapid-fire edits cannot smuggle content past it.
    """
    if not data or not isinstance(data, dict):
        return
    session_id = data.get('session_id')
    message_id = data.get('message_id')
    new_content = (data.get('content') or '').strip()
    if not session_id or not message_id or not new_content:
        return
    if len(new_content) > WHISPER_MAX_CONTENT_LENGTH:
        emit('whisper_error', {'error': 'Message too long (max 5000 characters)'}, room=f"user_{current_user.id}")
        return
    try:
        session_doc = whisper_sessions_conf.find_one({
            '_id': ObjectId(session_id),
            'status': 'active'
        })
        if not session_doc:
            emit('whisper_error', {'error': 'Session not active'}, room=f"user_{current_user.id}")
            return
        user_id_str = str(current_user.id)
        initiator_str = str(session_doc['initiator_id'])
        recipient_str = str(session_doc['recipient_id'])
        if user_id_str not in (initiator_str, recipient_str):
            return
        try:
            msg_oid = ObjectId(message_id)
        except Exception:
            return
        msg = whisper_messages_conf.find_one({
            '_id': msg_oid,
            'session_id': ObjectId(session_id)
        })
        if not msg or msg.get('is_system'):
            return
        if str(msg.get('sender_id')) != user_id_str:
            emit('whisper_error', {'error': 'You can only edit your own messages'}, room=f"user_{user_id_str}")
            return
        if msg.get('message_type') != 'text':
            emit('whisper_error', {'error': 'Only text messages can be edited'}, room=f"user_{user_id_str}")
            return
        now = datetime.datetime.now(datetime.timezone.utc)
        last_edit = msg.get('edited_at')
        if last_edit:
            if last_edit.tzinfo is None:
                last_edit = last_edit.replace(tzinfo=datetime.timezone.utc)
            if (now - last_edit).total_seconds() < WHISPER_EDIT_MIN_INTERVAL_SECONDS:
                emit('whisper_error', {'error': 'Editing too fast — wait a moment'}, room=f"user_{user_id_str}")
                return
        partner_id = recipient_str if user_id_str == initiator_str else initiator_str
        encrypted = encrypt_dm(new_content, user_id_str, partner_id)
        whisper_messages_conf.update_one(
            {'_id': msg_oid},
            {'$set': {'content': encrypted, 'edited': True, 'edited_at': now}}
        )
        payload = {
            'session_id': session_id,
            'message_id': str(msg_oid),
            'content': new_content,
            'edited': True
        }
        emit('whisper_message_edited', payload, room=f"user_{partner_id}")
        emit('whisper_message_edited', payload, room=f"user_{user_id_str}")
    except Exception as e:
        app.logger.error(f"Whisper edit error: {e}")




# Handles any possible errors

@app.errorhandler(InvalidId)
def handle_invalid_objectid(e):
    """Gracefully handle malformed or non-hex MongoDB ObjectIds in requests."""
    is_api = (request.is_json
              or request.headers.get('X-App-Token')
              or request.path.startswith('/api/'))
    if is_api:
        return jsonify({'error': 'Invalid resource identifier format'}), 400
    return render_template("404.html"), 404

@app.errorhandler(413)
def handle_request_too_large(e):
    """Return a JSON error when an upload exceeds MAX_CONTENT_LENGTH."""
    if request.path.startswith('/api/') or request.is_json:
        return jsonify({'error': 'File too large'}), 413
    return render_template("404.html"), 413

@app.errorhandler(OverflowError)
def handle_overflow_error(e):
    """Gracefully handle integer overflow in pagination or query arguments."""
    is_api = (request.is_json
              or request.headers.get('X-App-Token')
              or request.path.startswith('/api/'))
    if is_api:
        return jsonify({'error': 'Parameter out of acceptable range'}), 400
    return render_template("404.html"), 404

@app.errorhandler(404)
def page_not_found(e):
    return render_template("404.html"), 404

@app.errorhandler(RateLimitException)
def handle_ratelimit_exception(e):
    """Custom handler for rate limit exceeded exceptions."""
    period_remaining = math.ceil(e.period_remaining)
    # Monitoring hook: distinct event from normal failed logins (PLAN §5)
    try:
        ip = get_client_ip()
        app.logger.warning(
            f"rate_limit_exceeded endpoint={request.endpoint} ip={ip} remaining={period_remaining}",
            extra={'event': 'rate_limit_exceeded', 'endpoint': str(request.endpoint), 'ip': str(ip), 'period_remaining': period_remaining}
        )
    except Exception:
        app.logger.warning(f"Rate limit exceeded for IP {request.remote_addr}. Blocked for {period_remaining} seconds.")
    return render_template('429.html', period_remaining=period_remaining), 429

@app.errorhandler(OSError)
def handle_client_disconnect(e):
    """Gracefully handle client disconnects mid-request (truncated uploads).

    When gevent reports 'unexpected end of file while reading request',
    the client dropped the connection (network glitch, user navigated away,
    mobile browser suspended). This is NOT a server bug and should not
    trigger 500 ntfy alerts.
    """
    if 'unexpected end of file' in str(e).lower():
        app.logger.info(f"Client disconnected mid-request on {request.path}: {e}")
        is_api = (request.is_json
                  or request.headers.get('X-App-Token')
                  or request.path.startswith('/api/'))
        if is_api:
            return jsonify({'error': 'Upload interrupted. Please try again.'}), 499
        return render_template("500.html"), 499
    # For any other OSError, fall through to the normal 500 handler
    raise e

@app.errorhandler(500)
def internal_server_error(e):
    """Handler for 500 errors, sends an ntfy notification."""
    try:
        # Log the original error first
        app.logger.error(f"Internal Server Error on {request.path}: {e}", exc_info=True)
        # Redact sensitive path components (share IDs, media public_ids, tokens)
        # before the path leaves the platform via ntfy.
        _redacted_path = re.sub(
            r'(/(?:share/note|uploads?|uploads_enc|personal_post)/)[^/\s]+',
            r'\1<redacted>',
            request.path
        )
        _redacted_path = re.sub(r'(/api/)[^/]+', r'\1<id>', _redacted_path)
        _redacted_message = f"A 500 error occurred on endpoint {_redacted_path}. Check logs for details."
        try:
            send_ntfy_notification.queue(_redacted_message, "Application Error (500)", "warning")
        except redis.exceptions.ConnectionError as ntfy_e:
            app.logger.warning(f"Redis connection failed. Falling back to thread for 500 error ntfy notification. Error: {ntfy_e}")
            with app.app_context():
                executor.submit(send_ntfy_notification, _redacted_message, "Application Error (500)", "warning")
        except Exception as ntfy_e:
            app.logger.error(f"Failed to enqueue ntfy notification for 500 error: {ntfy_e}")
    except Exception as log_e:
        print(f"CRITICAL: Failed to log 500 error: {log_e}", file=sys.stderr)
    return render_template("500.html"), 500
