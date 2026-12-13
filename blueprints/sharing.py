from flask import Blueprint, request, jsonify, render_template, redirect, url_for, flash, session, current_app, abort, make_response, g
from flask_login import login_required, current_user
from bson.objectid import ObjectId
import datetime, hashlib, secrets, os, json, html, re
from security import limits, get_client_ip, brute_force_check, brute_force_record_failure, brute_force_clear, _bf_get_client_ip

bp = Blueprint('sharing', __name__, template_folder='templates')

_BOT_USER_AGENTS = (
    'bot', 'crawl', 'spider', 'slurp', 'facebookexternalhit',
    'whatsapp', 'telegrambot', 'slackbot', 'discordbot',
    'twitterbot', 'applebot', 'googlebot', 'bingbot', 'yandex',
    'baiduspider', 'embedly', 'quora link preview', 'pinterest',
    'linkedinbot', 'vkshare', 'skypeuripreview', 'curl', 'wget',
    'python-requests', 'aiohttp', 'httpx'
)


MAX_CUSTOM_THEME_CHARS = 100_000

CUSTOM_THEME_CSP = (
    "sandbox allow-scripts allow-forms; "
    "default-src 'none'; "
    "script-src 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
    "style-src 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
    "img-src 'self' data: blob: https:; "
    "font-src 'self' data: https://fonts.gstatic.com https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
    "media-src 'self' blob: data: https:; "
    "frame-ancestors 'self';"
)


# Saved copies of the starter birthday template predate the template fix in
# static/custom_theme_editor.js and are encrypted at rest, so the fix for
# those live pages has to happen here at serve time. The enhancer only runs
# on documents carrying the old template's JS-created balloons signature.
_LEGACY_BIRTHDAY_ENHANCER = r'''<script>
(function () {
  function ewRestartAmbient() {
    document.querySelectorAll('.balloon, .confetti').forEach(function (el) {
      var dur = el.style.animationDuration;
      var delay = el.style.animationDelay;
      el.style.animation = 'none';
      void el.offsetWidth;
      el.style.animation = '';
      if (dur) el.style.animationDuration = dur;
      if (delay) el.style.animationDelay = delay;
    });
  }
  function ewScheduleRestart() {
    requestAnimationFrame(function () { requestAnimationFrame(ewRestartAmbient); });
  }
  ewScheduleRestart();
  window.addEventListener('load', ewScheduleRestart);
  window.addEventListener('pageshow', ewScheduleRestart);
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) ewScheduleRestart();
  });

  var rec = document.querySelector('.recipient');
  var home = document.getElementById('page-home');
  if (!rec || !home || document.getElementById('make-wish-btn')) return;
  var style = document.createElement('style');
  style.textContent =
    '.flame{transition:transform .35s ease,opacity .35s ease;}' +
    '.candle.out .flame{animation:none;transform:translateX(-50%) scale(0);opacity:0;}' +
    '.ew-wish-btn{background:#d8bf5a;color:#23232e;border:none;border-radius:999px;' +
    'padding:.7rem 1.5rem;font-size:.95rem;font-weight:700;cursor:pointer;}' +
    '.ew-wish-btn:hover{background:#e5cf7d;}' +
    '.ew-wish-btn:focus-visible{outline:3px solid #fff;outline-offset:2px;}' +
    '.ew-wish-status{margin-top:.85rem;color:#d8bf5a;font-weight:600;}' +
    '.ew-wish-card{margin-top:1.25rem;text-align:center;}' +
    '.ew-burst-piece{position:fixed;width:7px;height:10px;z-index:20;pointer-events:none;' +
    'animation:ewBurst .95s cubic-bezier(.17,.84,.44,1) forwards;}' +
    '@keyframes ewBurst{to{transform:translate(var(--tx,0),var(--ty,0)) rotate(var(--rot,0deg));opacity:0;}}';
  document.head.appendChild(style);

  var wished = false;
  var btn = document.createElement('button');
  btn.type = 'button';
  btn.id = 'make-wish-btn';
  btn.className = 'ew-wish-btn';
  btn.textContent = 'Make a wish';
  btn.setAttribute('aria-pressed', 'false');
  var status = document.createElement('p');
  status.className = 'ew-wish-status';
  status.setAttribute('role', 'status');
  status.hidden = true;
  var card = document.createElement('div');
  card.className = 'card ew-wish-card';
  card.hidden = true;
  card.textContent = 'May your year be filled with good health, close family and friends, and small moments that turn into favorite memories.';
  var parent = rec.parentNode;
  parent.insertBefore(btn, rec.nextSibling);
  parent.insertBefore(status, btn.nextSibling);
  parent.insertBefore(card, status.nextSibling);

  function ewBurst() {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    var wrap = document.querySelector('.cake-wrap');
    if (!wrap) return;
    var r = wrap.getBoundingClientRect();
    var cx = r.left + r.width / 2;
    var cy = r.top + 12;
    var colors = ['#d8bf5a', '#99c4e6', '#f2f1e1', '#d9534f'];
    for (var i = 0; i < 36; i++) {
      var piece = document.createElement('div');
      piece.className = 'ew-burst-piece';
      piece.setAttribute('aria-hidden', 'true');
      piece.style.background = colors[i % colors.length];
      piece.style.left = cx + 'px';
      piece.style.top = cy + 'px';
      var angle = Math.random() * Math.PI * 2;
      var dist = 70 + Math.random() * 130;
      piece.style.setProperty('--tx', (Math.cos(angle) * dist) + 'px');
      piece.style.setProperty('--ty', (Math.sin(angle) * dist - 40) + 'px');
      piece.style.setProperty('--rot', (Math.random() * 540 - 270) + 'deg');
      piece.addEventListener('animationend', function () { this.remove(); });
      document.body.appendChild(piece);
    }
  }

  btn.addEventListener('click', function () {
    wished = !wished;
    document.querySelectorAll('.candle').forEach(function (c) {
      c.classList.toggle('out', wished);
    });
    status.textContent = 'Wish made for ' + rec.textContent.trim() + '.';
    status.hidden = !wished;
    card.hidden = !wished;
    btn.textContent = wished ? 'Light the candles again' : 'Make a wish';
    btn.setAttribute('aria-pressed', String(wished));
    if (wished) ewBurst();
  });
})();
</script>'''


def _patch_legacy_birthday_theme(rendered):
    """Un-italicize the starter birthday heading/name and add the wish
    interaction to saved starter-template copies (see enhancer note above)."""
    lower = (rendered or '').lower()
    if 'ballooncolors' not in lower.replace(' ', '') or '.recipient' not in lower or 'happy birthday' not in lower:
        return rendered
    rendered = re.sub(r'(\.recipient[^{]*\{[^}]*?)font-style\s*:\s*italic\s*;',
                      r'\1font-style: normal;', rendered, flags=re.IGNORECASE)
    rendered = re.sub(r'(\bh1\s*\{[^}]*?)font-style\s*:\s*italic\s*;',
                      r'\1font-style: normal;', rendered, flags=re.IGNORECASE)
    body_close = re.search(r'</body>', rendered, flags=re.IGNORECASE)
    if body_close:
        return rendered[:body_close.start()] + '\n' + _LEGACY_BIRTHDAY_ENHANCER + '\n' + rendered[body_close.start():]
    return rendered + '\n' + _LEGACY_BIRTHDAY_ENHANCER


def prepare_custom_theme_fields(m, user_id, raw_html, raw_mode='immersive', auto_note=True):
    """Validate, normalize, and encrypt custom coded theme fields."""
    code = (raw_html or '').strip()
    if not code:
        return {}
    code = code[:MAX_CUSTOM_THEME_CHARS]
    mode = raw_mode if raw_mode in ('immersive', 'card') else 'immersive'
    return {
        'custom_theme_html': m.encrypt_note(code, user_id=str(user_id)),
        'custom_theme_mode': mode,
        'custom_theme_auto_note': bool(auto_note),
        'surprise_theme': 'custom',
    }


def build_sandboxed_theme_document(raw_html, note_context=None, auto_note=False):
    """Wrap or augment user-provided HTML/CSS/JS for sandboxed iframe rendering."""
    ctx = note_context or {'content': '', 'reference': '', 'tags': []}
    safe_json = json.dumps(ctx).replace('</', '<\\/')
    context_script = f'<script>window.ECHOWITHIN_NOTE = {safe_json};</script>'

    raw_str = raw_html or ''
    uses_note_binding = ('{{NOTE_CONTENT}}' in raw_str) or ('ECHOWITHIN_NOTE' in raw_str)

    rendered = raw_str.replace('{{NOTE_CONTENT}}', html.escape(ctx.get('content', '')))
    rendered = rendered.replace('{{NOTE_REFERENCE}}', html.escape(ctx.get('reference', '')))
    rendered = rendered.replace('{{PHOTO_URL}}', html.escape(ctx.get('photo_url') or ''))
    rendered = rendered.replace('{{AUDIO_URL}}', html.escape(ctx.get('audio_url') or ''))
    rendered = _patch_legacy_birthday_theme(rendered)

    auto_note_block = ''
    if auto_note and not uses_note_binding and (ctx.get('content') or '').strip():
        escaped_text = html.escape(ctx['content'].strip())
        escaped_ref = html.escape((ctx.get('reference') or '').strip())
        ref_html = (
            f'<div style="margin-top:0.75rem;font-size:0.82rem;opacity:0.78;">{escaped_ref}</div>'
            if escaped_ref else ''
        )
        auto_note_block = (
            '<section id="echowithin-auto-note" style="position:relative;z-index:20;max-width:680px;'
            'margin:1.5rem auto;padding:1.25rem 1.4rem;border-radius:12px;'
            'background:rgba(20,20,28,0.86);color:#f4f4f6;'
            'border:1px solid rgba(255,255,255,0.16);'
            'font-family:system-ui,-apple-system,sans-serif;line-height:1.65;">'
            f'<div style="white-space:pre-wrap;">{escaped_text}</div>'
            f'{ref_html}'
            '</section>'
        )

    lower = rendered.lower()
    if '<html' in lower or '<!doctype' in lower:
        head_match = re.search(r'<head[^>]*>', rendered, flags=re.IGNORECASE)
        if head_match:
            idx = head_match.end()
            out = rendered[:idx] + '\n' + context_script + '\n' + rendered[idx:]
        else:
            out = context_script + '\n' + rendered
        if auto_note_block:
            body_close = re.search(r'</body>', out, flags=re.IGNORECASE)
            if body_close:
                b_idx = body_close.start()
                out = out[:b_idx] + '\n' + auto_note_block + '\n' + out[b_idx:]
            else:
                out = out + '\n' + auto_note_block
        return out

    return (
        '<!DOCTYPE html>\n'
        '<html lang="en">\n'
        '<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1.0">\n'
        f'{context_script}\n'
        '</head>\n'
        '<body>\n'
        f'{rendered}\n'
        f'{auto_note_block}\n'
        '</body>\n'
        '</html>'
    )


def _is_bot_user_agent(ua_string):
    if not ua_string:
        return False
    ua_lower = ua_string.lower()
    return any(bot in ua_lower for bot in _BOT_USER_AGENTS)


@bp.route('/api/share/<share_id>/ping', methods=['POST'])
@login_required
@limits(calls=5, period=60)
def ping_collaborators(share_id):
    import main as m
    try:
        share = m.note_shares_conf.find_one({'share_id': share_id})
        if not share:
            return jsonify({'error': 'Share not found'}), 404
        
        # Only owner can ping
        if str(share.get('owner_id')) != current_user.id:
            return jsonify({'error': 'Only the owner can ping collaborators'}), 403
            
        # Check cooldown (1 hour = 3600 seconds)
        cooldown_key = f"ping_cooldown_{share_id}"
        if m.redis_cache:
            if m.redis_cache.get(cooldown_key):
                return jsonify({'error': 'Ping on cooldown. Please wait 1 hour between pings.', 'code': 'cooldown'}), 429
        else:
            # Fallback: check cooldown via session if Redis is unavailable
            last_ping = session.get(cooldown_key)
            if last_ping:
                elapsed = (datetime.datetime.now(datetime.timezone.utc) - datetime.datetime.fromisoformat(last_ping)).total_seconds()
                if elapsed < 3600:
                    return jsonify({'error': 'Ping on cooldown. Please wait 1 hour between pings.', 'code': 'cooldown'}), 429
            
        # Find all users who saved this note
        note_id = share['note_id']
        clones = list(m.personal_posts_conf.find({'source_note_id': note_id}, {'user_id': 1}))
        
        pinged_count = 0
        for clone in clones:
            clone_user_id = str(clone.get('user_id'))
            if clone_user_id != current_user.id:
                share_url = url_for('sharing.view_shared_note', share_id=share_id, _external=True)
                title = "Ping from Note Owner ≡ƒöö"
                body = f"{current_user.username} is reminding you to check the shared note!"
                try:
                    m.send_push_notification_to_user(
                        user_id_str=clone_user_id,
                        title=title,
                        body=body,
                        url=share_url,
                        tag=f"ping_{share_id}",
                        extra_data={'type': 'note_ping', 'share_id': share_id}
                    )
                    pinged_count += 1
                except Exception as notify_err:
                    current_app.logger.error(f"Ping push failed for {clone_user_id}: {notify_err}")
        
        if pinged_count == 0:
            return jsonify({'success': True, 'pinged_count': 0, 'message': 'No collaborators have saved this note yet.'})
                
        # Set cooldown
        if m.redis_cache:
            m.redis_cache.set(cooldown_key, '1', ex=3600)
        else:
            session[cooldown_key] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            
        return jsonify({'success': True, 'pinged_count': pinged_count})
        
    except Exception as e:
        current_app.logger.error(f"Error pinging collaborators: {e}")
        return jsonify({'error': 'Something went wrong. Please try again.'}), 500


@bp.route('/personal_post/share/<post_id>', methods=['POST'])
@login_required
@limits(calls=10, period=60)
def api_create_share(post_id):
    """Generates a share link for a personal note."""
    import main as m
    obj_id = m.safe_object_id(post_id)
    if not obj_id:
        return jsonify({'error': 'Invalid note ID'}), 400

    # Verify ownership
    note = m.personal_posts_conf.find_one({'_id': obj_id, 'user_id': ObjectId(current_user.id)})
    if not note:
        return jsonify({'error': 'Note not found or unauthorized'}), 404

    # Guest tour restriction check
    if getattr(current_user, 'is_guest', False):
        return jsonify({
            'error': 'Guest tour accounts cannot generate public share links or surprise notes. Please sign up for a free account to share notes with friends!',
            'is_guest': True
        }), 403

    # --- Premium tier enforcement: share link limit ---
    user_doc = m.users_conf.find_one({'_id': ObjectId(current_user.id)})
    max_shares = m.get_limit(user_doc, 'max_share_links_per_note')
    active_count = m.note_shares_conf.count_documents({'note_id': obj_id, 'owner_id': ObjectId(current_user.id)})
    if active_count >= max_shares:
        return jsonify({
            'error': f'You have reached the limit of {max_shares} share links per note. Upgrade to Premium for unlimited sharing!',
            'upgrade': True
        }), 403

    # Parse basic share fields — advanced config (surprise theme, media, time capsule)
    # is done via the share settings page after creation.
    if request.is_json:
        data = request.get_json() or {}
        permissions = data.get('permissions', 'view')
        expires_in = data.get('expires_in')
        access_code = data.get('access_code')
        # Backward compat: still accept surprise_theme etc from old clients / API
        surprise_theme = data.get('surprise_theme', 'none')
        use_typewriter = data.get('use_typewriter', False)
        auto_approve = data.get('auto_approve', False)
        custom_theme_html_raw = data.get('custom_theme_html', '')
        custom_theme_mode_raw = data.get('custom_theme_mode', 'immersive')
    else:
        permissions = request.form.get('permissions', 'view')
        expires_in = request.form.get('expires_in')
        access_code = request.form.get('access_code')
        surprise_theme = request.form.get('surprise_theme', 'none')
        use_typewriter = request.form.get('use_typewriter') == 'true'
        auto_approve = request.form.get('auto_approve') == 'true'
        custom_theme_html_raw = request.form.get('custom_theme_html', '')
        custom_theme_mode_raw = request.form.get('custom_theme_mode', 'immersive')

    custom_fields = prepare_custom_theme_fields(m, current_user.id, custom_theme_html_raw, custom_theme_mode_raw)
    if custom_fields and surprise_theme in ('none', 'custom'):
        surprise_theme = 'custom'
    elif surprise_theme == 'none' and note.get('custom_theme_html'):
        # Inherit custom coded theme created with the note
        surprise_theme = 'custom'
        custom_fields = {
            'custom_theme_html': note.get('custom_theme_html'),
            'custom_theme_mode': note.get('custom_theme_mode', 'immersive'),
        }

    if permissions not in ['view', 'edit']:
        permissions = 'view'

    access_code_hash = None
    if access_code:
        access_code_hash = m.generate_password_hash(access_code)

    expires_at = None
    now = datetime.datetime.now(datetime.timezone.utc)
    if expires_in == '1h':
        expires_at = now + datetime.timedelta(hours=1)
    elif expires_in == '1d':
        expires_at = now + datetime.timedelta(days=1)
    elif expires_in == '7d':
        expires_at = now + datetime.timedelta(days=7)

    share_id = secrets.token_urlsafe(16)

    # --- Premium tier enforcement: surprise note limit ---
    if surprise_theme != 'none':
        max_surprise = m.get_limit(user_doc, 'max_surprise_notes')
        surprise_count = m.note_shares_conf.count_documents({
            'owner_id': ObjectId(current_user.id),
            'surprise_theme': {'$ne': 'none', '$exists': True}
        })
        if surprise_count >= max_surprise:
            return jsonify({
                'error': f'You have reached the limit of {max_surprise} surprise notes. Upgrade to Premium for unlimited surprises!',
                'upgrade': True
            }), 403

    # --- Premium tier enforcement: auto-approve requires premium ---
    if auto_approve and not m.is_premium(user_doc):
        auto_approve = False

    share_doc = {
        'share_id': share_id,
        'note_id': obj_id,
        'owner_id': ObjectId(current_user.id),
        'permissions': permissions,
        'access_code_hash': access_code_hash,
        'expires_at': expires_at,
        'created_at': now,
        'surprise_theme': surprise_theme,
        'valentine_photo': None,
        'valentine_audio': None,
        'valentine_document': None,
        'valentine_photo_hash': None,
        'valentine_audio_hash': None,
        'valentine_document_hash': None,
        'use_typewriter': use_typewriter,
        'auto_approve': auto_approve,
        'unlock_date': None
    }
    if custom_fields.get('custom_theme_html'):
        share_doc['custom_theme_html'] = custom_fields['custom_theme_html']
        share_doc['custom_theme_mode'] = custom_fields.get('custom_theme_mode', 'immersive')
    m.note_shares_conf.insert_one(share_doc)

    share_url = url_for('sharing.view_shared_note', share_id=share_id, _external=True)
    return jsonify({
        'success': True,
        'share_url': share_url,
        'share_id': share_id
    })


@bp.route('/api/share/recipients', methods=['GET'])
@login_required
@limits(calls=30, period=60)
def api_get_share_recipients():
    """Return available DM contacts and joined circles for the share note dialog."""
    import main as m
    user_oid = ObjectId(current_user.id)

    # 1. Gather DM contacts (recent conversations, bond partners, accepted DM permissions)
    contact_ids = set()

    # Recent messages
    pipeline = [
        {'$match': {'$or': [{'sender_id': user_oid}, {'recipient_id': user_oid}]}},
        {'$sort': {'timestamp': -1}},
        {'$group': {'_id': {'$cond': [{'$eq': ['$sender_id', user_oid]}, '$recipient_id', '$sender_id']}}},
        {'$limit': 25}
    ]
    for row in m.direct_messages_conf.aggregate(pipeline):
        if row.get('_id'):
            contact_ids.add(row['_id'])

    # Bond partners
    for bond in m.bonds_conf.find({'$or': [{'user_a_id': user_oid}, {'user_b_id': user_oid}], 'status': {'$ne': 'deleted'}}):
        partner_id = bond.get('user_b_id') if bond.get('user_a_id') == user_oid else bond.get('user_a_id')
        if partner_id:
            contact_ids.add(partner_id)

    # Accepted DM permissions
    for perm in m.dm_permissions_conf.find({
        '$or': [{'requester_id': user_oid}, {'target_id': user_oid}],
        'status': 'accepted'
    }):
        other_id = perm.get('target_id') if perm.get('requester_id') == user_oid else perm.get('requester_id')
        if other_id:
            contact_ids.add(other_id)

    contacts = []
    if contact_ids:
        contact_ids.discard(user_oid)
        users = list(m.users_conf.find(
            {'_id': {'$in': list(contact_ids)}},
            {'username': 1, 'profile_image_url': 1, 'is_demo_bot': 1}
        ).sort('username', 1))

        for u in users:
            u_name = u.get('username', 'User')
            if u_name.startswith('Maya_DemoPartner'):
                u_name = 'Maya (Demo Partner)'
            contacts.append({
                'user_id': str(u['_id']),
                'username': u_name,
                'profile_image': u.get('profile_image_url')
            })

    # 2. Gather user's joined circles
    circles = []
    for circle in m.circles_conf.find({'members': user_oid}).sort('name', 1):
        circles.append({
            'circle_id': str(circle['_id']),
            'name': circle.get('name', 'Circle'),
            'visibility': circle.get('visibility', 'invite_only'),
            'member_count': len(circle.get('members', []))
        })

    return jsonify({
        'success': True,
        'contacts': contacts,
        'circles': circles
    })


@bp.route('/api/personal_post/<post_id>/share-to-dm', methods=['POST'])
@login_required
@limits(calls=15, period=60)
def api_share_to_dm(post_id):
    """Share a note directly to a user via direct message."""
    import main as m
    from security import encrypt_dm
    from utils import can_dm

    obj_id = m.safe_object_id(post_id)
    if not obj_id:
        return jsonify({'error': 'Invalid note ID'}), 400

    note = m.personal_posts_conf.find_one({'_id': obj_id, 'user_id': ObjectId(current_user.id)})
    if not note:
        return jsonify({'error': 'Note not found or unauthorized'}), 404

    if getattr(current_user, 'is_guest', False):
        return jsonify({'error': 'Guest accounts cannot share notes. Please create a free account.'}), 403

    data = request.get_json() or {}
    recipient_id = data.get('recipient_id', '').strip()
    permissions = data.get('permissions', 'view')
    if permissions not in ('view', 'edit'):
        permissions = 'view'
    user_message = data.get('message', '').strip()

    recip_oid = m.safe_object_id(recipient_id)
    if not recip_oid:
        return jsonify({'error': 'Invalid recipient ID'}), 400

    if str(recip_oid) == str(current_user.id):
        return jsonify({'error': 'You cannot send a note to yourself'}), 400

    recipient = m.users_conf.find_one({'_id': recip_oid}, {'username': 1, 'blocked_user_ids': 1, 'is_demo_bot': 1})
    if not recipient:
        return jsonify({'error': 'Recipient not found'}), 404

    if not can_dm(current_user.id, recipient_id):
        return jsonify({'error': 'You do not have permission to message this user'}), 403

    now = datetime.datetime.now(datetime.timezone.utc)
    share_id = secrets.token_urlsafe(16)
    m.note_shares_conf.insert_one({
        'share_id': share_id,
        'note_id': obj_id,
        'owner_id': ObjectId(current_user.id),
        'permissions': permissions,
        'access_code_hash': None,
        'expires_at': None,
        'created_at': now,
        'surprise_theme': 'none',
        'valentine_photo': None,
        'valentine_audio': None,
        'valentine_document': None,
        'valentine_photo_hash': None,
        'valentine_audio_hash': None,
        'valentine_document_hash': None,
        'use_typewriter': False,
        'auto_approve': False,
        'unlock_date': None
    })

    share_url = url_for('sharing.view_shared_note', share_id=share_id, _external=True)

    plain_content = m._decrypt_note_record(note) or ''
    raw_title = (note.get('title') or '').strip()
    is_default_title = not raw_title or raw_title.lower() == 'shared note'
    note_title = 'Shared Note' if is_default_title else raw_title
    snippet = plain_content[:180].strip()
    if len(plain_content) > 180:
        snippet += '...'

    sender_id_str = str(current_user.id)
    recipient_id_str = str(recip_oid)

    if user_message:
        if is_default_title:
            dm_body = f"{user_message}\n\n{share_url}"
        else:
            dm_body = f"{user_message}\n\n{raw_title}\n{share_url}"
    else:
        if is_default_title:
            dm_body = share_url
        else:
            dm_body = f"{raw_title}\n{share_url}"

    encrypted_content = encrypt_dm(dm_body, sender_id_str, recipient_id_str)
    enc_url = encrypt_dm(share_url, sender_id_str, recipient_id_str)
    enc_title = encrypt_dm(note_title, sender_id_str, recipient_id_str)
    enc_desc = encrypt_dm(snippet or 'Click to open note', sender_id_str, recipient_id_str)
    enc_img = encrypt_dm('', sender_id_str, recipient_id_str)

    message_doc = {
        'sender_id': ObjectId(current_user.id),
        'recipient_id': recip_oid,
        'content': encrypted_content,
        'timestamp': now,
        'is_read': False,
        'message_type': 'note_share',
        'link_preview': {
            'url': enc_url,
            'title': enc_title,
            'description': enc_desc,
            'image': enc_img
        }
    }
    res = m.direct_messages_conf.insert_one(message_doc)
    doc_id = str(message_doc.get('_id') or getattr(res, 'inserted_id', '') or secrets.token_hex(12))
    m.hidden_chats_conf.delete_one({'user_id': recip_oid, 'partner_id': ObjectId(current_user.id)})

    socket_payload = {
        'id': doc_id,
        'sender_id': sender_id_str,
        'recipient_id': recipient_id_str,
        'sender_username': current_user.username,
        'content': dm_body,
        'timestamp': now.isoformat().replace('+00:00', 'Z'),
        'is_read': False,
        'message_type': 'note_share',
        'link_preview': {
            'url': share_url,
            'title': note_title,
            'description': snippet or 'Click to open note',
            'image': ''
        }
    }
    if hasattr(m, 'socketio') and m.socketio:
        m.socketio.emit('new_dm', socket_payload, room=f"user_{recipient_id_str}")
        m.socketio.emit('message_confirmed', socket_payload, room=f"user_{sender_id_str}")

    try:
        from notifications import send_push_notification_async
        send_push_notification_async(
            recipient_id_str,
            f"{current_user.username} shared a note",
            note_title,
            url=url_for('chat.messages_page', _external=True),
            tag=f"dm-{current_user.id}",
            category="dms"
        )
    except Exception:
        pass

    return jsonify({
        'success': True,
        'message': f'Note shared with {recipient.get("username", "user")} in chat!',
        'share_url': share_url
    })


@bp.route('/api/personal_post/<post_id>/share-to-circle', methods=['POST'])
@login_required
@limits(calls=15, period=60)
def api_share_to_circle(post_id):
    """Post a shared note directly into a Trusted Circle feed."""
    import main as m
    from security import encrypt_community_note

    obj_id = m.safe_object_id(post_id)
    if not obj_id:
        return jsonify({'error': 'Invalid note ID'}), 400

    note = m.personal_posts_conf.find_one({'_id': obj_id, 'user_id': ObjectId(current_user.id)})
    if not note:
        return jsonify({'error': 'Note not found or unauthorized'}), 404

    if getattr(current_user, 'is_guest', False):
        return jsonify({'error': 'Guest accounts cannot share notes. Please create a free account.'}), 403

    data = request.get_json() or {}
    circle_id = data.get('circle_id', '').strip()
    caption = data.get('caption', '').strip()
    permissions = data.get('permissions', 'view')
    if permissions not in ('view', 'edit'):
        permissions = 'view'

    c_oid = m.safe_object_id(circle_id)
    if not c_oid:
        return jsonify({'error': 'Invalid Circle ID'}), 400

    circle = m.circles_conf.find_one({'_id': c_oid, 'members': ObjectId(current_user.id)})
    if not circle:
        return jsonify({'error': 'Circle not found or you are not a member'}), 404

    now = datetime.datetime.now(datetime.timezone.utc)
    share_id = secrets.token_urlsafe(16)
    m.note_shares_conf.insert_one({
        'share_id': share_id,
        'note_id': obj_id,
        'owner_id': ObjectId(current_user.id),
        'permissions': permissions,
        'access_code_hash': None,
        'expires_at': None,
        'created_at': now,
        'surprise_theme': 'none',
        'valentine_photo': None,
        'valentine_audio': None,
        'valentine_document': None,
        'valentine_photo_hash': None,
        'valentine_audio_hash': None,
        'valentine_document_hash': None,
        'use_typewriter': False,
        'auto_approve': False,
        'unlock_date': None
    })

    share_url = url_for('sharing.view_shared_note', share_id=share_id)

    plain_content = m._decrypt_note_record(note) or ''
    note_title = note.get('title') or 'Shared Note'
    snippet = plain_content[:200].strip()
    if len(plain_content) > 200:
        snippet += '...'

    post_payload = {
        'caption': caption,
        'note_title': note_title,
        'share_id': share_id,
        'share_url': share_url,
        'snippet': snippet,
        'note_id': str(obj_id)
    }

    encrypted_post_content = encrypt_community_note(json.dumps(post_payload), c_oid)

    post_doc = {
        'circle_id': c_oid,
        'author_id': ObjectId(current_user.id),
        'kind': 'shared_note',
        'content': encrypted_post_content,
        'created_at': now,
        'expires_at': None,
        'reactions': {},
        'comments': [],
        'is_pinned': False
    }
    m.circle_posts_conf.insert_one(post_doc)
    m.circles_conf.update_one({'_id': c_oid}, {'$set': {'updated_at': now}})

    return jsonify({
        'success': True,
        'message': f'Note posted to "{circle.get("name")}" feed!',
        'share_url': share_url,
        'circle_id': str(c_oid)
    })


@bp.route('/share/note/<share_id>', methods=['GET', 'POST'])
@limits(calls=30, period=60)
def view_shared_note(share_id):
    """Public route to view or edit a shared note."""
    import main as m
    share = m.note_shares_conf.find_one({'share_id': share_id})
    if not share:
        # Revoked/deleted shares are removed from DB; show dedicated link-unavailable state
        # instead of the generic site-wide 404 page.
        return render_template('shared_note.html', expired=True), 410

    # Check expiration
    if share.get('expires_at'):
        expires_at = share['expires_at']
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
        if datetime.datetime.now(datetime.timezone.utc) > expires_at:
            # Cleanup media before deleting share record
            m.cleanup_share_media(share)
            m.note_shares_conf.delete_one({'_id': share['_id']})
            return render_template('shared_note.html', expired=True)

    # Check if link was deactivated (e.g., free-tier content-change limit exceeded)
    if share.get('deactivated'):
        return render_template('shared_note.html', expired=True), 410

    # Check access code — graduated per-share+IP (PLAN P1-2, immediate 429)
    requires_code = bool(share.get('access_code_hash'))
    if requires_code:
        bf_ip = _bf_get_client_ip()
        if request.method == 'POST':
            # pre-check lockout before hashing (friction handled after recording)
            tier, cnt, retry, ttl = brute_force_check('share', share_id, bf_ip)
            if tier == 'lockout':
                resp = make_response(render_template('shared_note.html', share_id=share_id, requires_code=True, error=f'Too many attempts. Try again in {retry} seconds.'), 429)
                resp.headers['Retry-After'] = str(retry)
                resp.headers['X-BruteForce-Tier'] = 'lockout'
                return resp
            code = request.form.get('access_code')
            if not code or not m.check_password_hash(share['access_code_hash'], code):
                new_cnt, new_tier, new_retry, new_ttl = brute_force_record_failure('share', share_id, bf_ip)
                if new_tier == 'lockout':
                    resp = make_response(render_template('shared_note.html', share_id=share_id, requires_code=True, error=f'Too many attempts. Try again in {new_retry} seconds.'), 429)
                    resp.headers['Retry-After'] = str(new_retry)
                    resp.headers['X-BruteForce-Tier'] = 'lockout'
                    return resp
                if new_tier == 'friction':
                    resp = make_response(render_template('shared_note.html', share_id=share_id, requires_code=True, error=f'Too many attempts. Try again in {new_retry} seconds.'), 429)
                    resp.headers['Retry-After'] = str(new_retry)
                    resp.headers['X-BruteForce-Tier'] = 'friction'
                    return resp
                flash('Invalid access code.', 'danger')
                return render_template('shared_note.html', share_id=share_id, requires_code=True)
            # success — clear counter
            brute_force_clear('share', share_id, bf_ip)
            # Store in session that this share is unlocked
            session[f'unlocked_{share_id}'] = True
            return redirect(url_for('sharing.view_shared_note', share_id=share_id))
        
        if not session.get(f'unlocked_{share_id}'):
            return render_template('shared_note.html', share_id=share_id, requires_code=True)

    # Check Time Capsule unlock date
    unlock_date = share.get('unlock_date')
    is_owner = current_user.is_authenticated and str(current_user.id) == str(share.get('owner_id', ''))
    if unlock_date:
        if unlock_date.tzinfo is None:
            unlock_date = unlock_date.replace(tzinfo=datetime.timezone.utc)
        if datetime.datetime.now(datetime.timezone.utc) < unlock_date and not is_owner:
            surprise_theme = share.get('surprise_theme')
            if not surprise_theme:
                surprise_theme = 'valentine' if share.get('is_valentine') else 'none'
            return render_template('shared_note.html',
                                   share_id=share_id,
                                   capsule_locked=True,
                                   unlock_date=unlock_date.isoformat(),
                                   surprise_theme=surprise_theme,
                                   is_owner=False)

    # Fetch the note
    note = m.personal_posts_conf.find_one({'_id': share['note_id']})
    if not note:
        # Original note may have been deleted after sharing; treat link as unavailable.
        return render_template('shared_note.html', expired=True), 410

    # Decrypt note content (note belongs to the share owner)
    note_owner_id = str(share.get('owner_id', note.get('user_id', '')))
    content = m._decrypt_note_record(note, share)
    
    # Determine surprise theme (with compatibility for old is_valentine flag)
    surprise_theme = share.get('surprise_theme')
    if not surprise_theme:
        surprise_theme = 'valentine' if share.get('is_valentine') else 'none'
    
    # Record unlock notification for shared notes
    is_owner = current_user.is_authenticated and str(current_user.id) == str(share.get('owner_id', ''))
    is_bot = _is_bot_user_agent(request.headers.get('User-Agent', ''))
    
    if is_owner:
        # Mark all unread notifications for this share as read when owner views it
        try:
            m.unlock_notifications_conf.update_many(
                {'share_id': share_id, 'owner_id': share['owner_id'], 'is_read': False},
                {'$set': {'is_read': True}}
            )
            # Owner clean-up: remove any unlock notification accidentally created by the owner
            # testing or previewing their own note (either recorded in session or matching owner IP)
            notif_id_key = f'notif_id_{share_id}'
            anon_notif_id = session.pop(notif_id_key, None)
            session.pop(f'notified_{share_id}', None)
            if anon_notif_id:
                try:
                    m.unlock_notifications_conf.delete_one({'_id': ObjectId(anon_notif_id)})
                except Exception:
                    pass
            # Also clean up any notification where owner is recorded as unlocker
            m.unlock_notifications_conf.delete_many({
                'share_id': share_id,
                'unlocked_by': str(current_user.id)
            })
            # And delete anonymous notifications created from the owner's client IP
            owner_client_ip = _bf_get_client_ip()
            if owner_client_ip:
                m.unlock_notifications_conf.delete_many({
                    'share_id': share_id,
                    'owner_id': share['owner_id'],
                    'unlocked_by': None,
                    'client_ip': owner_client_ip
                })
        except Exception as e:
            current_app.logger.error(f"Failed to handle owner view clean-up: {e}")
    elif is_bot:
        # Crawlers and preview bots (WhatsApp, Telegram, Applebot, etc.) must NEVER trigger unlock notifications
        pass
    else:
        # Record access history for ALL shared notes (standard and surprises)
        try:
            notif_id_key = f'notif_id_{share_id}'
            notif_id = session.get(notif_id_key)
            client_ip = _bf_get_client_ip()
            
            visitor_name = 'Anonymous visitor'
            visitor_id = None
            if current_user.is_authenticated:
                visitor_id = str(current_user.id)
                # Always fetch fresh username from DB to avoid stale cached values
                fresh_user = m.users_conf.find_one({'_id': ObjectId(current_user.id)}, {'username': 1})
                if fresh_user and fresh_user.get('username'):
                    visitor_name = fresh_user['username']
                else:
                    visitor_name = getattr(current_user, 'username', 'Anonymous visitor')
            
            if current_user.is_authenticated:
                # Check if this user already has an unlock notification on this share
                existing_user_notif = m.unlock_notifications_conf.find_one({
                    'share_id': share_id,
                    'unlocked_by': visitor_id
                })
                if existing_user_notif:
                    session[notif_id_key] = str(existing_user_notif['_id'])
                    if existing_user_notif.get('unlocked_by_name') != visitor_name:
                        m.unlock_notifications_conf.update_one(
                            {'_id': existing_user_notif['_id']},
                            {'$set': {'unlocked_by_name': visitor_name}}
                        )
                else:
                    # Check if there is an anonymous notification to promote:
                    promoted = False
                    if notif_id:
                        res = m.unlock_notifications_conf.update_one(
                            {'_id': ObjectId(notif_id), 'unlocked_by': None},
                            {'$set': {'unlocked_by': visitor_id, 'unlocked_by_name': visitor_name, 'client_ip': client_ip}}
                        )
                        if res.modified_count > 0:
                            promoted = True
                    # If not promoted via session ID, promote recent anonymous notification for this share (e.g. from pre-login or preview within 24h)
                    if not promoted:
                        recent_cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=24)
                        anon_query = {
                            'share_id': share_id,
                            'unlocked_by': None,
                            'unlocked_at': {'$gte': recent_cutoff}
                        }
                        anon_notif = None
                        if client_ip:
                            anon_notif = m.unlock_notifications_conf.find_one({**anon_query, 'client_ip': client_ip}, sort=[('unlocked_at', -1)])
                        if not anon_notif:
                            anon_notif = m.unlock_notifications_conf.find_one(anon_query, sort=[('unlocked_at', -1)])
                        if anon_notif:
                            m.unlock_notifications_conf.update_one(
                                {'_id': anon_notif['_id']},
                                {'$set': {'unlocked_by': visitor_id, 'unlocked_by_name': visitor_name, 'client_ip': client_ip}}
                            )
                            session[notif_id_key] = str(anon_notif['_id'])
                            promoted = True
                    # If no existing anonymous record to promote, insert a new record
                    if not promoted:
                        res = m.unlock_notifications_conf.insert_one({
                            'share_id': share_id,
                            'note_id': share['note_id'],
                            'owner_id': share['owner_id'],
                            'unlocked_by': visitor_id,
                            'unlocked_by_name': visitor_name,
                            'unlocked_at': datetime.datetime.now(datetime.timezone.utc),
                            'surprise_theme': surprise_theme,
                            'is_read': False,
                            'client_ip': client_ip
                        })
                        share_fp = hashlib.sha256(share_id.encode('utf-8')).hexdigest()[:10]
                        current_app.logger.info(f"Recorded access history for share fp={share_fp} by {visitor_name}")
                        session[notif_id_key] = str(res.inserted_id)
                        session[f'notified_{share_id}'] = True
            else:
                # Unauthenticated visitor: record once per session
                if not notif_id:
                    res = m.unlock_notifications_conf.insert_one({
                        'share_id': share_id,
                        'note_id': share['note_id'],
                        'owner_id': share['owner_id'],
                        'unlocked_by': None,
                        'unlocked_by_name': 'Anonymous visitor',
                        'unlocked_at': datetime.datetime.now(datetime.timezone.utc),
                        'surprise_theme': surprise_theme,
                        'is_read': False,
                        'client_ip': client_ip
                    })
                    share_fp = hashlib.sha256(share_id.encode('utf-8')).hexdigest()[:10]
                    current_app.logger.info(f"Recorded access history for share fp={share_fp} by Anonymous visitor")
                    session[notif_id_key] = str(res.inserted_id)
                    session[f'notified_{share_id}'] = True
        except Exception as e:
            current_app.logger.error(f"Failed to handle unlock notification: {e}")
    
    use_typewriter = share.get('use_typewriter', False)

    # Check if current user already saved this note
    already_saved = False
    if current_user.is_authenticated and not is_owner:
        already_saved = m.personal_posts_conf.count_documents({
            'user_id': ObjectId(current_user.id),
            'source_note_id': share['note_id']
        }) > 0

    # Check if there is a pending proposal by this user for this note
    has_pending_proposal = False
    if current_user.is_authenticated and not is_owner:
        has_pending_proposal = m.note_versions_conf.count_documents({
            'note_id': share['note_id'],
            'editor_id': ObjectId(current_user.id),
            'status': 'pending',
            'event_type': 'proposal'
        }) > 0

    owner_doc = m.users_conf.find_one({'_id': ObjectId(note_owner_id)}) if note_owner_id else None
    owner_max_chars = m.get_limit(owner_doc, 'max_chars_per_note') if owner_doc else m.get_limit(None, 'max_chars_per_note')

    # --- Note Attachments (images & voice notes) ---
    raw_attachments = list(m.note_attachments_conf.find({'note_id': note['_id']}).sort('created_at', 1))
    note_attachments_list = []
    for att in raw_attachments:
        decrypted_url = m.decrypt_note(att.get('url'), user_id=note_owner_id)
        if decrypted_url:
            if att.get('media_encrypted'):
                decrypted_url = m.build_media_serve_url(att.get('public_id', ''), att.get('mime_type', 'application/octet-stream')) or decrypted_url
            else:
                res_type = 'video' if att.get('file_type') == 'audio' else 'image'
                decrypted_url = m.re_sign_cloudinary_url(att.get('public_id', ''), resource_type=res_type, delivery_type='authenticated', fallback_url=decrypted_url or '') or decrypted_url
            note_attachments_list.append({
                'id': str(att['_id']),
                'file_type': att.get('file_type', 'image'),
                'url': decrypted_url,
                'filename': m.decrypt_note(att.get('filename', ''), user_id=note_owner_id),
                'uploader_name': att.get('uploader_name', 'Unknown'),
                'uploader_id': str(att.get('uploader_id', '')),
                'created_at': att.get('created_at', '').isoformat() if isinstance(att.get('created_at'), datetime.datetime) else ''
            })

    # Determine if current user can upload media (premium + edit permission)
    can_upload_media = False
    if current_user.is_authenticated and share['permissions'] == 'edit' and surprise_theme == 'none':
        can_upload_media = current_user.get_limit('note_media_attachments') is True

    # Decrypt reference and tags
    m._decrypt_note_metadata(note, share)
    shared_reference = note.get('reference', '')
    shared_tags = note.get('tags', [])

    has_custom_theme = bool(surprise_theme == 'custom' and (share.get('custom_theme_html') or note.get('custom_theme_html')))
    custom_theme_mode = share.get('custom_theme_mode') or note.get('custom_theme_mode') or 'immersive'
    if custom_theme_mode not in ('immersive', 'card'):
        custom_theme_mode = 'immersive'

    return render_template('shared_note.html', 
                           share_id=share_id, 
                           content=content, 
                           permissions=share['permissions'],
                           note_id=str(note['_id']),
                           updated_at=note.get('updated_at'),
                           created_at=note.get('created_at'),
                           is_owner=is_owner,
                           already_saved=already_saved,
                           has_pending_proposal=has_pending_proposal,
                           surprise_theme=surprise_theme,
                           has_custom_theme=has_custom_theme,
                           custom_theme_mode=custom_theme_mode,
                           reference=shared_reference,
                           tags=shared_tags,
                           is_valentine=(surprise_theme != 'none'),
                           valentine_photo=_resolve_surprise_media_url(share, 'valentine_photo', 'image/jpeg'),
                           valentine_audio=_resolve_surprise_media_url(share, 'valentine_audio', 'audio/mpeg'),
                           valentine_document=_resolve_surprise_media_url(share, 'valentine_document', share.get('valentine_document_mime', 'application/octet-stream')),
                           valentine_document_filename=share.get('valentine_document_filename', ''),
                           use_typewriter=use_typewriter,
                           owner_max_chars=owner_max_chars,
                           note_attachments=note_attachments_list,
                           can_upload_media=can_upload_media)


@bp.route('/share/note/<share_id>/theme_view', methods=['GET'])
@limits(calls=60, period=60)
def view_shared_note_theme(share_id):
    """Serve a shared note's custom coded HTML/CSS/JS theme inside a strict sandbox."""
    import main as m
    share = m.note_shares_conf.find_one({'share_id': share_id})
    if not share or share.get('deactivated'):
        abort(404)

    if share.get('expires_at'):
        expires_at = share['expires_at']
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
        if datetime.datetime.now(datetime.timezone.utc) > expires_at:
            abort(410)

    if share.get('access_code_hash') and not session.get(f'unlocked_{share_id}'):
        abort(403)

    is_owner = current_user.is_authenticated and str(current_user.id) == str(share.get('owner_id', ''))
    unlock_date = share.get('unlock_date')
    if unlock_date:
        if unlock_date.tzinfo is None:
            unlock_date = unlock_date.replace(tzinfo=datetime.timezone.utc)
        if datetime.datetime.now(datetime.timezone.utc) < unlock_date and not is_owner:
            abort(403)

    note = m.personal_posts_conf.find_one({'_id': share['note_id']})
    if not note:
        abort(404)

    note_owner_id = str(share.get('owner_id', note.get('user_id', '')))
    encrypted_theme = share.get('custom_theme_html') or note.get('custom_theme_html')
    if not encrypted_theme:
        abort(404)

    raw_html = m.decrypt_note(encrypted_theme, user_id=note_owner_id) or ''
    if not raw_html.strip():
        abort(404)

    content = m._decrypt_note_record(note, share) or ''
    m._decrypt_note_metadata(note, share)
    photo_url = _resolve_surprise_media_url(share, 'valentine_photo', 'image/jpeg')
    audio_url = _resolve_surprise_media_url(share, 'valentine_audio', 'audio/mpeg')
    document_url = _resolve_surprise_media_url(
        share,
        'valentine_document',
        share.get('valentine_document_mime', 'application/octet-stream'),
    )
    note_context = {
        'content': content,
        'reference': note.get('reference', '') or '',
        'tags': note.get('tags', []) or [],
        'photo_url': photo_url,
        'audio_url': audio_url,
        'document_url': document_url,
        'document_filename': share.get('valentine_document_filename', '') or '',
    }
    auto_note = share.get('custom_theme_auto_note', note.get('custom_theme_auto_note', True))
    doc = build_sandboxed_theme_document(raw_html, note_context=note_context, auto_note=bool(auto_note))

    g.custom_csp_applied = True
    resp = make_response(doc, 200)
    resp.headers['Content-Type'] = 'text/html; charset=utf-8'
    resp.headers['Content-Security-Policy'] = CUSTOM_THEME_CSP
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['Referrer-Policy'] = 'no-referrer'
    resp.headers['Cache-Control'] = 'no-store'
    return resp


# --- Note Attachment APIs (images & voice notes on collaborative notes) ---


def _resolve_surprise_media_url(share, field_prefix, default_mime):
    """Return a working media URL for a surprise-note media field.

    New uploads store an encrypted-at-rest Cloudinary raw asset plus a public_id.
    Re-sign a fresh short-lived serve URL at render time; fall back to the stored
    URL for legacy plaintext uploads.
    """
    import main as m
    if not share:
        return None
    stored_url = share.get(field_prefix)
    public_id = share.get(field_prefix + '_public_id')
    owner_id = str(share.get('owner_id') or share.get('user_id') or '')
    try:
        stored_plain = m.decrypt_note(stored_url, user_id=owner_id) if stored_url else None
    except Exception:
        stored_plain = None
    if public_id:
        signed = m.build_media_serve_url(public_id, share.get(field_prefix + '_mime', default_mime))
        if signed:
            return signed
    return stored_plain


@bp.route('/share/note/<share_id>/upload', methods=['POST'])
@login_required
@limits(calls=10, period=60)
def api_upload_note_attachment(share_id):
    """Upload an image, voice note, or document to a shared collaborative note (premium only)."""
    import main as m
    share = m.note_shares_conf.find_one({'share_id': share_id})
    if not share or share.get('permissions') != 'edit':
        return jsonify({'error': 'Unauthorized or invalid share'}), 403

    # Check surprise theme ΓÇö attachments only for collaborative notes, not surprises
    surprise_theme = share.get('surprise_theme', 'none')
    if not surprise_theme:
        surprise_theme = 'valentine' if share.get('is_valentine') else 'none'
    if surprise_theme != 'none':
        return jsonify({'error': 'Attachments not available for surprise notes'}), 400

    # Check expiration
    if share.get('expires_at'):
        expires_at = share['expires_at']
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
        if datetime.datetime.now(datetime.timezone.utc) > expires_at:
            return jsonify({'error': 'Link expired'}), 410

    # Check access code session
    if share.get('access_code_hash') and not session.get(f'unlocked_{share_id}'):
        return jsonify({'error': 'Access code required'}), 401

    # Premium gate
    if not current_user.get_limit('note_media_attachments'):
        return jsonify({'error': 'Note media attachments require Premium', 'upgrade': True}), 403

    # Check per-note attachment limit
    note_id = share['note_id']
    max_attachments = current_user.get_limit('max_note_attachments') or 20
    existing_count = m.note_attachments_conf.count_documents({'note_id': note_id})
    if existing_count >= max_attachments:
        return jsonify({'error': f'Maximum {max_attachments} attachments per note reached'}), 400

    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    file = request.files['file']
    if not file or not file.filename:
        return jsonify({'error': 'Empty file'}), 400

    # Determine file type
    ext = file.filename.rsplit('.', 1)[-1].lower() if '.' in file.filename else ''
    if ext in m.ALLOWED_IMAGE_EXTENSIONS:
        file_type = 'image'
        max_size = m.MAX_IMAGE_SIZE  # 5 MB
    elif ext in m.ALLOWED_AUDIO_EXTENSIONS:
        file_type = 'audio'
        max_size = 10 * 1024 * 1024  # 10 MB for audio
    elif ext in m.ALLOWED_DOCUMENT_EXTENSIONS:
        file_type = 'document'
        max_size = 10 * 1024 * 1024  # 10 MB for documents
    else:
        return jsonify({'error': f'Unsupported file type. Allowed: {", ".join(m.ALLOWED_IMAGE_EXTENSIONS | m.ALLOWED_AUDIO_EXTENSIONS | m.ALLOWED_DOCUMENT_EXTENSIONS)}'}), 400

    # Check file size
    try:
        file.seek(0, os.SEEK_END)
        size = file.tell()
        file.seek(0)
        if size > max_size:
            limit_mb = max_size // (1024 * 1024)
            return jsonify({'error': f'File exceeds {limit_mb}MB limit'}), 400
    except Exception:
        size = 0

    # Upload to Cloudinary (server-side encrypted at rest so Cloudinary staff can't read it)
    try:
        mime_type = (file.mimetype or 'image/jpeg')[:200]
        if file_type == 'audio':
            mime_type = (file.mimetype or 'audio/webm')[:200]
        upload_result = m.cloudinary.uploader.upload(
            m.encrypt_media_bytes(file.read()),
            folder='echowithin_note_media',
            resource_type='raw',
            type='authenticated'
        )
        public_id = upload_result.get('public_id', '')
        plaintext_url = m.build_media_serve_url(public_id, mime_type) or upload_result.get('secure_url', '')
        media_encrypted = bool(public_id)
    except Exception as e:
        current_app.logger.error(f"Note attachment upload failed: {e}")
        return jsonify({'error': 'Failed to upload file'}), 500

    # Encrypt URL with note owner's key
    owner_id_str = str(share.get('owner_id', ''))
    encrypted_url = m.encrypt_note(plaintext_url, user_id=owner_id_str) if owner_id_str else plaintext_url
    url_hash = hashlib.sha256(plaintext_url.encode()).hexdigest() if plaintext_url else None

    now = datetime.datetime.now(datetime.timezone.utc)
    sanitized_filename = m.bleach.clean(file.filename[:120], strip=True)
    # Filename can be sensitive ("divorce-papers.pdf") — encrypt with the note owner's key like the URL.
    encrypted_filename = m.encrypt_note(sanitized_filename, user_id=owner_id_str) if owner_id_str and sanitized_filename else sanitized_filename
    doc = {
        'note_id': note_id,
        'share_id': share_id,
        'uploader_id': ObjectId(current_user.id),
        'uploader_name': current_user.username,
        'file_type': file_type,
        'url': encrypted_url,
        'url_hash': url_hash,
        'public_id': public_id,
        'media_encrypted': media_encrypted,
        'mime_type': mime_type,
        'storage_resource_type': 'raw' if media_encrypted else 'image',
        'filename': encrypted_filename,
        'size_bytes': size,
        'created_at': now
    }
    result = m.note_attachments_conf.insert_one(doc)

    return jsonify({
        'success': True,
        'attachment': {
            'id': str(result.inserted_id),
            'file_type': file_type,
            'url': plaintext_url,
            'filename': sanitized_filename,
            'uploader_name': current_user.username,
            'uploader_id': str(current_user.id),
            'created_at': now.isoformat().replace('+00:00', 'Z')
        }
    })


@bp.route('/share/note/<share_id>/attachments', methods=['GET'])
@limits(calls=30, period=60)
def api_list_note_attachments(share_id):
    """List all attachments for a shared note (available to anyone with access)."""
    import main as m
    share = m.note_shares_conf.find_one({'share_id': share_id})
    if not share:
        return jsonify({'error': 'Share not found'}), 404

    # Check expiration
    if share.get('expires_at'):
        expires_at = share['expires_at']
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
        if datetime.datetime.now(datetime.timezone.utc) > expires_at:
            return jsonify({'error': 'Link expired'}), 410

    # Check access code session
    if share.get('access_code_hash') and not session.get(f'unlocked_{share_id}'):
        return jsonify({'error': 'Access code required'}), 401

    owner_id_str = str(share.get('owner_id', ''))
    raw_attachments = list(m.note_attachments_conf.find({'note_id': share['note_id']}).sort('created_at', 1))
    attachments = []
    for att in raw_attachments:
        decrypted_url = m.decrypt_note(att.get('url'), user_id=owner_id_str)
        if decrypted_url:
            if att.get('media_encrypted'):
                decrypted_url = m.build_media_serve_url(att.get('public_id', ''), att.get('mime_type', 'application/octet-stream')) or decrypted_url
            else:
                res_type = 'video' if att.get('file_type') == 'audio' else 'image'
                decrypted_url = m.re_sign_cloudinary_url(att.get('public_id', ''), resource_type=res_type, delivery_type='authenticated', fallback_url=decrypted_url or '') or decrypted_url
            attachments.append({
                'id': str(att['_id']),
                'file_type': att.get('file_type', 'image'),
                'url': decrypted_url,
                'filename': m.decrypt_note(att.get('filename', ''), user_id=owner_id_str),
                'uploader_name': att.get('uploader_name', 'Unknown'),
                'uploader_id': str(att.get('uploader_id', '')),
                'created_at': att.get('created_at', '').isoformat() if isinstance(att.get('created_at'), datetime.datetime) else ''
            })

    return jsonify({'attachments': attachments})


@bp.route('/share/note/<share_id>/attachment/<attachment_id>', methods=['DELETE'])
@login_required
@limits(calls=10, period=60)
def api_delete_note_attachment(share_id, attachment_id):
    """Delete an attachment from a shared note (owner or uploader only)."""
    import main as m
    share = m.note_shares_conf.find_one({'share_id': share_id})
    if not share:
        return jsonify({'error': 'Share not found'}), 404

    obj_id = m.safe_object_id(attachment_id)
    if not obj_id:
        return jsonify({'error': 'Invalid attachment ID'}), 400

    att = m.note_attachments_conf.find_one({'_id': obj_id, 'note_id': share['note_id']})
    if not att:
        return jsonify({'error': 'Attachment not found'}), 404

    # Only note owner or original uploader can delete
    is_owner = str(current_user.id) == str(share.get('owner_id', ''))
    is_uploader = str(current_user.id) == str(att.get('uploader_id', ''))
    if not is_owner and not is_uploader:
        return jsonify({'error': 'Only the note owner or uploader can delete this'}), 403

    # Delete from Cloudinary
    if att.get('public_id'):
        res_type = att.get('storage_resource_type', 'raw')
        m.destroy_cloudinary_media(att['public_id'], resource_type=res_type, delivery_type='authenticated')

    m.note_attachments_conf.delete_one({'_id': obj_id})
    return jsonify({'success': True})


@bp.route('/shared_note/save/<share_id>', methods=['POST'])
@login_required
@limits(calls=10, period=60)
def api_save_shared_note(share_id):
    """Clones a shared note into the current user's personal space."""
    import main as m
    share = m.note_shares_conf.find_one({'share_id': share_id})
    if not share:
        return jsonify({'error': 'Share link not found'}), 404

    # Check expiration
    if share.get('expires_at'):
        expires_at = share['expires_at']
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
        if datetime.datetime.now(datetime.timezone.utc) > expires_at:
            return jsonify({'error': 'Link expired'}), 410

    # Check access code session
    if share.get('access_code_hash') and not session.get(f'unlocked_{share_id}'):
        return jsonify({'error': 'Access code required'}), 401

    # Fetch the original note
    original_note = m.personal_posts_conf.find_one({'_id': share['note_id']})
    if not original_note:
        return jsonify({'error': 'Original note not found'}), 404

    # Prevent duplicate saves ΓÇö check if user already has a clone
    existing_clone = m.personal_posts_conf.find_one({
        'user_id': ObjectId(current_user.id),
        'source_note_id': share['note_id']
    })
    if existing_clone:
        return jsonify({'error': 'You already have this note saved', 'already_saved': True}), 409

    # Clone the note for the current user
    # Note: We track source_note_id to allow original owners to "Delete for Everyone"
    # Re-encrypt with the cloning user's per-user key for data sovereignty
    plaintext = m._decrypt_note_record(original_note, share)
    cloned_encrypted = m.encrypt_note(plaintext, user_id=current_user.id)
    m.personal_posts_conf.insert_one({
        'user_id': ObjectId(current_user.id),
        'content_owner_id': ObjectId(current_user.id),
        'content': cloned_encrypted,
        'encrypted': True,
        'reference': original_note.get('reference', ''),
        'tags': original_note.get('tags', []),
        'created_at': datetime.datetime.now(datetime.timezone.utc),
        'encryption_version': 3,
        'source_note_id': share['note_id'],
        'source_share_id': share_id,
        'surprise_theme': share.get('surprise_theme', 'none'),
        'valentine_photo': m.encrypt_note(m.decrypt_note(share.get('valentine_photo'), user_id=str(share.get('owner_id', ''))), user_id=current_user.id) if share.get('valentine_photo') else None,
        'valentine_audio': m.encrypt_note(m.decrypt_note(share.get('valentine_audio'), user_id=str(share.get('owner_id', ''))), user_id=current_user.id) if share.get('valentine_audio') else None,
        'valentine_document': m.encrypt_note(m.decrypt_note(share.get('valentine_document'), user_id=str(share.get('owner_id', ''))), user_id=current_user.id) if share.get('valentine_document') else None,
        'valentine_photo_hash': share.get('valentine_photo_hash'),
        'valentine_audio_hash': share.get('valentine_audio_hash'),
        'valentine_document_hash': share.get('valentine_document_hash'),
        'valentine_photo_public_id': share.get('valentine_photo_public_id', ''),
        'valentine_audio_public_id': share.get('valentine_audio_public_id', ''),
        'valentine_document_public_id': share.get('valentine_document_public_id', ''),
        'valentine_photo_mime': share.get('valentine_photo_mime', 'image/jpeg'),
        'valentine_audio_mime': share.get('valentine_audio_mime', 'audio/mpeg'),
        'valentine_document_mime': share.get('valentine_document_mime', ''),
        'valentine_document_filename': share.get('valentine_document_filename', ''),
        'use_typewriter': share.get('use_typewriter', False),
        'permissions': share.get('permissions', 'view')
    })

    # Promote any pending anonymous unlock notification for this share to this user
    try:
        fresh_user = m.users_conf.find_one({'_id': ObjectId(current_user.id)}, {'username': 1})
        v_name = fresh_user.get('username') if fresh_user else current_user.username
        notif_id = session.get(f'notif_id_{share_id}')
        if notif_id:
            m.unlock_notifications_conf.update_one(
                {'_id': ObjectId(notif_id), 'unlocked_by': None},
                {'$set': {'unlocked_by': str(current_user.id), 'unlocked_by_name': v_name}}
            )
        else:
            m.unlock_notifications_conf.update_one(
                {'share_id': share_id, 'unlocked_by': None},
                {'$set': {'unlocked_by': str(current_user.id), 'unlocked_by_name': v_name}}
            )
    except Exception:
        pass

    return jsonify({'success': True, 'message': 'Note saved to your personal space!'})


@bp.route('/saved_note/view/<note_id>', methods=['GET'])
@login_required
@limits(calls=30, period=60)
def view_saved_note(note_id):
    """View a cloned note with its thematic metadata (read-only surprise view)."""
    import main as m
    obj_id = m.safe_object_id(note_id)
    if not obj_id:
        abort(404)
        
    note = m.personal_posts_conf.find_one({'_id': obj_id, 'user_id': ObjectId(current_user.id)})
    if not note:
        abort(404)

    content = m._decrypt_note_record(note)
    surprise_theme = note.get('surprise_theme', 'none')
    
    # We render this as a read-only instance of shared_note.html
    return render_template('shared_note.html', 
                           share_id='local', 
                           content=content, 
                           permissions='view', # Cloned surprises are always view-only
                           note_id=str(note['_id']),
                           updated_at=note.get('updated_at'),
                           created_at=note.get('created_at'),
                           is_owner=False,
                           already_saved=True,
                           surprise_theme=surprise_theme,
                           reference=note.get('reference', ''),
                           tags=note.get('tags', []),
                           is_valentine=(surprise_theme != 'none'),
                           valentine_photo=_resolve_surprise_media_url(note, 'valentine_photo', 'image/jpeg'),
                           valentine_audio=_resolve_surprise_media_url(note, 'valentine_audio', 'audio/mpeg'),
                           valentine_document=_resolve_surprise_media_url(note, 'valentine_document', note.get('valentine_document_mime', 'application/octet-stream')),
                           valentine_document_filename=note.get('valentine_document_filename', ''),
                           use_typewriter=note.get('use_typewriter', False),
                           note_attachments=[],
                           can_upload_media=False)


# --- WebSocket Real-time collaboration ---


@bp.route('/share/note/<share_id>/edit', methods=['POST'])
@limits(calls=10, period=60)
def api_edit_shared_note(share_id):
    """Handles shared-note edits with owner review for contributor changes."""
    import main as m
    share = m.note_shares_conf.find_one({'share_id': share_id})
    if not share or share['permissions'] != 'edit':
        return jsonify({'error': 'Unauthorized or invalid share'}), 403

    # Authentication is no longer strictly required for proposals, 
    # but guests are always forced into the proposal flow.
    pass

    # Check access code session
    if share.get('access_code_hash') and not session.get(f'unlocked_{share_id}'):
        return jsonify({'error': 'Access code required'}), 401

    # Check expiration
    if share.get('expires_at'):
        expires_at = share['expires_at']
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
        if datetime.datetime.now(datetime.timezone.utc) > expires_at:
            return jsonify({'error': 'Link expired'}), 410

    data = request.get_json() or {}
    content = data.get('content')
    edit_summary = (data.get('edit_summary') or '').strip()[:180]
    base_updated_at = m.parse_iso_utc(data.get('base_updated_at'))
    force_apply = bool(data.get('force_apply', False))
    if not content or not content.strip():
        return jsonify({'error': 'Content cannot be empty'}), 400

    owner_id_str = str(share.get('owner_id', ''))
    owner_doc = m.users_conf.find_one({'_id': ObjectId(owner_id_str)})
    max_chars = m.get_limit(owner_doc, 'max_chars_per_note')
    content = content.strip()[:max_chars]

    # Load current note state once for conflict checks/proposals.
    note = m.personal_posts_conf.find_one({'_id': share['note_id']})
    if not note:
        return jsonify({'error': 'Note not found'}), 404
    is_owner = current_user.is_authenticated and str(current_user.id) == owner_id_str
    note_updated_at = note.get('updated_at') or note.get('created_at')
    if isinstance(note_updated_at, datetime.datetime) and note_updated_at.tzinfo is None:
        note_updated_at = note_updated_at.replace(tzinfo=datetime.timezone.utc)

    # Encrypt using the note owner's key
    encrypted_content = m.encrypt_note(content, user_id=owner_id_str if owner_id_str else None)

    # Contributor flow: create a pending proposal from the contributor for owner approval.
    # Guests and non-owners without auto-approval ALWAYS create proposals.
    is_user_auto_approved = current_user.is_authenticated and ObjectId(current_user.id) in share.get('auto_approved_users', [])
    can_auto_approve = current_user.is_authenticated and (share.get('auto_approve', False) or is_user_auto_approved)
    
    if not is_owner and not can_auto_approve:
        editor_name = 'Guest'
        editor_id = None
        if current_user.is_authenticated:
            editor_name = current_user.username if hasattr(current_user, 'username') else str(current_user.id)
            editor_id = ObjectId(current_user.id)

        # Server-side per-token/IP proposal rate limit to prevent anonymous spam.
        proposal_bucket = get_client_ip()
        if not current_user.is_authenticated:
            proposal_key = f"proposal_rate_{share_id}:{proposal_bucket}"
            if m.redis_cache:
                proposal_count = m.redis_cache.incr(proposal_key)
                if proposal_count == 1:
                    m.redis_cache.expire(proposal_key, 600)
                if proposal_count > 5:
                    return jsonify({'error': 'Too many proposal attempts. Please try again later.'}), 429
            else:
                proposal_session_key = f"proposal_count_{share_id}_{proposal_bucket}"
                proposal_session_val = int(session.get(proposal_session_key, 0))
                if proposal_session_val >= 5:
                    return jsonify({'error': 'Too many proposal attempts. Please try again later.'}), 429
                session[proposal_session_key] = proposal_session_val + 1

        m.note_versions_conf.insert_one({
            'note_id': share['note_id'],
            'share_id': share_id,
            'editor_name': editor_name,
            'editor_id': editor_id,
            'content': note.get('content', ''),
            'base_content': note.get('content', ''),
            'content_owner_id': note.get('content_owner_id', share.get('owner_id')),
            'proposed_content': encrypted_content,
            'encrypted': True,
            'event_type': 'proposal',
            'status': 'pending',
            'edit_summary': edit_summary or 'Proposed changes',
            'created_at': datetime.datetime.now(datetime.timezone.utc),
            'is_read_by_owner': False
        })

        # Soft notify owner sessions.
        try:
            m.socketio.emit('note_proposal_created', {
                'share_id': share_id,
                'note_id': str(share['note_id']),
                'editor_name': editor_name,
                'summary': edit_summary or 'Proposed changes'
            }, room=owner_id_str)
        except Exception:
            pass

        # Push notification for owner devices (PWA + native app)
        try:
            if owner_id_str:
                m.send_push_notification_to_user(
                    owner_id_str,
                    f"{editor_name} proposed note changes",
                    (edit_summary or 'A collaborator submitted updates for your review.')[:120],
                    url=url_for('notes.personal_space', _external=True) + '#activity',
                    tag=f'note-proposal-{share["note_id"]}',
                    extra_data={'type': 'note_proposal', 'note_id': str(share['note_id']), 'share_id': share_id}
                )
        except Exception as notify_err:
            current_app.logger.error(f"Failed to send proposal push notification to owner {owner_id_str}: {notify_err}")

        return jsonify({
            'success': True,
            'pending_approval': True,
            'message': 'Changes submitted. The note owner will review and accept/reject them.'
        })

    # Owner flow: conflict-aware apply.
    if base_updated_at and note_updated_at and (note_updated_at > base_updated_at) and not force_apply:
        current_plain = m._decrypt_note_record(note, share)
        return jsonify({
            'error': 'conflict',
            'message': 'This note changed since you opened it. Review and merge before saving.',
            'current_content': current_plain,
            'incoming_content': content,
            'merge_preview': m.build_merge_preview_text(current_plain, content),
            'diff_text': m.build_unified_diff_text(current_plain, content),
            'current_updated_at': note_updated_at.isoformat() if isinstance(note_updated_at, datetime.datetime) else None
        }), 409

    # --- Version Control: snapshot previous content before overwriting ---
    if note and note.get('content'):
        editor_name = current_user.username if hasattr(current_user, 'username') else str(current_user.id)
        editor_id = ObjectId(current_user.id)

        m.note_versions_conf.insert_one({
            'note_id': share['note_id'],
            'share_id': share_id,
            'editor_name': editor_name,
            'editor_id': editor_id,
            'content': note['content'],  # previous encrypted content
            'content_owner_id': note.get('content_owner_id', share.get('owner_id')),
            'encrypted': note.get('encrypted', True),
            'event_type': 'snapshot',
            'status': 'applied',
            'edit_summary': edit_summary or 'Edited via share link',
            'created_at': datetime.datetime.now(datetime.timezone.utc),
            'is_read_by_owner': False if not is_owner else True,
            'is_auto_approved': True if not is_owner else False
        })
        
        # Notify owner of auto-approval
        if not is_owner:
            try:
                m.socketio.emit('note_auto_approved', {
                    'share_id': share_id,
                    'note_id': str(share['note_id']),
                    'editor_name': editor_name,
                    'summary': edit_summary or 'Auto-approved edit'
                }, room=owner_id_str)
                
                if owner_id_str:
                    m.send_push_notification_to_user(
                        owner_id_str,
                        f"{editor_name} updated your note",
                        (edit_summary or 'A trusted collaborator applied changes to your note.')[:120],
                        url=url_for('notes.personal_space', _external=True) + '#activity',
                        tag=f'note-auto-{share["note_id"]}',
                        extra_data={'type': 'note_auto_approved', 'note_id': str(share['note_id'])}
                    )
            except Exception as notify_err:
                current_app.logger.error(f"Failed to send auto-approve notifications: {notify_err}")

        # Cap at 50 versions per note
        version_count = m.note_versions_conf.count_documents({'note_id': share['note_id']})
        if version_count > 50:
            oldest = m.note_versions_conf.find({'note_id': share['note_id']}).sort('created_at', 1).limit(version_count - 50)
            for old_ver in oldest:
                m.note_versions_conf.delete_one({'_id': old_ver['_id']})

    now = datetime.datetime.now(datetime.timezone.utc)
    m.personal_posts_conf.update_one(
        {'_id': share['note_id']},
        {'$set': {
            'content': encrypted_content,
            'encrypted': True,
            'content_owner_id': ObjectId(owner_id_str) if owner_id_str else share.get('owner_id'),
            'updated_at': now
        }}
    )

    try:
        m.socketio.emit('note_changed', {'content': content, 'updated_at': now.isoformat().replace('+00:00', 'Z')}, room=share_id)
    except Exception:
        pass

    return jsonify({'success': True, 'pending_approval': False, 'updated_at': now.isoformat().replace('+00:00', 'Z')})


@bp.route('/personal_post/revoke_share/<share_id>', methods=['POST'])
@login_required
def api_revoke_share(share_id):
    """Revokes a share link."""
    import main as m
    share = m.note_shares_conf.find_one({
        'share_id': share_id,
        'owner_id': ObjectId(current_user.id)
    })
    if share:
        # Cleanup media before deleting share record
        m.cleanup_share_media(share)
        m.note_shares_conf.delete_one({'_id': share['_id']})
        return jsonify({'success': True})
    return jsonify({'error': 'Share link not found or unauthorized'}), 404


@bp.route('/personal_post/toggle_share_auto_approve/<share_id>', methods=['POST'])
@login_required
def api_toggle_share_auto_approve(share_id):
    """Toggles or sets the auto_approve flag for a share link."""
    import main as m
    share = m.note_shares_conf.find_one({
        'share_id': share_id,
        'owner_id': ObjectId(current_user.id)
    })
    if not share:
        return jsonify({'error': 'Share link not found or unauthorized'}), 404
    
    data = request.get_json() or {}
    new_status = bool(data.get('auto_approve', False))
    editor_id = data.get('editor_id')
    
    # Premium tier enforcement: auto-approve requires premium
    user_doc = m.users_conf.find_one({'_id': ObjectId(current_user.id)})
    if new_status and not m.is_premium(user_doc):
        return jsonify({'error': 'Auto-approve requires a Premium subscription.', 'upgrade_required': True}), 403

    if editor_id:
        # Toggle auto-approve for a specific collaborator
        if new_status:
            m.note_shares_conf.update_one(
                {'_id': share['_id']},
                {'$addToSet': {'auto_approved_users': ObjectId(editor_id)}}
            )
        else:
            m.note_shares_conf.update_one(
                {'_id': share['_id']},
                {'$pull': {'auto_approved_users': ObjectId(editor_id)}}
            )
    else:
        # Toggle link-wide auto-approve
        m.note_shares_conf.update_one(
            {'_id': share['_id']},
            {'$set': {'auto_approve': new_status}}
        )
    return jsonify({'success': True, 'auto_approve': new_status})


@bp.route('/personal_post/shares/<post_id>')
@login_required
def api_get_note_shares(post_id):
    """Returns all active share links for a note."""
    import main as m
    obj_id = m.safe_object_id(post_id)
    if not obj_id:
        return jsonify([])
    
    shares = list(m.note_shares_conf.find({'note_id': obj_id, 'owner_id': ObjectId(current_user.id)}))
    result = []
    for s in shares:
        result.append({
            '_id': str(s['_id']),
            'share_id': s.get('share_id', ''),
            'note_id': str(s.get('note_id', '')),
            'owner_id': str(s.get('owner_id', '')),
            'permissions': s.get('permissions', 'view'),
            'url': url_for('sharing.view_shared_note', share_id=s.get('share_id', ''), _external=True),
            'expires_at': s['expires_at'].isoformat().replace('+00:00', 'Z') if s.get('expires_at') else None,
            'created_at': s['created_at'].isoformat().replace('+00:00', 'Z') if s.get('created_at') else None,
            'surprise_theme': s.get('surprise_theme', 'none'),
            'unlock_date': s['unlock_date'].isoformat().replace('+00:00', 'Z') if s.get('unlock_date') else None,
        })
    
    return jsonify(result)


@bp.route('/share/settings/<share_id>', methods=['GET'])
@login_required
def share_settings_page(share_id):
    """Full-page settings for a share link (owner only)."""
    import main as m
    if getattr(current_user, 'is_guest', False):
        flash('Guest tour accounts cannot access shared note configuration settings. Please sign up for a free account!', 'danger')
        return redirect(url_for('notes.personal_space'))

    share = m.note_shares_conf.find_one({
        'share_id': share_id,
        'owner_id': ObjectId(current_user.id)
    })
    if not share:
        flash('Share link not found or unauthorized.', 'danger')
        return redirect(url_for('notes.personal_space'))

    # Decrypt media URLs for display
    valentine_photo = _resolve_surprise_media_url(share, 'valentine_photo', 'image/jpeg')
    valentine_audio = _resolve_surprise_media_url(share, 'valentine_audio', 'audio/mpeg')
    valentine_document = _resolve_surprise_media_url(share, 'valentine_document', share.get('valentine_document_mime', 'application/octet-stream'))

    share_url = url_for('sharing.view_shared_note', share_id=share_id, _external=True)

    # Send the UTC ISO string to the template; JS will convert to local
    # for the datetime-local input and convert back to UTC on submit.
    unlock_date_str = ''
    if share.get('unlock_date'):
        ud = share['unlock_date']
        if ud.tzinfo is None:
            ud = ud.replace(tzinfo=datetime.timezone.utc)
        unlock_date_str = ud.isoformat()

    user_doc = m.users_conf.find_one({'_id': ObjectId(current_user.id)})
    user_is_premium = m.is_premium(user_doc)

    # Decrypt custom coded theme if present (on share or inherited from note)
    custom_theme_html = ''
    encrypted_custom = share.get('custom_theme_html')
    if not encrypted_custom and share.get('note_id'):
        parent_note = m.personal_posts_conf.find_one({'_id': share['note_id']}, {'custom_theme_html': 1, 'custom_theme_mode': 1})
        if parent_note:
            encrypted_custom = parent_note.get('custom_theme_html')
    if encrypted_custom:
        custom_theme_html = m.decrypt_note(encrypted_custom, user_id=current_user.id) or ''

    custom_theme_mode = share.get('custom_theme_mode', 'immersive')
    if custom_theme_mode not in ('immersive', 'card'):
        custom_theme_mode = 'immersive'
    custom_theme_auto_note = share.get('custom_theme_auto_note', True)

    return render_template('share_settings.html',
                           share=share,
                           share_url=share_url,
                           valentine_photo=valentine_photo,
                           valentine_audio=valentine_audio,
                           valentine_document=valentine_document,
                           unlock_date_str=unlock_date_str,
                           user_is_premium=user_is_premium,
                           custom_theme_html=custom_theme_html,
                           custom_theme_mode=custom_theme_mode,
                           custom_theme_auto_note=custom_theme_auto_note,
                           max_custom_theme_chars=MAX_CUSTOM_THEME_CHARS)


@bp.route('/api/share/<share_id>/settings', methods=['POST'])
@login_required
def api_update_share_settings(share_id):
    """Update advanced share settings (surprise theme, media, time capsule, etc.)."""
    import main as m
    share = m.note_shares_conf.find_one({
        'share_id': share_id,
        'owner_id': ObjectId(current_user.id)
    })
    if getattr(current_user, 'is_guest', False):
        flash('Guest tour accounts cannot modify note share settings. Please sign up for a free account!', 'danger')
        return redirect(url_for('notes.personal_space'))

    if not share:
        flash('Share link not found or unauthorized.', 'danger')
        return redirect(url_for('notes.personal_space'))

    user_doc = m.users_conf.find_one({'_id': ObjectId(current_user.id)})
    update_fields = {}

    # Surprise theme
    surprise_theme = request.form.get('surprise_theme', share.get('surprise_theme', 'none'))
    if surprise_theme != share.get('surprise_theme', 'none'):
        # Premium limit check when setting a surprise theme
        if surprise_theme != 'none':
            max_surprise = m.get_limit(user_doc, 'max_surprise_notes')
            surprise_count = m.note_shares_conf.count_documents({
                'owner_id': ObjectId(current_user.id),
                'surprise_theme': {'$ne': 'none', '$exists': True},
                '_id': {'$ne': share['_id']}  # exclude current share
            })
            if surprise_count >= max_surprise:
                flash(f'Surprise note limit ({max_surprise}) reached. Upgrade to Premium for unlimited.', 'warning')
                return redirect(url_for('sharing.share_settings_page', share_id=share_id))
    update_fields['surprise_theme'] = surprise_theme

    # Custom coded theme source & display mode
    if surprise_theme == 'custom':
        raw_custom_html = request.form.get('custom_theme_html', '')
        raw_custom_mode = request.form.get('custom_theme_mode', 'immersive')
        raw_auto_note = request.form.get('custom_theme_auto_note') == 'true'
        custom_fields = prepare_custom_theme_fields(
            m, current_user.id, raw_custom_html, raw_custom_mode, auto_note=raw_auto_note
        )
        if not custom_fields.get('custom_theme_html'):
            flash('Paste or write your custom theme code before saving.', 'warning')
            return jsonify({'error': 'Custom theme code cannot be empty.'}), 400
        update_fields['custom_theme_html'] = custom_fields['custom_theme_html']
        update_fields['custom_theme_mode'] = custom_fields['custom_theme_mode']
        update_fields['custom_theme_auto_note'] = custom_fields['custom_theme_auto_note']

    # Typewriter
    update_fields['use_typewriter'] = request.form.get('use_typewriter') == 'true'

    # Auto-approve
    auto_approve = request.form.get('auto_approve') == 'true'
    if auto_approve and not m.is_premium(user_doc):
        auto_approve = False
    update_fields['auto_approve'] = auto_approve

    # Time Capsule unlock date — the frontend sends a UTC ISO string
    # (converted from the user's local datetime-local input via JS).
    unlock_date_str = request.form.get('unlock_date_utc', '').strip()
    if not unlock_date_str:
        # Fallback: try the raw datetime-local field (old clients / no-JS)
        unlock_date_str = request.form.get('unlock_date', '').strip()
    if unlock_date_str:
        try:
            unlock_date = datetime.datetime.fromisoformat(unlock_date_str)
            if unlock_date.tzinfo is None:
                # Treat naive datetimes as UTC (legacy fallback)
                unlock_date = unlock_date.replace(tzinfo=datetime.timezone.utc)
            else:
                # Convert any tz-aware datetime to UTC for storage
                unlock_date = unlock_date.astimezone(datetime.timezone.utc)
            update_fields['unlock_date'] = unlock_date
        except (ValueError, TypeError):
            flash('Invalid unlock date format.', 'danger')
            return redirect(url_for('sharing.share_settings_page', share_id=share_id))
    else:
        update_fields['unlock_date'] = None

    # Handle media uploads (premium gated)
    photo_file = request.files.get('valentine_photo')
    audio_file = request.files.get('valentine_audio')
    document_file = request.files.get('valentine_document')

    has_media = bool((photo_file and photo_file.filename) or (audio_file and audio_file.filename) or (document_file and document_file.filename))
    if has_media and not m.is_premium(user_doc):
        flash('Uploading attachments is a Premium feature.', 'warning')
    else:
        if photo_file and photo_file.filename:
            ext = photo_file.filename.rsplit('.', 1)[1].lower() if '.' in photo_file.filename else ''
            if ext in m.ALLOWED_IMAGE_EXTENSIONS:
                try:
                    # SECURITY: encrypt bytes at rest before uploading to
                    # Cloudinary (authenticated raw type, same as note
                    # attachments), not a public plaintext image.
                    photo_file.seek(0)
                    upload_result = m.cloudinary.uploader.upload(
                        m.encrypt_media_bytes(photo_file.read()),
                        folder="echowithin_valentine",
                        resource_type="raw",
                        type="authenticated"
                    )
                    photo_public_id = upload_result.get('public_id', '')
                    photo_url = m.build_media_serve_url(photo_public_id, 'image/jpeg') or upload_result.get('secure_url', '')
                    update_fields['valentine_photo'] = m.encrypt_note(photo_url, user_id=current_user.id)
                    update_fields['valentine_photo_hash'] = hashlib.sha256(photo_url.encode()).hexdigest()
                    update_fields['valentine_photo_public_id'] = photo_public_id
                    update_fields['valentine_photo_mime'] = (photo_file.mimetype or 'image/jpeg')[:200]
                    update_fields['valentine_photo_encrypted'] = True
                except Exception as e:
                    current_app.logger.error(f"Share settings photo upload failed: {e}")

        if audio_file and audio_file.filename:
            ext = audio_file.filename.rsplit('.', 1)[1].lower() if '.' in audio_file.filename else ''
            if ext in m.ALLOWED_AUDIO_EXTENSIONS:
                try:
                    # SECURITY: encrypt audio bytes at rest before upload.
                    audio_file.seek(0)
                    upload_result = m.cloudinary.uploader.upload(
                        m.encrypt_media_bytes(audio_file.read()),
                        resource_type="raw",
                        type="authenticated",
                        folder="echowithin_valentine"
                    )
                    audio_public_id = upload_result.get('public_id', '')
                    audio_url = m.build_media_serve_url(audio_public_id, 'audio/mpeg') or upload_result.get('secure_url', '')
                    update_fields['valentine_audio'] = m.encrypt_note(audio_url, user_id=current_user.id)
                    update_fields['valentine_audio_hash'] = hashlib.sha256(audio_url.encode()).hexdigest()
                    update_fields['valentine_audio_public_id'] = audio_public_id
                    update_fields['valentine_audio_mime'] = (audio_file.mimetype or 'audio/mpeg')[:200]
                    update_fields['valentine_audio_encrypted'] = True
                except Exception as e:
                    current_app.logger.error(f"Share settings audio upload failed: {e}")

        if document_file and document_file.filename:
            ext = document_file.filename.rsplit('.', 1)[1].lower() if '.' in document_file.filename else ''
            if ext in m.ALLOWED_DOCUMENT_EXTENSIONS:
                try:
                    # SECURITY: encrypt document bytes at rest before upload.
                    document_file.seek(0)
                    doc_mime = (document_file.mimetype or 'application/octet-stream')[:200]
                    upload_result = m.cloudinary.uploader.upload(
                        m.encrypt_media_bytes(document_file.read()),
                        resource_type="raw",
                        type="authenticated",
                        folder="echowithin_valentine"
                    )
                    doc_public_id = upload_result.get('public_id', '')
                    doc_url = m.build_media_serve_url(doc_public_id, doc_mime) or upload_result.get('secure_url', '')
                    update_fields['valentine_document'] = m.encrypt_note(doc_url, user_id=current_user.id)
                    update_fields['valentine_document_hash'] = hashlib.sha256(doc_url.encode()).hexdigest()
                    update_fields['valentine_document_public_id'] = doc_public_id
                    update_fields['valentine_document_mime'] = doc_mime
                    update_fields['valentine_document_encrypted'] = True
                    update_fields['valentine_document_filename'] = document_file.filename[:255]
                except Exception as e:
                    current_app.logger.error(f"Share settings document upload failed: {e}")

    # Clear media if switching back to standard
    if surprise_theme == 'none':
        if share.get('valentine_photo') or share.get('valentine_audio') or share.get('valentine_document'):
            m.cleanup_share_media(share)
        update_fields['valentine_photo'] = None
        update_fields['valentine_audio'] = None
        update_fields['valentine_document'] = None
        update_fields['valentine_photo_hash'] = None
        update_fields['valentine_audio_hash'] = None
        update_fields['valentine_document_hash'] = None
        update_fields['use_typewriter'] = False

    m.note_shares_conf.update_one({'_id': share['_id']}, {'$set': update_fields})
    flash('Share settings updated.', 'success')
    return redirect(url_for('sharing.share_settings_page', share_id=share_id))


@bp.route('/api/share/<share_id>/history')
@login_required
def api_get_share_history(share_id):
    """Returns access history for a specific share link (owner only)."""
    import main as m
    share = m.note_shares_conf.find_one({'share_id': share_id, 'owner_id': ObjectId(current_user.id)})
    if not share:
        return jsonify({'error': 'Unauthorized or invalid share'}), 403
    
    try:
        history = list(m.unlock_notifications_conf.find(
            {'share_id': share_id},
            sort=[('unlocked_at', -1)]
        ).limit(100))
        
        result = []
        for h in history:
            # Ensure we have a timestamp
            ts = h.get('unlocked_at')
            if ts:
                if isinstance(ts, datetime.datetime):
                    if ts.tzinfo is None:
                        ts = ts.replace(tzinfo=datetime.timezone.utc)
                    ts_iso = ts.isoformat().replace('+00:00', 'Z')
                else:
                    ts_iso = str(ts)
            else:
                ts_iso = None

            unlocked_by_name = h.get('unlocked_by_name')
            if not unlocked_by_name or unlocked_by_name in ['Someone', 'Anonymous visitor', 'Unknown']:
                unlocked_by_name = 'Anonymous visitor'
            
            unlocked_by_id = h.get('unlocked_by')
            
            # Always resolve username from DB when we have a user ID (handles stale names, renames, generic fallbacks)
            if unlocked_by_id:
                try:
                    v_user = m.users_conf.find_one({'_id': ObjectId(unlocked_by_id)}, {'username': 1})
                    if v_user and v_user.get('username'):
                        unlocked_by_name = v_user['username']
                except:
                    pass

            result.append({
                '_id': str(h['_id']),
                'unlocked_by_name': unlocked_by_name,
                'unlocked_at': ts_iso,
                'surprise_theme': h.get('surprise_theme', 'none')
            })
        return jsonify(result)
    except Exception as e:
        # PRIVACY: share_id IS the secret link — never log it in plaintext.
        share_fp = hashlib.sha256(str(share_id).encode('utf-8')).hexdigest()[:10]
        current_app.logger.error(f"Error fetching share history for fp={share_fp}: {e}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/personal_post/versions/<post_id>')
@login_required
@limits(calls=20, period=60)
def api_get_note_versions(post_id):
    """Returns rich version history for a note (owner only)."""
    import main as m
    obj_id = m.safe_object_id(post_id)
    if not obj_id:
        return jsonify([]), 400

    # Verify ownership
    note = m.personal_posts_conf.find_one({'_id': obj_id, 'user_id': ObjectId(current_user.id)})
    if not note:
        return jsonify({'error': 'Note not found or unauthorized'}), 404

    current_plain = m._decrypt_note_record(note)
    versions = list(m.note_versions_conf.find({'note_id': obj_id}).sort('created_at', -1).limit(50))
    # Build a shared candidate list from the note record for decryption fallback
    note_candidates = m._candidate_user_ids(
        note.get('content_owner_id'),
        note.get('user_id'),
        current_user.id
    )

    result = []
    for v in versions:
        event_type = v.get('event_type', 'snapshot')
        status = v.get('status', 'applied')

        row = {
            '_id': str(v['_id']),
            'editor_name': v.get('editor_name', 'Unknown'),
            'event_type': event_type,
            'status': status,
            'edit_summary': v.get('edit_summary', ''),
            'created_at': v['created_at'].replace(tzinfo=datetime.timezone.utc).isoformat().replace('+00:00', 'Z') if v.get('created_at') else None
        }

        # Build per-version candidate list: version-specific IDs first, then note-level fallbacks
        version_candidates = m._candidate_user_ids(
            v.get('content_owner_id'),
            v.get('editor_id'),
            *note_candidates
        )

        if event_type == 'proposal':
            base_plain = v.get('base_content_plain')
            if base_plain is None:
                base_encrypted = v.get('base_content') or v.get('content', '')
                base_plain = (m._decrypt_with_candidate_ids(base_encrypted, version_candidates) if base_encrypted else '') or ''
            proposed_plain = v.get('proposed_content_plain')
            if proposed_plain is None:
                proposed_encrypted = v.get('proposed_content', '')
                proposed_plain = (m._decrypt_with_candidate_ids(proposed_encrypted, version_candidates) if proposed_encrypted else '') or ''
            row.update({
                'base_content': base_plain,
                'proposed_content': proposed_plain,
                'current_content': current_plain,
                'diff_text': m.build_unified_diff_text(base_plain, proposed_plain),
                'can_review': status == 'pending'
            })
        else:
            if not v.get('encrypted', True):
                decrypted = v.get('content', '')
            else:
                decrypted = m._decrypt_with_candidate_ids(v.get('content', ''), version_candidates)
                if decrypted is None:
                    decrypted = '[Content unavailable \u2014 decryption error]'
            row.update({
                'content': decrypted,
                'can_restore': True
            })

        result.append(row)
    return jsonify(result)


@bp.route('/personal_post/version/restore/<post_id>/<version_id>', methods=['POST'])
@login_required
@limits(calls=10, period=60)
def api_restore_note_version(post_id, version_id):
    """Restore a previous snapshot version for an owned note."""
    import main as m
    obj_id = m.safe_object_id(post_id)
    ver_id = m.safe_object_id(version_id)
    if not obj_id or not ver_id:
        return jsonify({'error': 'Invalid ID'}), 400

    note = m.personal_posts_conf.find_one({'_id': obj_id, 'user_id': ObjectId(current_user.id)})
    if not note:
        return jsonify({'error': 'Note not found or unauthorized'}), 404

    version = m.note_versions_conf.find_one({'_id': ver_id, 'note_id': obj_id})
    if not version:
        return jsonify({'error': 'Version not found'}), 404

    if version.get('event_type', 'snapshot') != 'snapshot':
        return jsonify({'error': 'Only snapshot versions can be restored'}), 400

    now = datetime.datetime.now(datetime.timezone.utc)

    # Snapshot current state before restore.
    if note.get('content'):
        m.note_versions_conf.insert_one({
            'note_id': obj_id,
            'share_id': None,
            'editor_name': current_user.username if hasattr(current_user, 'username') else str(current_user.id),
            'editor_id': ObjectId(current_user.id),
            'content': note.get('content', ''),
            'content_owner_id': note.get('content_owner_id', note.get('user_id')),
            'encrypted': True,
            'event_type': 'snapshot',
            'status': 'applied',
            'edit_summary': 'Backup before restore',
            'created_at': now,
            'is_read_by_owner': True
        })

    m.personal_posts_conf.update_one(
        {'_id': obj_id},
        {'$set': {
            'content': version.get('content', ''),
            'encrypted': True,
            'content_owner_id': version.get('content_owner_id', ObjectId(current_user.id)),
            'updated_at': now
        }}
    )

    restore_candidates = m._candidate_user_ids(
        version.get('content_owner_id'),
        note.get('content_owner_id'),
        note.get('user_id'),
        current_user.id
    )
    plain = m._decrypt_with_candidate_ids(version.get('content', ''), restore_candidates) or m.decrypt_note(version.get('content', ''), user_id=str(version.get('content_owner_id') or current_user.id))
    m.index_note_to_typesense(str(obj_id), decrypted_content=plain)

    return jsonify({'success': True, 'content': plain, 'updated_at': now.isoformat().replace('+00:00', 'Z')})


@bp.route('/personal_post/proposal/<version_id>/decision', methods=['POST'])
@login_required
@limits(calls=15, period=60)
def api_decide_note_proposal(version_id):
    """Owner accepts/rejects contributor proposals for shared notes."""
    import main as m
    try:
        ver_id = m.safe_object_id(version_id)
        if not ver_id:
            return jsonify({'error': 'Invalid proposal ID'}), 400

        proposal = m.note_versions_conf.find_one({'_id': ver_id})
        if not proposal or proposal.get('event_type') != 'proposal':
            return jsonify({'error': 'Proposal not found'}), 404

        note_id = proposal.get('note_id')
        note = m.personal_posts_conf.find_one({'_id': note_id, 'user_id': ObjectId(current_user.id)})
        if not note:
            return jsonify({'error': 'Unauthorized'}), 403

        data = request.get_json() or {}
        action = (data.get('action') or '').strip().lower()
        decision_summary = (data.get('edit_summary') or '').strip()[:180]

        if proposal.get('status') != 'pending':
            return jsonify({'error': 'Proposal already reviewed'}), 400

        if data.get('auto_approve_subsequent') and proposal.get('share_id') and proposal.get('editor_id'):
            m.note_shares_conf.update_one(
                {'share_id': proposal.get('share_id')},
                {'$addToSet': {'auto_approved_users': ObjectId(proposal['editor_id'])}}
            )

        if action == 'reject':
            m.note_versions_conf.update_one(
                {'_id': ver_id},
                {'$set': {
                    'status': 'rejected',
                    'reviewed_at': datetime.datetime.now(datetime.timezone.utc),
                    'reviewed_by': ObjectId(current_user.id),
                    'decision_summary': decision_summary or 'Rejected by owner'
                }}
            )
            
            # Notify contributor
            contributor_id = proposal.get('editor_id')
            if contributor_id:
                m.send_push_notification_to_user(
                    str(contributor_id),
                    "Proposal Rejected",
                    f"Your proposal for note '{note.get('reference', 'Untitled')[:30]}' was rejected.",
                    url=url_for('sharing.view_shared_note', share_id=proposal.get('share_id'), _external=True) if proposal.get('share_id') else None,
                    tag=f'prop-dec-{version_id}'
                )
                
            return jsonify({'success': True, 'status': 'rejected'})

        if action != 'accept':
            return jsonify({'error': 'Invalid action'}), 400

        candidates = m._candidate_user_ids(
            proposal.get('content_owner_id'),
            proposal.get('editor_id'),
            note.get('content_owner_id'),
            note.get('user_id'),
            current_user.id
        )
        current_plain = m._decrypt_note_record(note)
        base_encrypted = proposal.get('base_content') or proposal.get('content', '')
        base_plain = proposal.get('base_content_plain') or (
            m._decrypt_with_candidate_ids(base_encrypted, candidates) if base_encrypted else None
        ) or m.decrypt_note(base_encrypted, user_id=current_user.id)
        
        proposed_encrypted = proposal.get('proposed_content', '')
        proposed_plain = proposal.get('proposed_content_plain') or (
            m._decrypt_with_candidate_ids(proposed_encrypted, candidates) if proposed_encrypted else None
        ) or m.decrypt_note(proposed_encrypted, user_id=current_user.id)

        merged_content = (data.get('merged_content') or '').strip()

        # If note changed since proposal base, require merge content from owner.
        if current_plain != base_plain and not merged_content:
            return jsonify({
                'error': 'conflict',
                'message': 'The note changed after this proposal was created. Review merge preview.',
                'current_content': current_plain,
                'incoming_content': proposed_plain,
                'merge_preview': m.build_merge_preview_text(current_plain, proposed_plain),
                'diff_text': m.build_unified_diff_text(current_plain, proposed_plain)
            }), 409

        max_chars = current_user.get_limit('max_chars_per_note')
        final_plain = (merged_content or proposed_plain).strip()[:max_chars]
        final_encrypted = m.encrypt_note(final_plain, user_id=current_user.id)
        now = datetime.datetime.now(datetime.timezone.utc)

        # Snapshot current note before applying accepted proposal.
        m.note_versions_conf.insert_one({
            'note_id': note_id,
            'share_id': proposal.get('share_id'),
            'editor_name': current_user.username if hasattr(current_user, 'username') else str(current_user.id),
            'editor_id': ObjectId(current_user.id),
            'content': note.get('content', ''),
            'content_owner_id': note.get('content_owner_id', note.get('user_id')),
            'encrypted': True,
            'event_type': 'snapshot',
            'status': 'applied',
            'edit_summary': 'Backup before accepting proposal',
            'created_at': now,
            'is_read_by_owner': True
        })

        m.personal_posts_conf.update_one(
            {'_id': note_id},
            {'$set': {
                'content': final_encrypted,
                'encrypted': True,
                'content_owner_id': ObjectId(current_user.id),
                'updated_at': now
            }}
        )

        m.note_versions_conf.update_one(
            {'_id': ver_id},
            {'$set': {
                'status': 'accepted',
                'reviewed_at': now,
                'reviewed_by': ObjectId(current_user.id),
                'decision_summary': decision_summary or 'Accepted by owner',
                'accepted_content': final_encrypted
            }}
        )

        m.index_note_to_typesense(str(note_id), decrypted_content=final_plain)

        # Notify owner sessions and collaborators in the share room.
        m.socketio.emit('note_changed', {'note_id': str(note_id), 'content': final_plain, 'updated_at': now.isoformat().replace('+00:00', 'Z')}, room=str(current_user.id))
        if proposal.get('share_id'):
            m.socketio.emit('note_changed', {'content': final_plain, 'updated_at': now.isoformat().replace('+00:00', 'Z')}, room=proposal.get('share_id'))

        # Notify contributor of acceptance
        contributor_id = proposal.get('editor_id')
        if contributor_id:
            try:
                m.send_push_notification_to_user(
                    str(contributor_id),
                    "Proposal Accepted!",
                    f"Your changes for note '{note.get('reference', 'Untitled')[:30]}' were accepted.",
                    url=url_for('sharing.view_shared_note', share_id=proposal.get('share_id'), _external=True) if proposal.get('share_id') else None,
                    tag=f'prop-dec-{version_id}'
                )
            except Exception: pass

        return jsonify({'success': True, 'status': 'accepted', 'content': final_plain, 'updated_at': now.isoformat().replace('+00:00', 'Z')})
    except Exception as e:
        current_app.logger.error(f"Failed to process proposal decision {version_id}: {e}", exc_info=True)
        return jsonify({'error': 'Internal server error while reviewing proposal'}), 500


# --- Note Discussion Routes (Login Required) ---


@bp.route('/share/note/<share_id>/comments', methods=['GET'])
@limits(calls=30, period=60)
def api_get_note_comments(share_id):
    """Fetch all comments for a shared note, organized into a recursive tree."""
    import main as m
    share = m.note_shares_conf.find_one({'share_id': share_id})
    if not share:
        return jsonify([]), 404

    if True:
        # SECURITY: mirror the access checks used by view_shared_note so expired,
        # deactivated, or access-code-gated shares don't enumerate comments.
        if share.get('expires_at'):
            expires_at = share['expires_at']
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
            if datetime.datetime.now(datetime.timezone.utc) > expires_at:
                return jsonify([]), 410
        if share.get('deactivated'):
            return jsonify([]), 410
        if share.get('access_code_hash') and not session.get(f'unlocked_{share_id}'):
            return jsonify({'error': 'Access code required'}), 401

    # Fetch all comments for this share
    all_comments = list(m.note_discussions_conf.find({
        'share_id': share_id
    }).sort('created_at', 1))  # Sort by time so replies come after parents

    # Build Map for easy lookup and nesting
    comment_map = {}
    roots = []
    
    for c in all_comments:
        c_id = str(c['_id'])
        c_deleted = c.get('deleted', False)
        if c_deleted:
            author_name = '[deleted]'
            author_id = ''
            content = '[deleted]'
        else:
            author_name = c.get('author_name', 'Unknown')
            author_id = str(c.get('author_id', ''))
            content = m.decrypt_note(c['content'], user_id=str(c.get('author_id'))) if c.get('encrypted', False) else c['content']

        comment_map[c_id] = {
            '_id': c_id,
            'author_name': author_name,
            'author_id': author_id,
            'content': content,
            'deleted': c_deleted,
            'created_at': (c['created_at'].replace(tzinfo=datetime.timezone.utc).isoformat() if c.get('created_at') and c['created_at'].tzinfo is None else c['created_at'].isoformat()) if c.get('created_at') else None,
            'replies': []
        }

    for c in all_comments:
        c_id = str(c['_id'])
        p_id = str(c.get('parent_id')) if c.get('parent_id') else None
        
        if p_id and p_id in comment_map:
            comment_map[p_id]['replies'].append(comment_map[c_id])
        else:
            roots.append(comment_map[c_id])

    # Reverse roots so newest top-level comments are first
    roots.reverse()
    
    return jsonify(roots)


@bp.route('/share/note/<share_id>/comments', methods=['POST'])
@login_required
@limits(calls=10, period=60)
def api_post_note_comment(share_id):
    """Post a new comment on a shared note (login required)."""
    import main as m
    share = m.note_shares_conf.find_one({'share_id': share_id})
    if not share:
        return jsonify({'error': 'Share not found'}), 404

    if True:
        # SECURITY: enforce the same expiry/deactivation/access-code gates as other
        # share endpoints so stale links can't be used to post comments.
        if share.get('expires_at'):
            expires_at = share['expires_at']
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
            if datetime.datetime.now(datetime.timezone.utc) > expires_at:
                return jsonify({'error': 'Link expired'}), 410
        if share.get('deactivated'):
            return jsonify({'error': 'Link unavailable'}), 410
        if share.get('access_code_hash') and not session.get(f'unlocked_{share_id}'):
            return jsonify({'error': 'Access code required'}), 401

    data = request.get_json() or {}
    content = data.get('content', '').strip()
    if not content or len(content) > 2000:
        return jsonify({'error': 'Comment must be 1-2000 characters'}), 400

    # Sanitize
    content = m.bleach.clean(content, tags=[], strip=True)

    comment = {
        'share_id': share_id,
        'note_id': share.get('note_id', share['_id']),
        'author_name': current_user.username if hasattr(current_user, 'username') else 'User',
        'author_id': ObjectId(current_user.id),
        'content': m.encrypt_note(content, user_id=str(current_user.id)),
        'encrypted': True,
        'parent_id': None,
        'created_at': datetime.datetime.now(datetime.timezone.utc)
    }
    result = m.note_discussions_conf.insert_one(comment)

    # Broadcast to all users watching this note
    m.socketio.emit('discussion_updated', {
        'share_id': share_id,
        'author_name': comment['author_name'],
        'type': 'comment'
    }, room=share_id)

    # Promote any pending anonymous unlock notification for this share to this user
    try:
        if share.get('owner_id') and str(share['owner_id']) != str(current_user.id):
            fresh_user = m.users_conf.find_one({'_id': ObjectId(current_user.id)}, {'username': 1})
            v_name = fresh_user.get('username') if fresh_user else current_user.username
            notif_id = session.get(f'notif_id_{share_id}')
            if notif_id:
                m.unlock_notifications_conf.update_one(
                    {'_id': ObjectId(notif_id), 'unlocked_by': None},
                    {'$set': {'unlocked_by': str(current_user.id), 'unlocked_by_name': v_name}}
                )
            else:
                m.unlock_notifications_conf.update_one(
                    {'share_id': share_id, 'unlocked_by': None},
                    {'$set': {'unlocked_by': str(current_user.id), 'unlocked_by_name': v_name}}
                )
    except Exception:
        pass

    return jsonify({
        'success': True,
        '_id': str(result.inserted_id),
        'author_name': comment['author_name'],
        'content': content,
        'created_at': comment['created_at'].isoformat().replace('+00:00', 'Z')
    })


@bp.route('/share/note/<share_id>/comments/<comment_id>/replies', methods=['POST'])
@login_required
@limits(calls=10, period=60)
def api_post_note_reply(share_id, comment_id):
    """Reply to a comment on a shared note (login required)."""
    import main as m
    share = m.note_shares_conf.find_one({'share_id': share_id})
    if not share:
        return jsonify({'error': 'Share not found'}), 404

    parent_id = m.safe_object_id(comment_id)
    if not parent_id:
        return jsonify({'error': 'Invalid comment ID'}), 400

    parent = m.note_discussions_conf.find_one({'_id': parent_id, 'share_id': share_id})
    if not parent:
        return jsonify({'error': 'Parent comment not found'}), 404

    data = request.get_json() or {}
    content = data.get('content', '').strip()
    if not content or len(content) > 2000:
        return jsonify({'error': 'Reply must be 1-2000 characters'}), 400

    content = m.bleach.clean(content, tags=[], strip=True)

    reply = {
        'share_id': share_id,
        'note_id': share.get('note_id', share['_id']),
        'author_name': current_user.username if hasattr(current_user, 'username') else 'User',
        'author_id': ObjectId(current_user.id),
        'content': m.encrypt_note(content, user_id=str(current_user.id)),
        'encrypted': True,
        'parent_id': parent_id,
        'created_at': datetime.datetime.now(datetime.timezone.utc)
    }
    result = m.note_discussions_conf.insert_one(reply)

    # Broadcast to all users watching this note
    m.socketio.emit('discussion_updated', {
        'share_id': share_id,
        'author_name': reply['author_name'],
        'type': 'reply'
    }, room=share_id)

    return jsonify({
        'success': True,
        '_id': str(result.inserted_id),
        'author_name': reply['author_name'],
        'content': content,
        'created_at': reply['created_at'].isoformat().replace('+00:00', 'Z')
    })


@bp.route('/share/note/<share_id>/comments/<comment_id>', methods=['DELETE'])
@login_required
def api_delete_note_comment(share_id, comment_id):
    """Delete a comment or reply on a shared note (login required)."""
    import main as m
    share = m.note_shares_conf.find_one({'share_id': share_id})
    if not share:
        return jsonify({'error': 'Share not found'}), 404

    target_id = m.safe_object_id(comment_id)
    if not target_id:
        return jsonify({'error': 'Invalid comment ID'}), 400

    comment = m.note_discussions_conf.find_one({'_id': target_id, 'share_id': share_id})
    if not comment:
        return jsonify({'error': 'Comment not found'}), 404

    # Allow delete if user is the comment author or the note owner
    can_delete = str(comment.get('author_id')) == current_user.id or str(share.get('owner_id', share.get('author_id'))) == current_user.id



    if not can_delete:
        return jsonify({'error': 'Unauthorized to delete this comment'}), 403

    # Check if this comment has replies
    has_replies = m.note_discussions_conf.count_documents({'parent_id': target_id}) > 0

    if has_replies:
        m.note_discussions_conf.update_one(
            {'_id': target_id},
            {'$set': {
                'author_name': '[deleted]',
                'content': m.encrypt_note('[deleted]', user_id=str(current_user.id)) if comment.get('encrypted') else '[deleted]',
                'deleted': True,
                'author_id': None
            }}
        )
    else:
        # Purge completely
        m.note_discussions_conf.delete_one({'_id': target_id})

    # Broadcast deletion
    m.socketio.emit('discussion_updated', {
        'share_id': share_id,
        'type': 'delete',
        'comment_id': comment_id
    }, room=share_id)

    return jsonify({'success': True})
