"""Tests for custom coded note themes:
- Note creation with custom coded theme (encrypted at rest)
- Share creation inheriting custom coded theme
- Share settings update & empty-code validation
- Sandboxed shared note iframe rendering & strict CSP on /theme_view
- Access code, expiration, and time capsule enforcement on /theme_view
"""

import datetime
from pathlib import Path
from bson.objectid import ObjectId
from unittest.mock import MagicMock

from blueprints.sharing import (
    MAX_CUSTOM_THEME_CHARS,
    build_sandboxed_theme_document,
    prepare_custom_theme_fields,
)


def test_build_sandboxed_theme_document_snippet_and_full_html():
    """Both raw snippets and full HTML documents receive safe note context."""
    snippet = '<div id="x">{{NOTE_CONTENT}}</div><script>console.log(1)</script>'
    doc = build_sandboxed_theme_document(
        snippet,
        {'content': '<script>alert(1)</script>', 'reference': 'Ref 1', 'tags': ['a']},
    )
    assert '<!DOCTYPE html>' in doc
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in doc
    assert 'window.ECHOWITHIN_NOTE =' in doc
    # Ensure </script> inside JSON is escaped so it cannot break out of script tag
    assert '<\\/script>' in doc

    full_html = '<!DOCTYPE html><html><head><title>Hi</title></head><body>Hello</body></html>'
    full_doc = build_sandboxed_theme_document(full_html, {'content': 'Note', 'reference': '', 'tags': []})
    assert full_doc.count('<html') == 1
    assert 'window.ECHOWITHIN_NOTE =' in full_doc


def test_prepare_custom_theme_fields_truncates_and_encrypts(monkeypatch):
    """Custom theme code is truncated to MAX_CUSTOM_THEME_CHARS and encrypted."""
    import main as m

    uid = '507f1f77bcf86cd799439011'
    oversized = 'a' * (MAX_CUSTOM_THEME_CHARS + 500)
    fields = prepare_custom_theme_fields(m, uid, oversized, 'invalid_mode')
    assert fields['surprise_theme'] == 'custom'
    assert fields['custom_theme_mode'] == 'immersive'
    decrypted = m.decrypt_note(fields['custom_theme_html'], user_id=uid)
    assert len(decrypted) == MAX_CUSTOM_THEME_CHARS


def test_create_note_with_custom_theme(auth_client, mock_user, monkeypatch):
    """Creating a personal note with custom_theme_enabled stores encrypted custom HTML."""
    import main as m

    inserted = {}
    mock_posts = MagicMock()
    mock_posts.count_documents.return_value = 0

    def fake_insert(doc):
        inserted.update(doc)
        res = MagicMock()
        res.inserted_id = ObjectId('507f1f77bcf86cd799439055')
        return res

    mock_posts.insert_one.side_effect = fake_insert
    monkeypatch.setattr(m, 'personal_posts_conf', mock_posts)
    monkeypatch.setattr(m, 'index_note_to_typesense', lambda *a, **kw: None)

    res = auth_client.post('/personal_post/create', data={
        'content': 'Happy Birthday Stella!',
        'custom_theme_enabled': 'true',
        'custom_theme_mode': 'card',
        'custom_theme_html': '<h1>happy birthday!</h1>',
    })
    assert res.status_code in (200, 302)
    assert inserted['surprise_theme'] == 'custom'
    assert inserted['custom_theme_mode'] == 'card'
    assert inserted['custom_theme_html'] != '<h1>happy birthday!</h1>'
    assert m.decrypt_note(inserted['custom_theme_html'], user_id=str(mock_user['_id'])) == '<h1>happy birthday!</h1>'


def test_create_share_inherits_note_custom_theme(auth_client, mock_user, monkeypatch):
    """Sharing a note that has a custom coded theme inherits it automatically."""
    import main as m

    note_id = ObjectId('507f1f77bcf86cd799439066')
    enc_html = m.encrypt_note('<div>Birthday</div>', user_id=str(mock_user['_id']))

    mock_posts = MagicMock()
    mock_posts.find_one.return_value = {
        '_id': note_id,
        'user_id': mock_user['_id'],
        'surprise_theme': 'custom',
        'custom_theme_html': enc_html,
        'custom_theme_mode': 'immersive',
    }
    monkeypatch.setattr(m, 'personal_posts_conf', mock_posts)

    inserted_share = {}
    mock_shares = MagicMock()
    mock_shares.count_documents.return_value = 0
    mock_shares.insert_one.side_effect = lambda doc: inserted_share.update(doc)
    monkeypatch.setattr(m, 'note_shares_conf', mock_shares)

    res = auth_client.post(f'/personal_post/share/{note_id}', data={
        'permissions': 'view',
        'expires_in': 'never',
    })
    assert res.status_code == 200
    assert inserted_share['surprise_theme'] == 'custom'
    assert inserted_share['custom_theme_html'] == enc_html


def test_update_share_settings_custom_theme_validation(auth_client, mock_user, monkeypatch):
    """Share settings rejects empty custom theme code and saves valid code encrypted."""
    import main as m

    share_doc = {
        '_id': ObjectId('507f1f77bcf86cd799439077'),
        'share_id': 'share_custom_1',
        'note_id': ObjectId('507f1f77bcf86cd799439066'),
        'owner_id': mock_user['_id'],
        'surprise_theme': 'none',
    }
    mock_shares = MagicMock()
    mock_shares.find_one.return_value = share_doc
    mock_shares.count_documents.return_value = 0
    monkeypatch.setattr(m, 'note_shares_conf', mock_shares)

    # Empty custom code -> 400
    bad = auth_client.post('/api/share/share_custom_1/settings', data={
        'surprise_theme': 'custom',
        'custom_theme_html': '   ',
    })
    assert bad.status_code == 400

    # Valid custom code -> saved encrypted
    ok = auth_client.post('/api/share/share_custom_1/settings', data={
        'surprise_theme': 'custom',
        'custom_theme_mode': 'immersive',
        'custom_theme_html': '<style>body{background:#23232e}</style><h1>Hi</h1>',
    })
    assert ok.status_code in (200, 302)
    update_call = mock_shares.update_one.call_args[0][1]['$set']
    assert update_call['surprise_theme'] == 'custom'
    assert m.decrypt_note(update_call['custom_theme_html'], user_id=str(mock_user['_id'])) == '<style>body{background:#23232e}</style><h1>Hi</h1>'


def test_shared_note_and_theme_view_sandbox_csp(client, monkeypatch):
    """Shared note embeds sandboxed iframe without allow-same-origin, and theme_view sets strict CSP."""
    import main as m

    owner_id = ObjectId('507f1f77bcf86cd799439088')
    note_id = ObjectId('507f1f77bcf86cd799439099')
    share_id = 'custom_share_abc'

    share_doc = {
        '_id': ObjectId('507f1f77bcf86cd7994390aa'),
        'share_id': share_id,
        'note_id': note_id,
        'owner_id': owner_id,
        'permissions': 'view',
        'surprise_theme': 'custom',
        'custom_theme_mode': 'immersive',
        'custom_theme_html': m.encrypt_note('<h1>happy birthday!</h1><p>{{NOTE_CONTENT}}</p>', user_id=str(owner_id)),
    }
    note_doc = {
        '_id': note_id,
        'user_id': owner_id,
        'content_owner_id': owner_id,
        'content': m.encrypt_note('Best wishes Stella', user_id=str(owner_id)),
        'encrypted': True,
        'created_at': datetime.datetime.now(datetime.timezone.utc),
    }

    mock_shares = MagicMock()
    mock_shares.find_one.return_value = share_doc
    monkeypatch.setattr(m, 'note_shares_conf', mock_shares)

    mock_posts = MagicMock()
    mock_posts.find_one.return_value = note_doc
    monkeypatch.setattr(m, 'personal_posts_conf', mock_posts)

    mock_notifs = MagicMock()
    monkeypatch.setattr(m, 'unlock_notifications_conf', mock_notifs)
    mock_attachments = MagicMock()
    mock_attachments.find.return_value.sort.return_value = []
    monkeypatch.setattr(m, 'note_attachments_conf', mock_attachments)
    monkeypatch.setattr(m, '_decrypt_note_record', lambda note, share=None: 'Best wishes Stella')

    # 1. Shared note page embeds sandboxed iframe without allow-same-origin
    page_res = client.get(f'/share/note/{share_id}')
    assert page_res.status_code == 200
    body = page_res.get_data(as_text=True)
    assert 'id="custom-theme-frame"' in body
    assert 'sandbox="allow-scripts allow-forms"' in body
    assert 'allow-same-origin' not in body

    # 2. theme_view serves the coded site with strict sandbox CSP
    theme_res = client.get(f'/share/note/{share_id}/theme_view')
    assert theme_res.status_code == 200
    csp = theme_res.headers.get('Content-Security-Policy', '')
    assert 'sandbox allow-scripts allow-forms;' in csp
    assert 'allow-same-origin' not in csp
    # frame-ancestors in the theme CSP supersedes X-Frame-Options; sending both
    # makes browsers warn the XFO header is ignored.
    assert theme_res.headers.get('X-Frame-Options') is None
    assert "frame-ancestors 'self'" in csp
    assert theme_res.headers.get('X-Content-Type-Options') == 'nosniff'
    theme_body = theme_res.get_data(as_text=True)
    assert '<h1>happy birthday!</h1>' in theme_body
    assert 'Best wishes Stella' in theme_body


def test_theme_view_access_controls(client, monkeypatch):
    """theme_view enforces access code, expiration, and time capsule lock."""
    import main as m

    owner_id = ObjectId('507f1f77bcf86cd799439088')
    note_id = ObjectId('507f1f77bcf86cd799439099')
    share_id = 'locked_custom_share'

    # Expired share -> 410
    mock_shares = MagicMock()
    mock_shares.find_one.return_value = {
        'share_id': share_id,
        'note_id': note_id,
        'owner_id': owner_id,
        'expires_at': datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1),
    }
    monkeypatch.setattr(m, 'note_shares_conf', mock_shares)
    assert client.get(f'/share/note/{share_id}/theme_view').status_code == 410

    # Access code required -> 403
    mock_shares.find_one.return_value = {
        'share_id': share_id,
        'note_id': note_id,
        'owner_id': owner_id,
        'access_code_hash': 'hashed_secret',
    }
    assert client.get(f'/share/note/{share_id}/theme_view').status_code == 403

    # Time capsule locked -> 403
    mock_shares.find_one.return_value = {
        'share_id': share_id,
        'note_id': note_id,
        'owner_id': owner_id,
        'unlock_date': datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=2),
    }
    assert client.get(f'/share/note/{share_id}/theme_view').status_code == 403


def test_auto_note_injection_and_media_in_custom_theme(client, monkeypatch):
    """Auto-note injects note text only when code omits ECHOWITHIN_NOTE/NOTE_CONTENT, and media is wired."""
    import main as m

    # 1. Code without note binding + auto_note=True -> injects #echowithin-auto-note
    doc_auto = build_sandboxed_theme_document(
        '<!DOCTYPE html><html><head></head><body><h1>Party</h1></body></html>',
        {'content': 'See you at 7pm', 'reference': 'Invite', 'tags': []},
        auto_note=True,
    )
    assert 'id="echowithin-auto-note"' in doc_auto
    assert 'See you at 7pm' in doc_auto

    # 2. Code WITH ECHOWITHIN_NOTE + auto_note=True -> does NOT duplicate
    doc_bound = build_sandboxed_theme_document(
        '<script>console.log(window.ECHOWITHIN_NOTE.content)</script>',
        {'content': 'See you at 7pm', 'reference': '', 'tags': []},
        auto_note=True,
    )
    assert 'id="echowithin-auto-note"' not in doc_bound

    # 3. Shared note + theme_view with attached photo & audio
    owner_id = ObjectId('507f1f77bcf86cd799439088')
    note_id = ObjectId('507f1f77bcf86cd799439099')
    share_id = 'custom_media_share'

    share_doc = {
        '_id': ObjectId('507f1f77bcf86cd7994390ab'),
        'share_id': share_id,
        'note_id': note_id,
        'owner_id': owner_id,
        'permissions': 'view',
        'surprise_theme': 'custom',
        'custom_theme_mode': 'immersive',
        'custom_theme_auto_note': True,
        'custom_theme_html': m.encrypt_note('<h1>Birthday</h1>', user_id=str(owner_id)),
        'valentine_photo': m.encrypt_note('/media/serve/photo1', user_id=str(owner_id)),
        'valentine_audio': m.encrypt_note('/media/serve/audio1', user_id=str(owner_id)),
    }
    note_doc = {
        '_id': note_id,
        'user_id': owner_id,
        'content_owner_id': owner_id,
        'content': m.encrypt_note('Happy birthday!', user_id=str(owner_id)),
        'encrypted': True,
        'created_at': datetime.datetime.now(datetime.timezone.utc),
    }

    mock_shares = MagicMock()
    mock_shares.find_one.return_value = share_doc
    monkeypatch.setattr(m, 'note_shares_conf', mock_shares)

    mock_posts = MagicMock()
    mock_posts.find_one.return_value = note_doc
    monkeypatch.setattr(m, 'personal_posts_conf', mock_posts)
    monkeypatch.setattr(m, 'unlock_notifications_conf', MagicMock())
    mock_attachments = MagicMock()
    mock_attachments.find.return_value.sort.return_value = []
    monkeypatch.setattr(m, 'note_attachments_conf', mock_attachments)
    monkeypatch.setattr(m, '_decrypt_note_record', lambda note, share=None: 'Happy birthday!')

    page_res = client.get(f'/share/note/{share_id}')
    assert page_res.status_code == 200
    page_body = page_res.get_data(as_text=True)
    assert 'id="ct-music-btn"' in page_body
    assert 'ctAutoplayPending' in page_body
    assert "document.addEventListener('pointerdown', ctUnlockAutoplay" in page_body
    assert '/media/serve/photo1' in page_body
    # Immersive coded themes open full screen by default
    assert "if (shell.getAttribute('data-mode') === 'immersive')" in page_body
    assert 'setFullscreen(true);' in page_body

    theme_res = client.get(f'/share/note/{share_id}/theme_view')
    assert theme_res.status_code == 200
    csp = theme_res.headers.get('Content-Security-Policy', '')
    assert "img-src 'self'" in csp
    assert "media-src 'self'" in csp
    theme_body = theme_res.get_data(as_text=True)
    assert 'id="echowithin-auto-note"' in theme_body
    assert '/media/serve/photo1' in theme_body
    assert '/media/serve/audio1' in theme_body


def test_old_saved_birthday_copies_are_served_unmodified():
    """The serve-time legacy enhancer was removed (owners recreate notes with
    the fixed template), so old saved copies are served exactly as stored."""
    legacy = (
        '<!DOCTYPE html><html><head><style>'
        'h1 { font-weight: 300; font-style: italic; }'
        '.recipient { font-style: italic; color: #b8b8c7; }'
        '.balloon { animation: floatUp linear infinite; }'
        '.flame { animation: flicker 1.4s infinite alternate; }'
        '</style></head><body>'
        '<main><section id="page-home" class="page active">'
        '<div class="cake-wrap"><div class="candle"><div class="flame"></div></div>'
        '<div class="frosting"></div></div>'
        '<h1>happy birthday!</h1><p class="recipient">Lydia</p>'
        '</section></main>'
        "<script>var balloonColors = ['#d8bf5a'];"
        "balloonColors.forEach(function (c) { var b = document.createElement('div');"
        " b.className = 'balloon'; document.body.appendChild(b); });</script>"
        '</body></html>'
    )
    doc = build_sandboxed_theme_document(
        legacy, {'content': 'Happy birthday Lydia', 'reference': '', 'tags': []}
    )
    assert 'font-style: italic' in doc
    assert 'ewRestartAmbient' not in doc
    assert 'make-wish-btn' not in doc
    assert 'echowithin:birthday-wish' not in doc


def test_updated_birthday_template_served_without_injection():
    """Custom themes are served as stored; nothing is injected at serve time."""
    updated = (
        '<style>.recipient { font-style: normal; }</style>'
        '<h1>happy birthday!</h1><p class="recipient">Stella</p>'
        '<button type="button" id="make-wish-btn">Make a wish</button>'
        '<div class="balloon-float"></div>'
    )
    doc = build_sandboxed_theme_document(
        updated, {'content': 'Hi', 'reference': '', 'tags': []}
    )
    assert 'ewRestartAmbient' not in doc
    assert doc.count('make-wish-btn') == 1


def test_birthday_starter_template_is_static_and_not_italic():
    """The shipped birthday template renders balloons in markup (not JS-created),
    keeps the recipient name upright, and ships the wish interaction."""
    src = (Path(__file__).parent.parent / 'static' / 'custom_theme_editor.js').read_text(encoding='utf-8')
    assert 'font-style: italic' not in src
    assert 'balloonColors' not in src
    assert 'class="balloon-float"' in src
    assert 'id="make-wish-btn"' in src
    assert 'id="wish-form"' in src
    assert 'id="wish-input"' in src
    assert 'echowithin:birthday-wish' in src
    assert 'Your wish is received. Thanks for your response.' in src
    assert 'Noted with Love' not in src
    assert 'May your year be filled with good health, close family and friends, and small moments that turn into your favorite memories.' not in src
    assert 'scheduleRestart' in src
    assert 'prefers-reduced-motion' in src


def test_shared_note_voice_recording_null_guards():
    """cancel/send voice recording must not dereference missing recording UI
    elements (they are absent for viewers and on coded-theme pages)."""
    html = (Path(__file__).parent.parent / 'templates' / 'shared_note.html').read_text(encoding='utf-8')
    assert "document.getElementById('shared-voice-recording-ui').style" not in html
    assert "document.getElementById('shared-voice-timer').textContent" not in html
    assert "if (voiceUi) voiceUi.style.display = 'none';" in html


def _mock_wish_collections(monkeypatch, share_doc, inserted):
    import main as m

    mock_shares = MagicMock()
    mock_shares.find_one.return_value = share_doc
    monkeypatch.setattr(m, 'note_shares_conf', mock_shares)

    mock_wishes = MagicMock()

    def fake_insert(doc):
        inserted.update(doc)
        return MagicMock(inserted_id=ObjectId('507f1f77bcf86cd7994390bb'))

    mock_wishes.insert_one.side_effect = fake_insert
    monkeypatch.setattr(m, 'note_wishes_conf', mock_wishes)
    return mock_wishes


def test_wish_submit_anonymous_encrypts(client, mock_user, monkeypatch):
    """A recipient without an account can submit a wish (relayed by the parent
    page); it is stored encrypted under the owner's key."""
    import main as m

    owner_id = mock_user['_id']
    share_id = 'wish_share_1'
    inserted = {}
    share_doc = {
        '_id': ObjectId('507f1f77bcf86cd7994390cc'),
        'share_id': share_id,
        'note_id': ObjectId('507f1f77bcf86cd7994390dd'),
        'owner_id': owner_id,
        'surprise_theme': 'custom',
    }
    _mock_wish_collections(monkeypatch, share_doc, inserted)

    res = client.post(f'/share/note/{share_id}/wish', json={'wish': 'A red bicycle', 'wish_for': 'Lydia'})
    assert res.status_code == 200
    assert res.get_json()['success'] is True
    assert inserted['wish'] != 'A red bicycle'
    assert m.decrypt_note(inserted['wish'], user_id=str(owner_id)) == 'A red bicycle'
    assert m.decrypt_note(inserted['wish_for'], user_id=str(owner_id)) == 'Lydia'


def test_wish_owner_readback(auth_client, mock_user, monkeypatch):
    """Only the owner can list wishes, decrypted, with Z timestamps."""
    import main as m

    owner_id = mock_user['_id']
    share_id = 'wish_share_1'
    inserted = {}
    share_doc = {
        '_id': ObjectId('507f1f77bcf86cd7994390cc'),
        'share_id': share_id,
        'note_id': ObjectId('507f1f77bcf86cd7994390dd'),
        'owner_id': owner_id,
        'surprise_theme': 'custom',
    }
    mock_wishes = _mock_wish_collections(monkeypatch, share_doc, inserted)
    mock_wishes.find.return_value.sort.return_value.limit.return_value = [{
        'wish': m.encrypt_note('A red bicycle', user_id=str(owner_id)),
        'wish_for': m.encrypt_note('Lydia', user_id=str(owner_id)),
        'created_at': datetime.datetime.now(datetime.timezone.utc),
    }]

    res = auth_client.get(f'/share/note/{share_id}/wishes')
    assert res.status_code == 200
    data = res.get_json()
    assert data[0]['wish'] == 'A red bicycle'
    assert data[0]['wish_for'] == 'Lydia'
    assert data[0]['created_at'].endswith('Z')


def test_wish_readback_non_owner_forbidden(admin_client, monkeypatch):
    """An authenticated non-owner cannot list another share's wishes."""
    inserted = {}
    share_doc = {
        '_id': ObjectId('507f1f77bcf86cd7994390cc'),
        'share_id': 'wish_share_1',
        'note_id': ObjectId('507f1f77bcf86cd7994390dd'),
        'owner_id': ObjectId('507f1f77bcf86cd799439011'),
        'surprise_theme': 'custom',
    }
    _mock_wish_collections(monkeypatch, share_doc, inserted)

    res = admin_client.get('/share/note/wish_share_1/wishes')
    assert res.status_code == 403


def test_wish_submit_gates(client, monkeypatch):
    """Expired/access-code shares and empty wishes are rejected with error keys."""
    inserted = {}
    base_share = {
        '_id': ObjectId('507f1f77bcf86cd7994390cc'),
        'share_id': 'wish_share_gates',
        'note_id': ObjectId('507f1f77bcf86cd7994390dd'),
        'owner_id': ObjectId('507f1f77bcf86cd799439011'),
        'surprise_theme': 'custom',
    }
    mock_wishes = _mock_wish_collections(monkeypatch, dict(base_share), inserted)

    import main as m
    mock_shares = m.note_shares_conf

    mock_shares.find_one.return_value = {
        **base_share,
        'expires_at': datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1),
    }
    res = client.post('/share/note/wish_share_gates/wish', json={'wish': 'A kite'})
    assert res.status_code == 410
    assert res.get_json()['error_key'] == 'expired'

    mock_shares.find_one.return_value = {**base_share, 'access_code_hash': 'hashed_secret'}
    res = client.post('/share/note/wish_share_gates/wish', json={'wish': 'A kite'})
    assert res.status_code == 401
    assert res.get_json()['error_key'] == 'access_code'

    mock_shares.find_one.return_value = dict(base_share)
    res = client.post('/share/note/wish_share_gates/wish', json={'wish': '   '})
    assert res.status_code == 400
    assert res.get_json()['error_key'] == 'empty'
    assert 'wish' not in inserted


def test_shared_note_parent_relays_wishes_and_owner_panel():
    """The parent page relays sandboxed-theme wishes to the API, acknowledges
    the iframe, and renders the owner-only wishes list via textContent."""
    html = (Path(__file__).parent.parent / 'templates' / 'shared_note.html').read_text(encoding='utf-8')
    assert 'echowithin:birthday-wish' in html
    assert 'echowithin:birthday-wish-ack' in html
    assert '/wish`' in html
    assert 'id="note-wishes-list"' in html
    assert 'note_wish_received' in html
    assert 'text.textContent = w.wish' in html
    assert 'Your wish is received' not in html


def test_share_settings_shows_attached_media_previews(auth_client, mock_user, monkeypatch):
    """Reopening Share Settings shows the saved photo, music player, and
    document link so the owner can confirm attachments were saved."""
    import main as m

    owner_id = mock_user['_id']
    share_doc = {
        '_id': ObjectId('507f1f77bcf86cd7994390ee'),
        'share_id': 'settings_media',
        'owner_id': owner_id,
        'permissions': 'view',
        'surprise_theme': 'custom',
        'created_at': datetime.datetime.now(datetime.timezone.utc),
        'valentine_photo': m.encrypt_note('/media/serve/photo1', user_id=str(owner_id)),
        'valentine_audio': m.encrypt_note('/media/serve/audio1', user_id=str(owner_id)),
        'valentine_document': m.encrypt_note('/media/serve/doc1', user_id=str(owner_id)),
        'valentine_document_filename': 'letter.pdf',
    }
    mock_shares = MagicMock()
    mock_shares.find_one.return_value = share_doc
    monkeypatch.setattr(m, 'note_shares_conf', mock_shares)
    mock_users = MagicMock()
    mock_users.find_one.return_value = {'account_tier': 'premium'}
    monkeypatch.setattr(m, 'users_conf', mock_users)
    monkeypatch.setattr(m, 'is_premium', lambda doc: True)

    res = auth_client.get('/share/settings/settings_media')
    assert res.status_code == 200
    body = res.get_data(as_text=True)
    assert 'class="media-thumb"' in body
    assert '/media/serve/photo1' in body
    assert '<audio controls' in body
    assert '/media/serve/audio1' in body
    assert 'letter.pdf' in body
    assert '/media/serve/doc1' in body
    assert 'id="surprise-attachments"' in body


def test_share_settings_invalid_photo_type_is_reported(auth_client, mock_user, monkeypatch):
    """An unsupported photo type fails loudly instead of silently not attaching."""
    from io import BytesIO
    import main as m

    owner_id = mock_user['_id']
    share_doc = {
        '_id': ObjectId('507f1f77bcf86cd7994390ee'),
        'share_id': 'settings_media',
        'owner_id': owner_id,
        'permissions': 'view',
        'surprise_theme': 'custom',
        'created_at': datetime.datetime.now(datetime.timezone.utc),
    }
    captured = {}
    mock_shares = MagicMock()
    mock_shares.find_one.return_value = share_doc

    def fake_update(query, update):
        captured.update(update)

    mock_shares.update_one.side_effect = fake_update
    monkeypatch.setattr(m, 'note_shares_conf', mock_shares)
    mock_users = MagicMock()
    mock_users.find_one.return_value = {'account_tier': 'premium'}
    monkeypatch.setattr(m, 'users_conf', mock_users)
    monkeypatch.setattr(m, 'is_premium', lambda doc: True)

    res = auth_client.post('/api/share/settings_media/settings', data={
        'surprise_theme': 'custom',
        'custom_theme_mode': 'immersive',
        'custom_theme_html': '<h1>Hi</h1>',
        'valentine_photo': (BytesIO(b'fake'), 'pic.webp'),
    }, content_type='multipart/form-data', follow_redirects=True)
    assert res.status_code == 200
    body = res.get_data(as_text=True)
    assert "wasn&#39;t attached. Use a PNG, JPG, JPEG, or GIF file." in body
    assert 'Settings saved without the failed attachments.' in body
    assert 'valentine_photo' not in captured.get('$set', {})
