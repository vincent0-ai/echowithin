import os


def test_logged_in_navigation_desktop_mobile_and_avatar(auth_client):
    resp = auth_client.get('/about')
    assert resp.status_code == 200
    html = resp.data.decode('utf-8')

    # Desktop nav: Home, Messages, Notes, Bonds, Games, Blog
    for label in ('Home', 'Messages', 'Notes', 'Bonds', 'Games', 'Blog'):
        assert label in html

    # Mobile bottom bar + More (Games, Blog)
    assert 'id="mobile-bottom-nav"' in html
    assert 'id="mobile-more-btn"' in html
    assert 'id="mobile-more-menu"' in html

    # Avatar menu: Profile, About, Settings, Logout
    assert 'id="nav-avatar-menu"' in html
    for item in ('Profile', 'About', 'Settings', 'Logout'):
        assert item in html

    # Forms and standalone Circles/Vault should not be in top nav
    assert 'href="/forms"' not in html


def test_logged_out_navigation_and_about_in_footer(client):
    resp = client.get('/about')
    assert resp.status_code == 200
    html = resp.data.decode('utf-8')
    assert 'id="mobile-bottom-nav"' not in html
    assert 'id="nav-avatar-menu"' not in html
    assert 'About' in html
    assert 'Login' in html


def test_forms_removed_returns_410_friendly_page(auth_client, client):
    for path in ('/forms', '/forms/create', '/f/some-id'):
        r = client.get(path)
        assert r.status_code == 410
        assert b'Feature removed' in r.data

    api_r = auth_client.post('/api/forms/create', json={})
    assert api_r.status_code == 410


def test_old_urls_redirect_to_new_locations(auth_client):
    r_circles = auth_client.get('/circles')
    assert r_circles.status_code == 302
    assert '/messages?tab=circles' in r_circles.headers['Location']

    r_comm = auth_client.get('/communities')
    assert r_comm.status_code == 301
    assert '/messages?tab=circles' in r_comm.headers['Location']

    r_vault = auth_client.get('/vault')
    assert r_vault.status_code == 302
    assert '/personal_space?tab=vault' in r_vault.headers['Location']


def test_service_worker_cache_bumped():
    sw_path = os.path.join(os.path.dirname(__file__), '..', 'static', 'service-worker.js')
    with open(sw_path, 'r', encoding='utf-8') as f:
        content = f.read()
    assert "echowithin-v38" in content
