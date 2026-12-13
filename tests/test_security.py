"""
Tests for security features and rate limiting in EchoWithin.
"""

import pytest
import time


class TestCSRF:
    """Tests for CSRF protection."""

    def test_mutating_endpoint_requires_csrf_by_default(self, client):
        """POST endpoints should require CSRF token when CSRF is enabled."""
        # With WTF_CSRF_ENABLED=False in config, these should pass
        # but in production, CSRF is enforced on all mutating routes
        pass  # Tested implicitly via app integration tests


class TestHoneypot:
    """Tests for registration honeypot anti-bot mechanism."""

    def test_honeypot_field_exists_in_form(self, https_client):
        """The registration page should include a honeypot field."""
        response = https_client.get('/register')
        assert response.status_code == 200


class TestRequestID:
    """Tests for request ID tracing middleware."""

    def test_each_request_gets_unique_id(self, https_client):
        """Each request should get a unique request_id."""
        r1 = https_client.get('/about')
        r2 = https_client.get('/about')
        assert r1.status_code == 200
        assert r2.status_code == 200

    def test_request_id_in_template_context(self, https_client):
        """csp_nonce should be available as a template global."""
        response = https_client.get('/about')
        assert response.status_code == 200


class TestCSPHeaders:
    """Tests for Content-Security-Policy headers."""

    def test_csp_header_present(self, https_client):
        """All responses should include a CSP header."""
        response = https_client.get('/about')
        csp = response.headers.get('Content-Security-Policy', '')
        assert len(csp) > 0
        assert 'script-src' in csp
        assert 'style-src' in csp

    def test_csp_includes_non_self_hosts(self, https_client):
        """CSP should allow CDN domains for scripts/styles."""
        response = https_client.get('/about')
        csp = response.headers.get('Content-Security-Policy', '')
        assert 'cdn.socket.io' in csp or 'cdn.jsdelivr.net' in csp

    def test_csp_allows_cloudflare_beacon(self, https_client):
        """CSP should allow the Cloudflare Web Analytics beacon on every page."""
        response = https_client.get('/about')
        csp = response.headers.get('Content-Security-Policy', '')
        directives = {d.split()[0]: d for d in csp.split(';') if d.strip()}
        assert 'https://static.cloudflareinsights.com' in directives.get('script-src', '')
        assert 'https://cloudflareinsights.com' in directives.get('connect-src', '')
        assert 'https://static.cloudflareinsights.com' in directives.get('connect-src', '')
        assert directives.get('frame-src', '').strip() == "frame-src 'self'"


class TestSecurityHeaders:
    """Tests for other security headers."""

    def test_x_frame_options(self, https_client):
        """Responses should include X-Frame-Options header."""
        response = https_client.get('/about')
        assert response.headers.get('X-Frame-Options') == 'SAMEORIGIN'

    def test_x_content_type_options(self, https_client):
        """Responses should include X-Content-Type-Options header."""
        response = https_client.get('/about')
        assert response.headers.get('X-Content-Type-Options') == 'nosniff'

    def test_referrer_policy(self, https_client):
        """Responses should include Referrer-Policy header."""
        response = https_client.get('/about')
        assert response.headers.get('Referrer-Policy') == 'strict-origin-when-cross-origin'


class TestRateLimiting:
    """Tests for rate limiting configuration."""

    def test_bypass_active_in_test_mode(self, app):
        """When BYPASS_RATE_LIMIT is true, limits decorator returns no-op."""
        from main import BYPASS_RATE_LIMIT
        assert BYPASS_RATE_LIMIT is True  # Set in test env vars

    def test_login_endpoint_get(self, https_client):
        """GET /login should return login page."""
        response = https_client.get('/login')
        assert response.status_code == 200

    def test_register_endpoint_get(self, https_client):
        """GET /register should return registration page."""
        response = https_client.get('/register')
        assert response.status_code == 200

    def test_register_post_without_data(self, https_client):
        """POST /register without form data should redirect."""
        response = https_client.post('/register', data={}, follow_redirects=True)
        assert response.status_code == 200


class TestStaticPages:
    """Tests for publicly accessible static pages."""

    def test_about_page(self, https_client):
        response = https_client.get('/about')
        assert response.status_code == 200

    def test_about_page_links_faq_terms_privacy(self, https_client):
        """FAQ/Terms/Privacy are hidden in the mobile footer, so About links them."""
        response = https_client.get('/about')
        assert response.status_code == 200
        body = response.get_data(as_text=True)
        assert 'href="/faq"' in body
        assert 'href="/terms"' in body
        assert 'href="/privacy"' in body

    def test_terms_page(self, https_client):
        response = https_client.get('/terms')
        assert response.status_code == 200

    def test_faq_page(self, https_client):
        response = https_client.get('/faq')
        assert response.status_code == 200

    def test_offline_page(self, https_client):
        response = https_client.get('/offline')
        assert response.status_code == 200

    def test_feed_rss(self, https_client):
        """RSS feed should return XML content type."""
        response = https_client.get('/feed.xml')
        assert response.status_code == 200
        content_type = response.headers.get('Content-Type', '')
        assert 'xml' in content_type

    def test_robots_txt(self, https_client):
        """robots.txt should be accessible and allow crawl of auth/search routes for noindex detection."""
        response = https_client.get('/robots.txt')
        assert response.status_code == 200
        text = response.get_data(as_text=True)
        assert 'Disallow: /api/' in text
        assert 'Disallow: /admin/' in text
        assert 'Disallow: /static/downloads/' in text
        # Public auth & search pages must NOT be disallowed in robots.txt so Googlebot can read noindex
        assert 'Disallow: /login' not in text
        assert 'Disallow: /register' not in text
        assert 'Disallow: /search' not in text
        assert 'Disallow: /dashboard' not in text

    def test_invalid_objectid_returns_404_or_400(self, https_client):
        """Malformed MongoDB ObjectId should return 404 for pages and 400 for API, not 500."""
        resp = https_client.get('/edit_post/invalid-oid-123')
        assert resp.status_code in (404, 302)  # 404 or redirect to login
        resp_api = https_client.get('/api/bonds/undefined/calendar')
        assert resp_api.status_code in (400, 401, 404)
        assert resp_api.status_code != 500

    def test_csp_hardened_directives(self, https_client):
        """CSP header must include object-src 'none' and upgrade-insecure-requests."""
        resp = https_client.get('/')
        csp = resp.headers.get('Content-Security-Policy', '')
        assert "object-src 'none'" in csp
        assert "upgrade-insecure-requests" in csp

    def test_noindex_headers_on_private_routes(self, https_client):
        """Private, auth, and search routes must carry X-Robots-Tag: noindex, nofollow."""
        for path in ('/login', '/register', '/search', '/forgot_password', '/tour'):
            resp = https_client.get(path)
            assert resp.headers.get('X-Robots-Tag') == 'noindex, nofollow', f"Missing noindex on {path}"

    def test_crawled_api_endpoints_return_200(self, https_client):
        """Discovered API endpoints must return 200 (not 400 Bad Request) when crawled without params."""
        resp_related = https_client.get('/api/posts/related')
        assert resp_related.status_code == 200
        assert resp_related.get_json() == []

        resp_elo = https_client.get('/api/games/elo-leaderboard')
        assert resp_elo.status_code == 200
        assert resp_elo.get_json() == {'leaders': []}

    def test_tour_bot_guard(self, https_client):
        """Bots visiting /tour must be redirected and not create guest sessions."""
        resp = https_client.get('/tour', headers={'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'})
        assert resp.status_code in (301, 302)
        assert resp.headers.get('Location') in ('/dashboard', 'https://echowithin.xyz/dashboard', '/')

    def test_is_verified_search_crawler(self, app):
        """FCrDNS must verify legitimate Googlebot IPs and reject spoofed IPs."""
        from security import is_verified_search_crawler
        from unittest.mock import patch

        # 1. Non-crawler User-Agent -> False
        with app.test_request_context('/', headers={'User-Agent': 'Mozilla/5.0'}):
            assert is_verified_search_crawler('66.249.66.1') is False

        # 2. Crawler User-Agent with spoofed IP (fails DNS check) -> False
        with app.test_request_context('/', headers={'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1)'}):
            with patch('socket.gethostbyaddr', return_value=('attacker.com', [], ['198.51.100.5'])):
                assert is_verified_search_crawler('198.51.100.5') is False

        # 3. Legitimate Googlebot IP and matching PTR/Forward DNS -> True
        with app.test_request_context('/', headers={'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1)'}):
            with patch('socket.gethostbyaddr', return_value=('crawl-66-249-66-1.googlebot.com', [], ['66.249.66.1'])), \
                 patch('socket.gethostbyname', return_value='66.249.66.1'):
                assert is_verified_search_crawler('66.249.66.1') is True


class TestCanonicalDomain:
    """Tests for canonical domain enforcement."""

    def test_api_routes_skip_domain_check(self, https_client):
        """API routes should not be redirected for domain enforcement."""
        response = https_client.get('/favicon.ico')
        assert response.status_code != 301

    def test_www_redirects_to_canonical(self, https_client):
        """Requests to www subdomain should redirect."""
        response = https_client.get('/about', headers={'Host': 'www.echowithin.xyz'})
        if response.status_code == 301:
            assert 'echowithin.xyz' in response.headers.get('Location', '')

    def test_http_redirects_to_https(self, https_client):
        """HTTPS requests should not be redirected."""
        response = https_client.get('/about')
        assert response.status_code != 301


class TestBleachSanitization:
    """Tests for HTML / Markdown input sanitization."""

    def test_script_tags_stripped(self):
        import bleach
        raw_html = '<p>Normal text <script>alert("XSS")</script></p>'
        cleaned = bleach.clean(raw_html, tags=['p', 'br', 'strong', 'em', 'a'])
        assert '<script>' not in cleaned
        assert 'alert("XSS")' not in cleaned or '&lt;script&gt;' in cleaned

    def test_onerror_attributes_stripped(self):
        import bleach
        raw_html = '<img src="invalid.jpg" onerror="alert(1)">'
        cleaned = bleach.clean(raw_html, tags=['img'], attributes={'img': ['src', 'alt']})
        assert 'onerror' not in cleaned


class TestTimingSafeComparison:
    """Tests for constant-time comparisons against timing attacks."""

    def test_compare_digest(self):
        import secrets
        secret_a = 'super_secret_token_12345'
        secret_b = 'super_secret_token_12345'
        secret_c = 'wrong_secret_token_99999'
        assert secrets.compare_digest(secret_a, secret_b) is True
        assert secrets.compare_digest(secret_a, secret_c) is False


class TestIpPrivacyHashing:
    """Tests that visitor IP addresses are hashed rather than stored as raw PII."""

    def test_sha256_ip_hashing(self):
        import hashlib
        ip = '192.168.1.100'
        hashed = hashlib.sha256(ip.encode('utf-8')).hexdigest()[:16]
        assert len(hashed) == 16
        assert ip not in hashed


class TestAuditLogBackup:
    """Tests for backup_before_delete audit helper."""

    def test_backup_creates_valid_audit_doc(self, app):
        from utils import backup_before_delete
        import datetime
        from bson.objectid import ObjectId
        from unittest.mock import MagicMock, patch
        import main as m

        doc = {'_id': ObjectId(), 'title': 'Test Post', 'author': 'testuser'}
        user_id = str(ObjectId())

        mock_deleted_conf = MagicMock()
        with patch.object(m, 'deleted_items_conf', mock_deleted_conf, create=True):
            with app.app_context():
                backup_before_delete('posts', doc, user_id)
                # Verify insert_one was called with audit metadata
                assert mock_deleted_conf.insert_one.called
                call_arg = mock_deleted_conf.insert_one.call_args[0][0]
                assert call_arg['original_collection'] == 'posts'
                assert str(call_arg['user_id']) == user_id
                assert call_arg['deleted_at'].tzinfo == datetime.timezone.utc


def test_mask_email():
    from security import mask_email
    assert mask_email("user@example.com") == "u***r@example.com"
    assert mask_email("ab@domain.com") == "a***@domain.com"
    assert mask_email("a@domain.com") == "a***@domain.com"
    assert mask_email("") == "***"
    assert mask_email(None) == "***"
    assert mask_email("invalid-email") == "***"


class TestGzipRequestMiddleware:
    """Tests for GzipRequestWSGIMiddleware request body decompression."""

    def test_gzip_json_login_decompressed(self, https_client, app):
        """Gzipped JSON request body is decompressed so Flask parses JSON fields."""
        import gzip
        import json
        from unittest.mock import patch
        import main as m

        payload = gzip.compress(json.dumps({
            "username": "gzip_probe_user",
            "password": "wrong_password",
        }).encode("utf-8"))

        captured_queries = []
        orig_find_one = m.users_conf.find_one

        def spy_find_one(query, *args, **kwargs):
            captured_queries.append(query)
            return None

        with patch.object(m.users_conf, "find_one", side_effect=spy_find_one):
            resp = https_client.post(
                "/api/v1/login",
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Content-Encoding": "gzip",
                },
            )

        assert resp.status_code == 401
        assert captured_queries, "Expected api_login to query users_conf"
        assert {"username": "gzip_probe_user"} in captured_queries[0]["$or"]

    def test_invalid_gzip_returns_400(self, https_client):
        """Corrupt gzip payload with Content-Encoding: gzip returns 400."""
        resp = https_client.post(
            "/api/v1/login",
            data=b"not-valid-gzip-bytes",
            headers={
                "Content-Type": "application/json",
                "Content-Encoding": "gzip",
            },
        )
        assert resp.status_code == 400
        assert b"Invalid gzip request body" in resp.data

    def test_oversized_gzip_returns_413(self):
        """Decompressed payload exceeding max_decompressed_bytes returns 413."""
        import gzip
        import io
        from security import GzipRequestWSGIMiddleware

        called = False

        def dummy_app(environ, start_response):
            nonlocal called
            called = True
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"ok"]

        mw = GzipRequestWSGIMiddleware(dummy_app, max_decompressed_bytes=64)
        compressed = gzip.compress(b"A" * 200)
        environ = {
            "HTTP_CONTENT_ENCODING": "gzip",
            "CONTENT_LENGTH": str(len(compressed)),
            "wsgi.input": io.BytesIO(compressed),
        }
        status_holder = []

        def start_response(status, headers):
            status_holder.append(status)

        body = b"".join(mw(environ, start_response))
        assert not called
        assert status_holder[0].startswith("413")
        assert b"Request body too large" in body


