"""
Tests for data-protection consent surfaces: privacy notice, cookie/marketing
consent, age assurance, and parental consent gating.
"""

import datetime
from unittest import mock

import pytest


class TestPrivacyNotice:
    def test_privacy_page_renders(self, client):
        res = client.get('/privacy')
        assert res.status_code == 200
        body = res.get_data(as_text=True)
        assert 'Privacy Notice' in body or 'Privacy' in body

    def test_privacy_page_has_contact_email(self, client):
        res = client.get('/privacy')
        body = res.get_data(as_text=True)
        assert 'echowithin@echowithin.xyz' in body

    def test_footer_links_privacy(self, client):
        res = client.get('/')
        body = res.get_data(as_text=True)
        assert url_for_privacy(body)

    def test_cookie_banner_present(self, client):
        res = client.get('/')
        body = res.get_data(as_text=True)
        assert 'cookie-consent-banner' in body

    def test_register_form_has_age_attestation(self, client):
        res = client.get('/register')
        body = res.get_data(as_text=True)
        assert 'date_of_birth' not in body
        assert 'minor-consent-section' not in body
        assert 'guardian_email' not in body
        assert '18 or older' in body
        assert '/terms' in body
        assert '/privacy' in body


def url_for_privacy(body):
    return '/privacy' in body


class TestConsentApi:
    def test_consent_api_persists(self, app, client, monkeypatch):
        import main as m
        captured = {}

        def _insert(doc):
            captured.update(doc)
            return mock.MagicMock()

        monkeypatch.setattr(m.consent_records_conf, 'insert_one', _insert)
        res = client.post('/api/consent', json={'analytics': True, 'marketing': False})
        assert res.status_code == 200
        assert res.get_json().get('success') is True
        assert captured.get('analytics') is True
        assert captured.get('marketing') is False
        assert captured.get('necessary') is True

    def test_database_has_consent_collection(self):
        import database
        assert hasattr(database, 'consent_records_conf')


class TestAgeHelpers:
    def test_parse_dob_valid(self):
        from blueprints.auth import _parse_dob, _compute_age
        dob = _parse_dob('2000-05-10')
        assert dob is not None
        assert _compute_age(dob) >= 20

    def test_parse_dob_invalid(self):
        from blueprints.auth import _parse_dob
        assert _parse_dob('not-a-date') is None
        assert _parse_dob('') is None
        assert _parse_dob(None) is None

    def test_parse_dob_future_rejected(self):
        from blueprints.auth import _parse_dob
        future = (datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=1)).isoformat()
        assert _parse_dob(future) is None


class TestRegistrationAttestation:
    def _base(self):
        return {'username': 'alice', 'email': 'alice@example.com', 'password': 'secret1'}

    def test_attestation_creates_account(self, app, client, monkeypatch):
        import main as m
        inserted = {}
        monkeypatch.setattr(m.users_conf, 'find_one', lambda *a, **k: None)
        monkeypatch.setattr(m.users_conf, 'insert_one', lambda doc: inserted.update(doc) or mock.MagicMock())
        monkeypatch.setattr(m.auth_conf, 'update_one', lambda *a, **k: mock.MagicMock())
        monkeypatch.setattr(m, 'send_code', lambda *a, **k: None)

        res = client.post('/register', data=self._base())
        assert res.status_code in (200, 302)
        assert inserted.get('age_attested') is True
        assert inserted.get('terms_accepted_at') is not None
        assert 'date_of_birth' not in inserted
        assert 'guardian_email' not in inserted

    def test_no_parental_consent_email_sent(self, app, client, monkeypatch):
        import main as m
        sent = []
        monkeypatch.setattr(m.users_conf, 'find_one', lambda *a, **k: None)
        monkeypatch.setattr(m.users_conf, 'insert_one', lambda doc: mock.MagicMock())
        monkeypatch.setattr(m.auth_conf, 'update_one', lambda *a, **k: mock.MagicMock())
        monkeypatch.setattr(m, 'send_code', lambda *a, **k: None)
        monkeypatch.setattr(m, 'send_parental_consent_email', lambda *a, **k: sent.append(a))

        res = client.post('/register', data=self._base())
        assert res.status_code in (200, 302)
        assert sent == []


class TestAgeConfirmationGate:
    def test_requires_auth(self, client):
        res = client.get('/age-confirmation')
        assert res.status_code in (302, 401)

    def test_gate_blocks_pending_user_api(self, app, mock_user):
        import main as m
        from main import User
        pending = dict(mock_user)
        pending['age_assurance_pending'] = True
        user_obj = User(pending)
        with app.test_client() as c:
            with mock.patch('flask_login.utils._get_user', return_value=user_obj):
                res = c.get('/api/notes')
                assert res.status_code in (403, 302)


class TestUserAgeAttributes:
    def test_user_exposes_age_fields(self, app, mock_user):
        from main import User
        data = dict(mock_user)
        data.update({'is_minor': True, 'parental_consent_status': 'pending', 'age_assurance_pending': False})
        with app.app_context():
            u = User(data)
            assert u.is_minor is True
            assert u.parental_consent_status == 'pending'
            assert u.age_assurance_pending is False

    def test_user_defaults(self, app, mock_user):
        from main import User
        with app.app_context():
            u = User(mock_user)
            assert u.is_minor is False
            assert u.parental_consent_status is None
            assert u.age_assurance_pending is False


class TestParentalConsentRoute:
    def test_invalid_token(self, client, monkeypatch):
        import main as m
        monkeypatch.setattr(m.auth_conf, 'find_one', lambda *a, **k: None)
        res = client.get('/parental_consent/bogus-token')
        assert res.status_code == 400

    def test_expired_token(self, client, monkeypatch):
        import main as m
        from unittest import mock as _mock
        expired = {
            '_id': 'x',
            'type': 'parental_consent',
            'token_expiry': datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1),
            'minor_user_id': '507f1f77bcf86cd799439011',
        }
        monkeypatch.setattr(m.auth_conf, 'find_one', lambda *a, **k: expired)
        res = client.get('/parental_consent/bogus-token')
        assert res.status_code == 410
