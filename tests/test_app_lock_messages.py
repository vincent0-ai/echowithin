"""App Lock PIN gates private surfaces (locked notes, Bonds, Messages)."""
import datetime
from unittest.mock import patch

from bson.objectid import ObjectId

import security


def _pinned_user(mock_user):
    return {'_id': ObjectId(mock_user['_id']), 'app_lock_pin_hash': 'hashed'}


class TestAppLockSessionWindow:
    def test_locked_by_default(self, app):
        with app.test_request_context():
            assert security.app_lock_is_unlocked() is False
            assert security.app_lock_remaining_seconds() == 0

    def test_unlocked_within_window(self, app):
        with app.test_request_context() as ctx:
            ctx.session['app_lock_unlocked_at'] = datetime.datetime.now(datetime.timezone.utc)
            assert security.app_lock_is_unlocked() is True
            assert 0 < security.app_lock_remaining_seconds() <= security.APP_LOCK_UNLOCK_SECONDS

    def test_expired_window_relocks(self, app):
        with app.test_request_context() as ctx:
            ctx.session['app_lock_unlocked_at'] = (
                datetime.datetime.now(datetime.timezone.utc)
                - datetime.timedelta(seconds=security.APP_LOCK_UNLOCK_SECONDS + 1)
            )
            assert security.app_lock_is_unlocked() is False
            assert 'app_lock_unlocked_at' not in ctx.session


class TestLockedMessages:
    def test_messages_page_shows_gate(self, auth_client, mock_user):
        import database
        with patch.object(database.users_conf, 'find_one', return_value=_pinned_user(mock_user)):
            res = auth_client.get('/messages')
        assert res.status_code == 200
        assert b'Messages locked' in res.data

    def test_message_history_blocked(self, auth_client, mock_user):
        import database
        with patch.object(database.users_conf, 'find_one', return_value=_pinned_user(mock_user)):
            res = auth_client.get('/api/messages/history/507f1f77bcf86cd799439011')
        assert res.status_code == 403
        assert res.get_json().get('locked') is True

    def test_message_search_blocked(self, auth_client, mock_user):
        import database
        with patch.object(database.users_conf, 'find_one', return_value=_pinned_user(mock_user)):
            res = auth_client.get('/api/messages/search/507f1f77bcf86cd799439011?q=hi')
        assert res.status_code == 403
