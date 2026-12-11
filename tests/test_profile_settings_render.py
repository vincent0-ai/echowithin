"""Profile settings page must render after template formatting changes."""
from unittest.mock import patch

from bson.objectid import ObjectId


def test_profile_settings_renders(auth_client, mock_user):
    import database
    user = dict(mock_user)
    with patch.object(database.users_conf, 'find_one', return_value=user):
        res = auth_client.get(f'/profile/{user["username"]}/settings')
    assert res.status_code == 200
    assert b'Account Settings' in res.data
    assert b'App Lock' in res.data
    assert b'EchoWithin Premium' in res.data
