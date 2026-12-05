"""Netcode regression tests (Phase 5 verify step).

Guards the Commit 0-5 protocol contract:
- realtime relays must pass seq/ack/tSend fields through untouched
  (clients stale-drop and estimate RTT off these; stripping them
  reintroduces tunnel/phantom symptoms silently);
- Engine.IO heartbeat must stay tuned for long-haul links.

Client-side seq logic (stale-drop, single-authority) lives in JS and is
covered by live __pongNetstats/__slimeNetstats counters plus
scripts/latency_sim.py runs — see commit.md for before/after numbers.
"""

from unittest.mock import MagicMock, patch


def _handlers():
    import main as m
    handlers = {}
    for call in m.socketio.on.mock_calls:
        if len(call.args) > 0 and callable(call.args[0]):
            fn = call.args[0]
            handlers[getattr(fn, '__name__', '')] = fn
    return handlers


def _seed_room(m, kind, room_id='r1', host_sid='sid_A', guest_sid='sid_B'):
    if kind == 'pong':
        m.active_pong_rooms[room_id] = {'host_sid': host_sid, 'guest_sid': guest_sid,
                                        'scores': [0, 0], 'target': None}
    else:
        m.active_slime_rooms[room_id] = {'host_sid': host_sid, 'guest_sid': guest_sid}
    return room_id


def _drop_room(m, kind, room_id='r1'):
    if kind == 'pong':
        m.active_pong_rooms.pop(room_id, None)
    else:
        m.active_slime_rooms.pop(room_id, None)


class TestNetcodeRelayProtocol:
    """Relay passthrough: server is a dumb pipe and must not strip fields."""

    def test_pong_ball_sync_preserves_seq_and_tsend(self, app):
        import main as m
        handlers = _handlers()
        fn = handlers.get('handle_pong_ball_sync')
        assert fn is not None
        payload = {'room_id': 'r1', 'x': 100.12, 'y': 50.5, 'vx': 5.25,
                   'vy': 1.0, 'speed': 5.5, 'p1Y': 200.0, 'volleys': 3,
                   'seq': 4242, 'tSend': 12345.67}
        _seed_room(m, 'pong')
        try:
            with app.test_request_context():
                req = MagicMock()
                req.sid = 'sid_A'
                with patch.object(m, 'request', req), \
                        patch.object(m, 'emit') as mock_emit:
                    fn(dict(payload))
                    mock_emit.assert_called_with('pong_ball_sync', payload,
                                                 room='r1', include_self=False)
        finally:
            _drop_room(m, 'pong')

    def test_pong_paddle_sync_preserves_seq(self, app):
        import main as m
        handlers = _handlers()
        fn = handlers.get('handle_pong_paddle_sync')
        assert fn is not None
        payload = {'room_id': 'r1', 'player': 1, 'y': 210.44,
                   'seq': 4243, 'tSend': 12346.0}
        _seed_room(m, 'pong')
        try:
            with app.test_request_context():
                req = MagicMock()
                req.sid = 'sid_B'
                with patch.object(m, 'request', req), \
                        patch.object(m, 'emit') as mock_emit:
                    fn(dict(payload))
                    mock_emit.assert_called_with('pong_paddle_sync', payload,
                                                 room='r1', include_self=False)
        finally:
            _drop_room(m, 'pong')

    def test_slime_host_sync_preserves_seq_and_ack(self, app):
        import main as m
        handlers = _handlers()
        fn = handlers.get('handle_slime_host_sync')
        assert fn is not None
        payload = {'room_id': 'r1',
                   'ball': {'x': 1.23, 'y': 4.56, 'vx': 2.1, 'vy': 3.3},
                   'p1': {'x': -1.0, 'y': 1.5, 'vx': 0.0, 'vy': 0.0},
                   'scores': [2, 1], 'serveState': 'PLAYING',
                   'seq': 991, 'tSend': 999.0, 'ack': 988}
        _seed_room(m, 'slime')
        try:
            with app.test_request_context():
                req = MagicMock()
                req.sid = 'sid_A'
                with patch.object(m, 'request', req), \
                        patch.object(m, 'emit') as mock_emit:
                    fn(dict(payload))
                    mock_emit.assert_called_with('slime_host_sync', payload,
                                                 room='r1', include_self=False)
        finally:
            _drop_room(m, 'slime')

    def test_slime_player_input_preserves_seq(self, app):
        import main as m
        handlers = _handlers()
        fn = handlers.get('handle_slime_player_input')
        assert fn is not None
        payload = {'room_id': 'r1',
                   'p2': {'x': 1.0, 'y': 1.5, 'vx': 0.5, 'vy': 0.0,
                          'desiredVx': 2.22},
                   'seq': 992, 'tSend': 1000.0}
        _seed_room(m, 'slime')
        try:
            with app.test_request_context():
                req = MagicMock()
                req.sid = 'sid_B'
                with patch.object(m, 'request', req), \
                        patch.object(m, 'emit') as mock_emit:
                    fn(dict(payload))
                    mock_emit.assert_called_with('slime_player_input', payload,
                                                 room='r1', include_self=False)
        finally:
            _drop_room(m, 'slime')

    def test_engineio_heartbeat_tuned_for_long_haul(self):
        import flask_socketio
        calls = flask_socketio.SocketIO.mock_calls
        assert calls, 'expected SocketIO constructor calls to be recorded'
        assert any('ping_timeout' in str(c) and '120' in str(c) for c in calls), \
            'SocketIO must be constructed with ping_timeout=120, got: %r' % (calls,)
        assert any('ping_interval' in str(c) and '25' in str(c) for c in calls), \
            'SocketIO must be constructed with ping_interval=25'

    def test_engineio_max_decode_packets_expanded(self):
        import engineio.payload
        assert engineio.payload.Payload.max_decode_packets >= 500, \
            f"Expected max_decode_packets >= 500, got {engineio.payload.Payload.max_decode_packets}"

    def test_c4_move_accepts_reconnected_authenticated_user(self, app):
        import main as m
        from bson import ObjectId
        user_a_id = str(ObjectId())
        user_b_id = str(ObjectId())
        room_id = 'test_c4_reconnect'
        m.active_c4_rooms[room_id] = {
            'host_sid': 'old_host_sid',
            'host_name': 'HostUser',
            'host_user_id': user_a_id,
            'guest_sid': 'guest_sid',
            'guest_name': 'GuestUser',
            'guest_user_id': user_b_id,
            'board': [[-1] * m.C4_COLS for _ in range(m.C4_ROWS)],
            'turn': 0,
            'scores': [0, 0, 0]
        }
        handlers = {call.args[0].__name__: call.args[0] for call in m.socketio.on.mock_calls if call.args and callable(call.args[0])}
        move_fn = handlers.get('handle_c4_move', m.handle_c4_move)
        try:
            with app.test_request_context():
                user_obj = MagicMock()
                user_obj.is_authenticated = True
                user_obj.id = user_a_id
                req = MagicMock()
                req.sid = 'new_reconnected_sid'
                with patch.object(m, 'current_user', user_obj), \
                     patch.object(m, 'request', req), \
                     patch.object(m, 'join_room') as mock_join, \
                     patch.object(m, 'emit') as mock_emit:
                    move_fn({'room_id': room_id, 'col': 3})
                    # Host sid should have been updated to the new connected sid
                    assert m.active_c4_rooms[room_id]['host_sid'] == 'new_reconnected_sid'
                    mock_join.assert_called_with(room_id)
                    assert mock_emit.called
                    call_args = mock_emit.call_args
                    assert call_args[0][0] == 'c4_move_made'
                    assert call_args[0][1]['col'] == 3
        finally:
            m.active_c4_rooms.pop(room_id, None)

    def test_decrypted_media_cache_hit(self):
        import main as m
        test_key = 'test_public_id_sample'
        m._decrypted_media_cache[test_key] = (b'cached_image_bytes', 'image/jpeg')
        assert test_key in m._decrypted_media_cache
        data, mime = m._decrypted_media_cache[test_key]
        assert data == b'cached_image_bytes'
        assert mime == 'image/jpeg'
        m._decrypted_media_cache.pop(test_key, None)

    def test_bond_calendar_cache_and_invalidation(self):
        from blueprints.bonds import _bond_calendar_cache, _invalidate_bond_calendar_cache
        test_bond_id = 'test_bond_cal_123'
        cache_key = f"{test_bond_id}:user1:2026-10-01:2026-11-15"
        _bond_calendar_cache[cache_key] = {'events': [], 'today': '2026-10-27'}
        assert cache_key in _bond_calendar_cache
        _invalidate_bond_calendar_cache(test_bond_id)
        assert cache_key not in _bond_calendar_cache

    def test_send_push_async_delegation(self):
        from blueprints.bonds import _send_push_async
        mock_m = MagicMock()
        mock_fn = MagicMock()
        mock_fn.queue = MagicMock()
        mock_m.send_push_notification_to_user = mock_fn

        _send_push_async(mock_m, 'u123', 'Title', 'Body', tag='test-tag')
        assert mock_fn.queue.called
        assert not mock_fn.called


class _FakeHistory:
    """Minimal in-memory stand-in for the game_match_history collection."""

    def __init__(self):
        self.docs = []
        self.insert_calls = 0

    def find_one(self, query, *args, **kwargs):
        for doc in self.docs:
            if all(doc.get(k) == v for k, v in query.items()):
                return doc
        return None

    def insert_one(self, doc):
        key = doc.get('match_key')
        if key and any(d.get('match_key') == key for d in self.docs):
            raise Exception('duplicate match_key')
        self.insert_calls += 1
        self.docs.append(doc)
        return MagicMock(inserted_id=len(self.docs))


class _FakeStats:
    def find_one(self, *args, **kwargs):
        return None

    def update_one(self, *args, **kwargs):
        return None


class _EmptyCollection:
    def find_one(self, *args, **kwargs):
        return None

    def insert_one(self, doc):
        return MagicMock()


def _players(uid_a='u1', uid_b='u2'):
    return [
        {'user_id': uid_a, 'username': 'A', 'side': 'host'},
        {'user_id': uid_b, 'username': 'B', 'side': 'guest'},
    ]


def _slime_room(m, room_id, match_no=0):
    m.active_slime_rooms[room_id] = {
        'host_sid': 'sid_A', 'guest_sid': 'sid_B',
        'host_user_id': 'u1', 'guest_user_id': 'u2',
        'host_name': 'A', 'guest_name': 'B',
        'match_no': match_no, 'scores': [0, 0],
    }


def _pong_room(m, room_id, match_no=0):
    m.active_pong_rooms[room_id] = {
        'host_sid': 'sid_A', 'guest_sid': 'sid_B',
        'host_user_id': 'u1', 'guest_user_id': 'u2',
        'host_name': 'A', 'guest_name': 'B',
        'scores': [5, 2], 'target': 5, 'match_no': match_no,
    }


class TestAwardIdempotency:
    """A match result may only be written once per (room, match_no)."""

    def test_record_match_result_is_idempotent_by_match_key(self):
        import main as m
        hist = _FakeHistory()
        with patch.object(m, 'game_match_history_conf', hist), \
                patch.object(m, 'player_stats_conf', _FakeStats()), \
                patch.object(m, 'bonds_conf', _EmptyCollection()):
            first = m.record_match_result(
                'slime_volleyball', 'r1', _players(), 'u1',
                score={'host': 5, 'guest': 2},
                match_key='slime_volleyball:r1:0', match_no=0)
            second = m.record_match_result(
                'slime_volleyball', 'r1', _players(), 'u1',
                score={'host': 5, 'guest': 2},
                match_key='slime_volleyball:r1:0', match_no=0)

            assert hist.insert_calls == 1, 'duplicate award for the same match_key'
            assert second is first, 'repeat must return the original document'

            third = m.record_match_result(
                'slime_volleyball', 'r1', _players(), 'u2',
                score={'host': 2, 'guest': 5},
                match_key='slime_volleyball:r1:1', match_no=1)

            assert hist.insert_calls == 2, 'a rematch is a new, separate award'
            assert third is not None and third['match_no'] == 1

    def test_slime_match_end_awards_once_per_generation(self, app):
        import main as m
        fn = _handlers()['handle_slime_match_end']
        room_id = 'slime_award_once'
        _slime_room(m, room_id, match_no=0)
        payload = {'room_id': room_id, 'winner': 'host', 'score': [5, 3], 'match_no': 0}
        try:
            with app.test_request_context():
                req = MagicMock()
                req.sid = 'sid_A'
                with patch.object(m, 'request', req), \
                        patch.object(m, 'emit'), \
                        patch.object(m, 'record_match_result') as rec:
                    fn(dict(payload))
                    fn(dict(payload))
                    fn(dict(payload))
            assert rec.call_count == 1, 'match-end must be idempotent per match_no'
            assert rec.call_args.kwargs['match_key'] == f'slime_volleyball:{room_id}:0'
        finally:
            m.active_slime_rooms.pop(room_id, None)

    def test_slime_match_end_rejects_stale_generation(self, app):
        import main as m
        fn = _handlers()['handle_slime_match_end']
        room_id = 'slime_stale_gen'
        _slime_room(m, room_id, match_no=2)
        try:
            with app.test_request_context():
                req = MagicMock()
                req.sid = 'sid_A'
                with patch.object(m, 'request', req), \
                        patch.object(m, 'emit'), \
                        patch.object(m, 'record_match_result') as rec:
                    # Late report from match 1 after the room moved to match 2.
                    fn({'room_id': room_id, 'winner': 'host',
                        'score': [5, 1], 'match_no': 1})
            assert rec.call_count == 0, 'stale generation must not award'
        finally:
            m.active_slime_rooms.pop(room_id, None)

    def test_slime_match_end_rejects_unreached_score(self, app):
        import main as m
        fn = _handlers()['handle_slime_match_end']
        room_id = 'slime_bad_score'
        _slime_room(m, room_id, match_no=0)
        try:
            with app.test_request_context():
                req = MagicMock()
                req.sid = 'sid_A'
                with patch.object(m, 'request', req), \
                        patch.object(m, 'emit'), \
                        patch.object(m, 'record_match_result') as rec:
                    fn({'room_id': room_id, 'winner': 'host',
                        'score': [2, 4], 'match_no': 0})
            assert rec.call_count == 0, 'a winner claim below the win score must be rejected'
        finally:
            m.active_slime_rooms.pop(room_id, None)

    def test_slime_restart_assigns_next_generation(self, app):
        import main as m
        fn = _handlers()['handle_slime_restart']
        room_id = 'slime_restart_gen'
        _slime_room(m, room_id, match_no=0)
        m.active_slime_rooms[room_id]['scores'] = [5, 4]
        try:
            with app.test_request_context():
                req = MagicMock()
                req.sid = 'sid_B'
                with patch.object(m, 'request', req), \
                        patch.object(m, 'emit') as mock_emit:
                    fn({'room_id': room_id})
            info = m.active_slime_rooms[room_id]
            assert info['match_no'] == 1
            assert info['scores'] == [0, 0]
            event, payload = mock_emit.call_args.args[0], mock_emit.call_args.args[1]
            assert event == 'slime_restart'
            assert payload['match_no'] == 1
            assert mock_emit.call_args.kwargs.get('room') == room_id
        finally:
            m.active_slime_rooms.pop(room_id, None)

    def test_pong_score_update_awards_once_per_generation(self, app):
        import main as m
        fn = _handlers()['handle_pong_score_update']
        room_id = 'pong_award_once'
        _pong_room(m, room_id, match_no=0)
        payload = {'room_id': room_id, 'scores': [5, 2], 'winner': 1, 'match_no': 0}
        try:
            with app.test_request_context():
                req = MagicMock()
                req.sid = 'sid_A'
                with patch.object(m, 'request', req), \
                        patch.object(m, 'emit'), \
                        patch.object(m, 'record_match_result') as rec:
                    fn(dict(payload))
                    fn(dict(payload))
            assert rec.call_count == 1
            assert rec.call_args.kwargs['match_key'] == f'ping_pong:{room_id}:0'
        finally:
            m.active_pong_rooms.pop(room_id, None)

    def test_pong_score_update_rejects_stale_generation(self, app):
        import main as m
        fn = _handlers()['handle_pong_score_update']
        room_id = 'pong_stale'
        _pong_room(m, room_id, match_no=1)
        try:
            with app.test_request_context():
                req = MagicMock()
                req.sid = 'sid_A'
                with patch.object(m, 'request', req), \
                        patch.object(m, 'emit'), \
                        patch.object(m, 'record_match_result') as rec:
                    fn({'room_id': room_id, 'scores': [5, 2],
                        'winner': 1, 'match_no': 0})
            assert rec.call_count == 0
        finally:
            m.active_pong_rooms.pop(room_id, None)

    def test_pong_restart_assigns_next_generation(self, app):
        import main as m
        fn = _handlers()['handle_pong_restart']
        room_id = 'pong_restart_gen'
        _pong_room(m, room_id, match_no=0)
        try:
            with app.test_request_context():
                req = MagicMock()
                req.sid = 'sid_A'
                with patch.object(m, 'request', req), \
                        patch.object(m, 'emit') as mock_emit:
                    fn({'room_id': room_id})
            info = m.active_pong_rooms[room_id]
            assert info['match_no'] == 1
            assert info['scores'] == [0, 0]
            assert mock_emit.call_args.args[1]['match_no'] == 1
        finally:
            m.active_pong_rooms.pop(room_id, None)

    def test_memory_match_awards_each_completed_round(self, app):
        """Every finished board is its own H2H result, not one per room."""
        import main as m
        handlers = _handlers()
        start_fn = handlers['handle_memory_start_game']
        flip_fn = handlers['handle_memory_flip_card']
        room_id = 'memory_round_awards'
        content = {'size': 2, 'cards': ['a', 'a'], 'labels': {}}
        m.active_memory_rooms[room_id] = {
            'host_sid': 'sid_A', 'guest_sid': 'sid_B',
            'host_user_id': 'u1', 'guest_user_id': 'u2',
            'host_name': 'A', 'guest_name': 'B',
            'content': dict(content), 'scores': {'1': 0, '2': 0},
            'turn': 1, 'round_no': 0, 'flipped': [], 'matched': set(),
        }
        req = MagicMock()
        req.sid = 'sid_A'
        try:
            with app.test_request_context():
                with patch.object(m, 'request', req), \
                        patch.object(m, 'emit'), \
                        patch.object(m, 'build_session_content',
                                     return_value=dict(content)), \
                        patch.object(m, 'record_match_result') as rec:
                    for _ in range(2):
                        start_fn({'room_id': room_id, 'size': 2})
                        flip_fn({'room_id': room_id, 'index': 0})
                        flip_fn({'room_id': room_id, 'index': 1})
            assert rec.call_count == 2, 'each completed round must record a result'
            keys = [c.kwargs['match_key'] for c in rec.call_args_list]
            assert keys == [f'memory_match:{room_id}:1',
                            f'memory_match:{room_id}:2']
            assert [c.kwargs['match_no'] for c in rec.call_args_list] == [1, 2]
        finally:
            m.active_memory_rooms.pop(room_id, None)

    def test_net_ping_echoes_timestamp_to_caller(self, app):
        import main as m
        fn = _handlers()['handle_net_ping']
        with app.test_request_context():
            req = MagicMock()
            req.sid = 'sid_X'
            with patch.object(m, 'request', req), \
                    patch.object(m, 'emit') as mock_emit:
                fn({'t': 1234.5})
        mock_emit.assert_called_once_with('net_pong', {'t': 1234.5}, room='sid_X')


class TestDnbAndBondAutojoinRegression:
    def test_dnb_client_has_no_renderBoard_and_guards_ws(self):
        import os
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, 'static', 'dots_and_boxes.js'), 'r', encoding='utf-8') as fh:
            js = fh.read()
        assert 'renderBoard' not in js
        assert 'canUseWebSockets' in js
        assert 'bondId' in js

    def test_dnb_and_ttt_rejoin_clears_disconnect_timestamp(self, app):
        import main as m
        from bson import ObjectId
        handlers = _handlers()
        host_uid = str(ObjectId())
        guest_uid = str(ObjectId())

        cases = [
            ('active_dnb_rooms', 'handle_join_dnb_room', 'dnb_player_left', 'dnb_rejoin_grace'),
            ('active_ttt_rooms', 'handle_join_ttt_room', 'ttt_player_left', 'ttt_rejoin_grace'),
        ]
        for store_name, join_name, left_event, room_id in cases:
            store = getattr(m, store_name)
            join_fn = handlers[join_name]
            disc_fn = handlers['handle_dm_disconnect']
            store.pop(room_id, None)
            try:
                with app.test_request_context():
                    host_u = MagicMock(is_authenticated=True, id=host_uid, username='Host')
                    guest_u = MagicMock(is_authenticated=True, id=guest_uid, username='Guest')
                    req_h1 = MagicMock(sid='sid_h1')
                    req_g1 = MagicMock(sid='sid_g1')
                    req_h2 = MagicMock(sid='sid_h2')

                    with patch.object(m, 'join_room'), patch.object(m, 'emit'):
                        with patch.object(m, 'current_user', host_u), patch.object(m, 'request', req_h1):
                            join_fn({'room_id': room_id})
                        with patch.object(m, 'current_user', guest_u), patch.object(m, 'request', req_g1):
                            join_fn({'room_id': room_id})

                        # Host disconnects -> grace period
                        with patch.object(m, 'current_user', host_u), patch.object(m, 'request', req_h1):
                            disc_fn()
                        assert 'host_disconnected_at' in store[room_id]

                        # Host rejoins -> disconnect timestamp cleared
                        with patch.object(m, 'current_user', host_u), patch.object(m, 'request', req_h2):
                            join_fn({'room_id': room_id})
                        assert 'host_disconnected_at' not in store[room_id]

                    # Guest disconnects -> room must survive (not both disconnected)
                    with patch.object(m, 'join_room'), patch.object(m, 'emit') as mock_emit:
                        with patch.object(m, 'current_user', guest_u), patch.object(m, 'request', req_g1):
                            disc_fn()
                        emitted_events = [c[0][0] for c in mock_emit.call_args_list]
                        assert left_event not in emitted_events
                        assert room_id in store
            finally:
                store.pop(room_id, None)

    def test_bond_autojoin_finds_open_rooms_for_all_fixed_games(self, app):
        import datetime
        import main as m
        from bson import ObjectId
        from blueprints.bonds import _find_open_bond_room

        handlers = _handlers()
        host_uid = str(ObjectId())
        partner_uid = str(ObjectId())
        bond_id = 'bond_test_123'
        host_u = MagicMock(is_authenticated=True, id=host_uid, username='Host')

        specs = [
            ('dots_and_boxes', 'handle_join_dnb_room', {'room_id': 'r_dnb', 'bond_id': bond_id}, 'r_dnb', 'active_dnb_rooms'),
            ('connect_four', 'handle_join_c4_room', {'room_id': 'r_c4', 'bond_id': bond_id}, 'r_c4', 'active_c4_rooms'),
            ('tic_tac_toe', 'handle_join_ttt_room', {'room_id': 'r_ttt', 'bond_id': bond_id}, 'r_ttt', 'active_ttt_rooms'),
            ('slime_volleyball', 'handle_join_slime_room', {'room_id': 'r_slime', 'bond_id': bond_id}, 'r_slime', 'active_slime_rooms'),
            ('word_duet', 'handle_join_duet_room', {'room_id': 'r_duet', 'bond_id': bond_id}, 'r_duet', 'active_duet_rooms'),
            ('team_crossword', 'handle_join_crossword_room', {'room_id': 'r_xword', 'bond_id': bond_id}, 'r_xword', 'active_crossword_rooms'),
        ]
        for game_id, handler_name, payload, room_id, store_name in specs:
            store = getattr(m, store_name)
            store.pop(room_id, None)
            try:
                with app.test_request_context():
                    req = MagicMock(sid=f'sid_{game_id}')
                    with patch.object(m, 'current_user', host_u), \
                         patch.object(m, 'request', req), \
                         patch.object(m, 'join_room'), \
                         patch.object(m, 'emit'):
                        handlers[handler_name](payload)
                now_utc = datetime.datetime.now(datetime.timezone.utc)
                found_id, waiter_is_partner = _find_open_bond_room(
                    m, game_id, bond_id, partner_uid, host_uid, now_utc
                )
                assert found_id == room_id, f'{game_id} open room not found by _find_open_bond_room'
                assert waiter_is_partner is True
            finally:
                store.pop(room_id, None)

    def test_matchmaking_queues_cleaned_on_disconnect(self, app):
        import main as m
        disc_fn = _handlers()['handle_dm_disconnect']
        dead_sid = 'dead_mm_sid_999'
        queues = (
            'slime_matchmaking_queue', 'pong_matchmaking_queue',
            'ttt_matchmaking_queue', 'c4_matchmaking_queue',
            'dnb_matchmaking_queue', 'gomoku_matchmaking_queue',
            'whack_matchmaking_queue', 'air_matchmaking_queue',
        )
        for q_name in queues:
            getattr(m, q_name).append({'sid': dead_sid, 'user_name': 'Ghost'})
        try:
            with app.test_request_context():
                anon = MagicMock(is_authenticated=False)
                req = MagicMock(sid=dead_sid)
                with patch.object(m, 'current_user', anon), \
                     patch.object(m, 'request', req), \
                     patch.object(m, 'emit'):
                    disc_fn()
            for q_name in queues:
                sids = [item['sid'] for item in getattr(m, q_name)]
                assert dead_sid not in sids, f'{q_name} retained disconnected sid'
        finally:
            for q_name in queues:
                setattr(m, q_name, [i for i in getattr(m, q_name) if i.get('sid') != dead_sid])


