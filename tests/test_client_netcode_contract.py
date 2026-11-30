"""Client netcode contract tests.

These guard the protocol invariants that live in the game JS. They are static
assertions on the shipped files: no browser or Node toolchain is required, so
they run in CI with the rest of the suite. They prove structure, not runtime
behaviour — live behaviour is measured with scripts/latency_sim.py (see
docs/netcode-investigation.md for what was measured vs modelled).
"""

import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(rel):
    with open(os.path.join(ROOT, rel), 'r', encoding='utf-8') as fh:
        return fh.read()


class TestStaleAndOutOfOrderHandling:
    def test_slime_drops_stale_match_generation(self):
        js = _read('static/slime_volleyball.js')
        assert 'snapMatch < GameState.matchNo' in js, \
            'slime snapshot handler must drop snapshots from an older match'
        assert 'resolvedMatchNo === GameState.matchNo' in js, \
            'slime endGame must be idempotent per match generation'

    def test_slime_drops_stale_host_seq(self):
        js = _read('static/slime_volleyball.js')
        assert 'lastHostSeq' in js
        assert 'hSeq <= GameState.lastHostSeq' in js, \
            'slime must drop out-of-order host snapshots by sequence id'

    def test_pong_drops_stale_ball_seq_and_match_echo(self):
        js = _read('static/ping_pong.js')
        assert 'lastBallSeq' in js, 'pong must track the last accepted ball seq'
        assert 'msgMatch < state.matchNo' in js, \
            'pong score echoes from an older match must be ignored'

    def test_pong_award_is_idempotent_per_generation(self):
        js = _read('static/ping_pong.js')
        assert 'state.resolvedMatchNo === state.matchNo' in js


class TestFixedTimestep:
    def test_slime_uses_fixed_timestep_accumulator(self):
        js = _read('static/slime_volleyball.js')
        assert 'FIXED_DT' in js and 'physicsAccumulator' in js
        assert 'while (physicsAccumulator >= FIXED_DT)' in js, \
            'slime physics must step in fixed increments, not per-frame delta'

    def test_pong_uses_fixed_timestep_accumulator(self):
        js = _read('static/ping_pong.js')
        assert 'PONG_FIXED_DT' in js and 'pongAccumulator' in js
        assert 'while (pongAccumulator >= PONG_FIXED_DT' in js

    def test_slime_network_sync_not_timer_driven(self):
        js = _read('static/slime_volleyball.js')
        assert 'setInterval(' not in js, \
            'network sync must be rAF-gated; setInterval bursts on refocus'


class TestFairnessPath:
    def test_pong_host_resolves_against_delayed_own_input(self):
        js = _read('static/ping_pong.js')
        assert 'authoritativeOwnPaddleY' in js
        assert 'state.simP1Y' in js, \
            'pong host collisions must use the delayed own-paddle shadow'

    def test_slime_host_resolves_against_delayed_own_input(self):
        js = _read('static/slime_volleyball.js')
        assert 'hostShadowSlime' in js
        assert 'resolveHostHit()' in js, \
            'slime host collisions must use the delayed own-slime shadow'


class TestAwardWiring:
    def test_slime_client_no_longer_guesses_user_ids(self):
        js = _read('static/slime_volleyball.js')
        assert 'GameState.hostUserId' not in js
        assert 'GameState.guestUserId' not in js
        assert 'match_no: GameState.matchNo' in js, \
            'slime match-end report must carry the server match generation'

    def test_slime_rematch_waits_for_local_choice(self):
        js = _read('static/slime_volleyball.js')
        assert 'opponentWantsRematch' in js
        assert 'localRestartPending' in js

    def test_c4_optimistic_move_and_resync(self):
        js = _read('static/connect_four.js')
        assert 'echoPending' in js
        assert 'join_c4_room' in js, \
            'a lost move echo must resync the authoritative board'


REALTIME_GAMES = (
    'tic_tac_toe', 'gomoku', 'dots_and_boxes', 'connect_four', 'memory_match',
    'whack_a_mole', 'air_hockey', 'ping_pong', 'slime_volleyball',
    'emoji_decoder', 'this_or_that', 'sudoku', 'word_duet', 'team_crossword',
)

# These three still carry their own inline probe (same thresholds and colours).
INLINE_PROBE_GAMES = ('connect_four', 'ping_pong', 'slime_volleyball')


class TestBondCalendarFeedbackContract:
    """Calendar mutations must show progress and avoid duplicate submissions."""

    def test_show_custom_toast_alias_is_defined(self):
        html = _read('templates/base.html')
        assert 'window.showCustomToast = window.showToast;' in html, \
            'guarded showCustomToast calls need a real alias or feedback is silently dropped'

    def test_promote_button_uses_in_flight_guard(self):
        html = _read('templates/bonds.html')
        assert 'promoteCountdownToEvent(this' in html
        assert 'bondActionLocks' in html
        assert "'Promoting'" in html
        assert 'Added to calendar.' in html

    def test_create_actions_use_in_flight_guards(self):
        html = _read('templates/bonds.html')
        assert "createJournalEntry('{{ bond.id }}', this)" in html
        assert 'submitGoal(this)' in html
        assert "submitCheckin(\\'' + g.id + '\\', \\'' + bondId + '\\', this)" in html
        assert "lockKey = 'goal-create'" in html
        assert "lockKey = 'journal-create:'" in html
        assert "lockKey = 'goal-checkin:'" in html

    def test_all_write_actions_use_in_flight_guards(self):
        html = _read('templates/bonds.html')
        for lock in (
            "'goal-approve:'",
            "'goal-milestone:'",
            "'goal-complete:'",
            "'goal-abandon:'",
            "'goal-edit:'",
            "'goal-delete:'",
            "'goal-reactivate:'",
            "'goal-restart:'",
            "'journal-delete:'",
            "'journal-edit:'",
            "'bond-respond:'",
            "'bond-break:'",
        ):
            assert lock in html, f'{lock} must guard its write action'

    def test_attribute_values_use_escape_attr(self):
        html = _read('templates/bonds.html')
        assert 'function escapeAttr(s)' in html
        assert 'JSON.stringify(ev)' not in html, \
            'calendar edit data must not be serialized into an inline handler'
        assert 'title="\' + escHtml(ev.title)' not in html
        assert 'src="\' + escHtml(r.image_url)' not in html

    def test_goal_and_countdown_socket_events_refresh_the_ui(self):
        html = _read('templates/bonds.html')
        for event in (
            'bond_goal_proposed', 'bond_goal_approved', 'bond_goal_updated',
            'bond_milestone_toggled', 'bond_checkin', 'bond_goal_completed',
            'bond_goal_abandoned', 'bond_goal_deleted', 'bond_goal_reactivated',
            'bond_journal_new', 'bond_qotd_reaction', 'bond_accepted',
            'bond_declined', 'bond_broken', 'bond_request_received',
        ):
            assert f"socket.on('{event}'" in html, f'{event} needs a client listener'
        countdown_block = html.split("socket.on('bond_countdown_updated'", 1)[1].split('});', 1)[0]
        assert 'loadCalendar(' in countdown_block
        assert 'loadUpcomingGlance(' in countdown_block

    def test_echo_fetch_retries_only_idempotent_methods(self):
        html = _read('templates/base.html')
        assert "var retryable = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';" in html
        assert 'if (retryable && isRetryable' in html


class TestSharedSocketJoin:
    """The global socket may already be connected before a game page binds it.

    Reusing window.socket without emitting immediately leaves the game waiting
    for a 'connect' event that already fired.
    """

    def test_memory_match_joins_an_already_connected_socket(self):
        js = _read('static/memory_match.js')
        assert 'if (socket.connected) joinRoom();' in js, \
            'memory match must emit its join when the shared socket is already connected'

    def test_memory_match_auto_joins_a_url_room(self):
        js = _read('static/memory_match.js')
        block = js.split('if (urlRoom) {', 1)[1].split('}', 1)[0]
        assert 'initSocket();' in block, \
            'memory match must join the room from ?room= on load, like the other games'

    def test_memory_match_challenge_host_picks_board_before_dealing(self):
        js = _read('static/memory_match.js')
        joined = js.split("socket.on('memory_room_joined'", 1)[1] \
                   .split("socket.on('memory_partner_update'", 1)[0]
        assert 'Pick a board size, then deal.' in joined, \
            'a challenge room must offer the 4x4/6x6 choice before dealing'
        host_block = joined.split('if (myPlayerNum === 1 && !isGameActive) {', 1)[1]
        before_deal = host_block.split("socket.emit('memory_start_game'", 1)[0]
        assert 'urlRoom || bondId' in before_deal and 'return;' in before_deal, \
            'URL/bond rooms must wait for the host board choice before the auto-deal'

    def test_memory_match_guest_does_not_render_an_undealt_board(self):
        js = _read('static/memory_match.js')
        joined = js.split("socket.on('memory_room_joined'", 1)[1] \
                   .split("socket.on('memory_partner_update'", 1)[0]
        wait_block = joined.split('if (!isGameActive) {', 1)[1]
        assert 'Waiting for host to deal' in wait_block
        assert 'setupBoard(' not in wait_block.split('return;', 1)[0], \
            'the room placeholder deck must not render before the host deals'

    def test_this_or_that_joins_an_already_connected_socket(self):
        js = _read('static/this_or_that.js')
        assert 'if (socket.connected) joinRoom();' in js, \
            'this-or-that must emit its join when the shared socket is already connected'


class TestConnectionQualityIndicator:
    def test_shared_probe_exists(self):
        js = _read('static/net_quality.js')
        assert "emit('net_ping'" in js
        assert 'net_pong' in js
        # Green / amber / red must stay distinguishable for gaming latency.
        for color in ("'#15803d'", "'#a16207'", "'#b91c1c'"):
            assert color in js
        assert 'ms < 90' in js and 'ms < 180' in js

    def test_each_realtime_game_reports_rtt(self):
        for game in REALTIME_GAMES:
            js = _read(f'static/{game}.js')
            assert ('EWNetQuality.attach' in js) or ("emit('net_ping'" in js), \
                f'{game} must probe RTT'
            assert 'net-quality' in js or 'EWNetQuality' in js, \
                f'{game} must drive the quality chip'

    def test_templates_render_the_chip(self):
        for game in REALTIME_GAMES:
            html = _read(f'templates/{game}.html')
            assert 'id="net-quality"' in html, f'{game} template is missing the RTT chip'

    def test_templates_load_the_shared_module(self):
        for game in REALTIME_GAMES:
            if game in INLINE_PROBE_GAMES:
                continue
            html = _read(f'templates/{game}.html')
            assert 'net_quality.js' in html, f'{game} template must load net_quality.js'
