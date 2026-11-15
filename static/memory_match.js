document.addEventListener('DOMContentLoaded', () => {
    const symbols = [
        'heart', 'ring', 'rose', 'home', 'sun', 'moon', 'star', 'music',
        'camera', 'cake', 'wave', 'fire', 'butterfly', 'flower', 'theater',
        'diamond', 'gift', 'spark'
    ];
    const labels = {
        heart: 'HEART', ring: 'RING', rose: 'ROSE', home: 'HOME',
        sun: 'SUN', moon: 'MOON', star: 'STAR', music: 'MUSIC',
        camera: 'PHOTO', cake: 'CAKE', wave: 'WAVE', fire: 'FIRE',
        butterfly: 'WINGS', flower: 'FLOWER', theater: 'STAGE',
        diamond: 'GEM', gift: 'GIFT', spark: 'SPARK'
    };

    let mode = 'solo';
    let size = 16;
    let cards = [];
    let flippedCards = [];
    let matchedPairs = 0;
    let player1Score = 0;
    let player2Score = 0;
    let currentPlayer = 1;
    let timerInterval = null;
    let timeElapsed = 0;
    // Running totals across folded rounds in this session (shown on the board).
    let sessionWins = { 1: 0, 2: 0, ties: 0 };
    let socket = null;
    let roomId = null;
    let joinedRoom = false;
    let myPlayerNum = 1;
    let lockBoard = false;

    // Connection quality chip (RTT over the shared net_ping probe).
    if (window.EWNetQuality) EWNetQuality.attach(() => socket, {
        isActive: () => mode === 'online' && !!roomId && joinedRoom
    });

    const ui = {
        setupPanel: document.getElementById('setup-panel'),
        gameInfo: document.getElementById('game-info'),
        gridContainer: document.getElementById('grid-container'),
        modeSelect: document.getElementById('mode-select'),
        sizeSelect: document.getElementById('size-select'),
        startBtn: document.getElementById('start-btn'),
        scoreP1: document.getElementById('score-p1'),
        scoreP2: document.getElementById('score-p2'),
        turnIndicator: document.getElementById('turn-indicator'),
        timer: document.getElementById('timer'),
        modal: document.getElementById('game-over-modal'),
        winnerText: document.getElementById('winner-text'),
        statsText: document.getElementById('stats-text'),
        replayBtn: document.getElementById('replay-btn'),
        onlineStatus: document.getElementById('online-status')
    };

    const params = new URLSearchParams(window.location.search);
    const urlRoom = params.get('room');
    const bondId = params.get('bond_id');

    ui.startBtn.addEventListener('click', startGame);
    ui.replayBtn.addEventListener('click', resetGame);
    ui.modeSelect.addEventListener('change', () => {
        if (ui.modeSelect.value === 'online') {
            if (socket) disconnectSocket();
            ui.startBtn.textContent = urlRoom ? 'Join Room' : 'Create Room';
            setStatus(urlRoom
                ? 'Room ' + urlRoom + ' — pick a board size, then Join Room.'
                : 'Pick a board size, then Create Room.');
        } else {
            disconnectSocket();
        }
    });

    if (urlRoom) {
        ui.modeSelect.value = 'online';
        ui.modeSelect.disabled = true;
        ui.startBtn.textContent = 'Join Room';
        initSocket();
    }

    function setStatus(message, isError = false) {
        ui.onlineStatus.textContent = message || '';
        ui.onlineStatus.style.color = isError ? 'var(--danger-color,#dc2626)' : 'var(--text-secondary)';
    }

    function disconnectSocket() {
        if (socket && socket !== window.socket) socket.disconnect();
        socket = null;
        joinedRoom = false;
        roomId = null;
        ui.sizeSelect.disabled = false;
        ui.startBtn.disabled = false;
        ui.startBtn.textContent = 'Start Game';
        setStatus('');
    }

    function initSocket() {
        if (typeof io === 'undefined') {
            setStatus('Live play is unavailable. Try again after reconnecting.', true);
            return;
        }
        roomId = roomId || urlRoom || `memory_${Math.random().toString(36).slice(2, 8)}`;

        function getSeatToken() {
            try {
                var k = 'ew_seat_token_' + roomId;
                var t = sessionStorage.getItem(k);
                if (!t) {
                    t = 's_' + Math.random().toString(36).slice(2, 14);
                    sessionStorage.setItem(k, t);
                }
                return t;
            } catch (e) {
                return 's_' + Math.random().toString(36).slice(2, 14);
            }
        }

        function joinRoom() {
            socket.emit('memory_join_room', { room: roomId, bond_id: bondId || undefined, client_token: getSeatToken() });
        }

        if (socket) {
            // The shared socket may already be connected, so 'connect' will not fire again.
            if (socket.connected) joinRoom();
            return;
        }

        socket = (window.socket && window.socket.connected) ? window.socket : io({ transports: ['polling', 'websocket'] });
        setStatus('Connecting to room...');

        socket.on('connect', joinRoom);
        if (socket.connected) joinRoom();

        socket.on('memory_room_joined', (data) => {
            myPlayerNum = data.player_num || 1;
            mode = 'online';
            joinedRoom = true;
            ui.sizeSelect.disabled = true;
            ui.startBtn.disabled = true;

            // `started` is server state (round dealt, cards matched, score on the
            // board), so a reconnect resumes without re-dealing. A guest who
            // reloads before the host deals is not "active" and must not render
            // the room's placeholder deck.
            const isGameActive = !!(data.started || (data.round_no && data.round_no > 0) || (data.matched && data.matched.length > 0) || (cards && cards.length > 0));

            if (myPlayerNum === 1 && !isGameActive) {
                // A challenge room is joined automatically, before the host has
                // picked a board. Keep the setup panel so the 4x4/6x6 choice is
                // real instead of silently dealing the default 4x4.
                if (urlRoom || bondId) {
                    ui.sizeSelect.disabled = false;
                    ui.startBtn.textContent = 'Deal Board';
                    ui.startBtn.disabled = false;
                    setStatus('Pick a board size, then deal.');
                    return;
                }
                // Host initial deal only
                size = parseInt(ui.sizeSelect.value, 10) || 16;
                setStatus('Dealing your ' + (size >= 36 ? '6×6' : '4×4') + ' board...');
                socket.emit('memory_start_game', { room: roomId, size });
                return;
            }

            if (!isGameActive) {
                // Guest is in the room but the host has not dealt yet. The
                // room's placeholder deck must not be rendered as a real board.
                setStatus('Waiting for host to deal…');
                return;
            }

            const deck = data.cards || [];
            const needsBoardRender = cards.length === 0 || cards.length !== deck.length;
            if (needsBoardRender && deck.length > 0) {
                setupBoard(deck, { online: true, labels: data.labels || labels });
            }
            currentPlayer = data.turn || 1;
            player1Score = Number((data.scores || {})['1'] || 0);
            player2Score = Number((data.scores || {})['2'] || 0);
            if (data.matched) markMatched(data.matched);
            updateScoreUI();
            updateTurnUI();
            setStatus(data.partner_connected ? 'Partner connected.' : 'Waiting for partner...');
        });

        socket.on('memory_partner_update', (data) => {
            if (!data.partner_connected) {
                setStatus('Waiting for partner...');
                return;
            }
            if (!cards.length) {
                setStatus(myPlayerNum === 1
                    ? 'Partner connected. Pick a board size, then deal.'
                    : 'Waiting for host to deal…');
                return;
            }
            setStatus('Partner connected.');
        });

        socket.on('memory_start_game', (data) => {
            setupBoard(data.cards || [], { online: true, labels: data.labels || labels });
            currentPlayer = data.turn || 1;
            player1Score = Number((data.scores || {})['1'] || 0);
            player2Score = Number((data.scores || {})['2'] || 0);
            updateScoreUI();
            updateTurnUI();
            hideGameOver();
        });

        socket.on('memory_flip_card', (data) => {
            const cardElement = ui.gridContainer.children[data.index];
            if (cardElement) cardElement.classList.add('flipped');
        });

        socket.on('memory_card_result', (data) => {
            lockBoard = true;
            setTimeout(() => {
                const c1 = ui.gridContainer.children[data.c1];
                const c2 = ui.gridContainer.children[data.c2];
                if (data.match) {
                    if (c1) c1.classList.add('matched');
                    if (c2) c2.classList.add('matched');
                    matchedPairs++;
                } else {
                    if (c1) c1.classList.remove('flipped');
                    if (c2) c2.classList.remove('flipped');
                }
                player1Score = Number((data.scores || {})['1'] || 0);
                player2Score = Number((data.scores || {})['2'] || 0);
                currentPlayer = data.turn || currentPlayer;
                updateScoreUI();
                updateTurnUI();
                lockBoard = false;
                if (data.complete) showGameOver();
            }, 700);
        });

        socket.on('memory_turn_change', (data) => {
            currentPlayer = data.turn || currentPlayer;
            updateTurnUI();
        });

        socket.on('memory_error', (data) => {
            setStatus((data && data.message) || 'Game sync error. Please retry.', true);
            setTimeout(() => setStatus(currentPlayer === myPlayerNum ? 'Your turn.' : 'Waiting for partner...'), 2200);
        });

        socket.on('memory_partner_left', (data) => {
            if (data && data.reason === 'disconnected') {
                setStatus('Partner disconnected. Reconnecting...', false);
            } else {
                setStatus('Partner left. Start a fresh challenge.', true);
            }
        });
    }

    function startGame() {
        mode = ui.modeSelect.value;
        size = parseInt(ui.sizeSelect.value, 10);
        if (mode === 'online') {
            // Already in a room: host re-deals with the panel's size, guest waits.
            if (socket && joinedRoom) {
                if (myPlayerNum === 1) {
                    size = parseInt(ui.sizeSelect.value, 10) || 16;
                    socket.emit('memory_start_game', { room: roomId, size });
                } else {
                    setStatus('Waiting for host to deal…');
                }
                return;
            }
            // Fresh join only. The host's deal goes out from the
            // memory_room_joined handler with the size chosen above.
            ui.sizeSelect.disabled = false;
            initSocket();
            ui.startBtn.disabled = true;
            setStatus('Joining room...');
            setTimeout(() => { if (!joinedRoom) ui.startBtn.disabled = false; }, 4000);
            return;
        }
        setupBoard(generateCards(size), { online: false, labels });
    }

    function generateCards(gridSize) {
        const pairsCount = gridSize / 2;
        const selected = symbols.slice(0, pairsCount);
        const deck = [...selected, ...selected];
        for (let i = deck.length - 1; i > 0; i--) {
            const j = Math.floor(Math.random() * (i + 1));
            [deck[i], deck[j]] = [deck[j], deck[i]];
        }
        return deck;
    }

    function setupBoard(deck, options = {}) {
        ui.setupPanel.style.display = 'none';
        ui.gameInfo.style.display = 'flex';
        ui.gridContainer.style.display = 'grid';
        size = deck.length || size;
        ui.gridContainer.className = `grid-container size-${size === 16 ? '4x4' : '6x6'}`;
        ui.gridContainer.innerHTML = '';

        cards = deck;
        flippedCards = [];
        matchedPairs = 0;
        player1Score = 0;
        player2Score = 0;
        currentPlayer = 1;
        lockBoard = false;

        if (mode === 'solo') {
            ui.scoreP2.style.display = 'none';
            ui.turnIndicator.style.display = 'none';
            ui.timer.style.display = 'block';
            // Reset, not a tally: the next round starts from zero pairs.
            ui.scoreP1.textContent = 'Pairs: 0';
            startTimer();
        } else {
            ui.scoreP2.style.display = 'block';
            ui.turnIndicator.style.display = 'block';
            ui.timer.style.display = 'none';
            updateScoreUI();
            updateTurnUI();
        }

        const displayLabels = options.labels || labels;
        cards.forEach((symbol, index) => {
            const cardElement = document.createElement('div');
            cardElement.className = 'card';
            cardElement.dataset.index = index;
            cardElement.dataset.symbol = symbol;
            cardElement.innerHTML = `
                <div class="card-face card-back">?</div>
                <div class="card-face card-front">${displayLabels[symbol] || symbol}</div>
            `;
            cardElement.addEventListener('click', () => onCardClick(index, cardElement));
            ui.gridContainer.appendChild(cardElement);
        });
    }

    function onCardClick(index, cardElement) {
        if (lockBoard) return;
        if (cardElement.classList.contains('flipped') || cardElement.classList.contains('matched')) return;
        if (mode === 'online') {
            if (currentPlayer !== myPlayerNum) {
                setStatus('Waiting for your turn.');
                return;
            }
            socket.emit('memory_flip_card', { room: roomId, index });
            return;
        }

        cardElement.classList.add('flipped');
        flippedCards.push({ index, element: cardElement, symbol: cards[index] });
        checkLocalMatch();
    }

    function checkLocalMatch() {
        if (flippedCards.length < 2) return;
        lockBoard = true;
        const [card1, card2] = flippedCards;
        const isMatch = card1.symbol === card2.symbol;
        setTimeout(() => {
            if (isMatch) {
                card1.element.classList.add('matched');
                card2.element.classList.add('matched');
                matchedPairs++;
                if (mode === 'solo') {
                    player1Score++;
                    ui.scoreP1.textContent = `Pairs: ${player1Score}`;
                } else {
                    if (currentPlayer === 1) player1Score++;
                    else player2Score++;
                    updateScoreUI();
                }
            } else {
                card1.element.classList.remove('flipped');
                card2.element.classList.remove('flipped');
                if (mode !== 'solo') currentPlayer = currentPlayer === 1 ? 2 : 1;
                updateTurnUI();
            }
            flippedCards = [];
            lockBoard = false;
            if (matchedPairs === cards.length / 2) showGameOver();
        }, 700);
    }

    function markMatched(indexes) {
        indexes.forEach((idx) => {
            const card = ui.gridContainer.children[idx];
            if (card) card.classList.add('flipped', 'matched');
        });
        matchedPairs = Math.floor(indexes.length / 2);
    }

    function updateScoreUI() {
        // Board score is always this round's pairs; the modal carries the
        // session tally so a round never reads as the whole game.
        ui.scoreP1.textContent = mode === 'solo' ? `Pairs: ${player1Score}` : `P1: ${player1Score}`;
        ui.scoreP2.textContent = `P2: ${player2Score}`;
    }

    // Arcade leaderboard submission, matching the other games' convention.
    function submitRoundScore(category, score, metadata = {}) {
        if (!score || score <= 0) return;
        let token = null;
        try {
            token = localStorage.getItem('ew_arcade_guest_token');
            if (!token) {
                token = 'gst_' + Math.random().toString(36).substring(2) + Date.now().toString(36);
                localStorage.setItem('ew_arcade_guest_token', token);
            }
        } catch (_) { return; }
        fetch('/api/games/leaderboard/submit', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                game: 'memory_match',
                category,
                score,
                metadata,
                guest_token: token
            })
        }).catch(() => {});
    }

    function updateTurnUI() {
        if (mode === 'online') {
            ui.turnIndicator.textContent = currentPlayer === myPlayerNum ? 'Your Turn' : 'Partner Turn';
        } else {
            ui.turnIndicator.textContent = `Player ${currentPlayer} Turn`;
        }
    }

    function startTimer() {
        timeElapsed = 0;
        ui.timer.textContent = 'Time: 0s';
        if (timerInterval) clearInterval(timerInterval);
        timerInterval = setInterval(() => {
            timeElapsed++;
            ui.timer.textContent = `Time: ${timeElapsed}s`;
        }, 1000);
    }

    function showGameOver() {
        if (timerInterval) clearInterval(timerInterval);
        ui.modal.style.display = 'flex';
        // Every round is a match on its own, exactly like the other games: the
        // pairs on the board decide this round's winner and that result is
        // submitted to the global leaderboard. `sessionWins` only keeps the
        // running tally for playing on in the same session.
        const roundWinner = player1Score === player2Score ? 0 : (player1Score > player2Score ? 1 : 2);

        if (mode === 'solo') {
            const key = `memoryBestTime_${size}`;
            const previous = Number(localStorage.getItem(key) || Infinity);
            const isNewBest = timeElapsed < previous;
            if (isNewBest) localStorage.setItem(key, String(timeElapsed));
            // Same leaderboard call as before; no-op on a zero or missing time.
            submitRoundScore('time', timeElapsed);
            sessionWins[1]++;
            ui.scoreP1.textContent = 'Pairs: 0';
            ui.winnerText.textContent = 'Round Complete';
            ui.statsText.innerHTML = `Time: ${timeElapsed}s<br>Best Time: ${isNewBest ? timeElapsed : previous}s`;
            if (ui.replayBtn) ui.replayBtn.textContent = 'Next Round';
            return;
        }

        if (roundWinner === 0) {
            sessionWins.ties++;
            ui.winnerText.textContent = 'Round Draw';
        } else {
            sessionWins[roundWinner]++;
            ui.winnerText.textContent = mode === 'online'
                ? (roundWinner === myPlayerNum ? 'You Win the Round' : 'Partner Wins the Round')
                : `Player ${roundWinner} Wins the Round`;
        }
        ui.statsText.textContent = `Pairs this round: ${player1Score} - ${player2Score}`;

        // Local pass-and-play never touches leaderboards. Online duels are ranked
        // server-side (see memory_card_result), so the client does not resubmit.
        if (ui.replayBtn) ui.replayBtn.textContent = 'Next Round';
        if (mode === 'online' && myPlayerNum === 1) {
            // Host can change board size before the next deal.
            ui.sizeSelect.disabled = false;
            ui.setupPanel.style.display = 'block';
            ui.startBtn.textContent = 'Deal New Board';
            ui.startBtn.disabled = false;
        }
    }

    function hideGameOver() {
        ui.modal.style.display = 'none';
    }

    function resetGame() {
        hideGameOver();
        if (mode === 'online' && socket && roomId && myPlayerNum === 1) {
            size = parseInt(ui.sizeSelect.value, 10) || 16;
            socket.emit('memory_start_game', { room: roomId, size });
            return;
        }
        if (mode === 'online') {
            ui.setupPanel.style.display = 'block';
            ui.startBtn.textContent = 'Waiting for Host…';
            ui.startBtn.disabled = true;
            setStatus('Waiting for host…');
            return;
        }
        ui.startBtn.textContent = sessionWins[1] || sessionWins[2] || sessionWins.ties ? 'Next Round' : 'Start Game';
        ui.startBtn.disabled = false;
        ui.sizeSelect.disabled = false;
        ui.setupPanel.style.display = 'block';
        ui.gameInfo.style.display = 'none';
        ui.gridContainer.style.display = 'none';
    }
});
