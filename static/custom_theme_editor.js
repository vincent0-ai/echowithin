/**
 * Shared Custom Coded Theme Editor & Starter Templates
 * Used by Share Settings and Note Creation.
 */
(function () {
    'use strict';

    const BIRTHDAY_TEMPLATE = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Happy Birthday</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    min-height: 100vh;
    background: #23232e;
    color: #f4f4f6;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    overflow-x: hidden;
    display: flex;
    flex-direction: column;
  }
  nav {
    position: relative;
    z-index: 10;
    display: flex;
    justify-content: center;
    gap: 0.75rem;
    padding: 1rem;
  }
  nav button {
    background: rgba(255,255,255,0.08);
    color: #d6d6e0;
    border: 1px solid rgba(255,255,255,0.14);
    padding: 0.45rem 1rem;
    border-radius: 999px;
    font-size: 0.85rem;
    cursor: pointer;
    transition: background 0.2s, color 0.2s;
  }
  nav button.active, nav button:hover {
    background: rgba(255,255,255,0.2);
    color: #fff;
  }
  main {
    position: relative;
    z-index: 5;
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 1.5rem;
  }
  .page { display: none; text-align: center; max-width: 560px; width: 100%; }
  .page.active { display: block; animation: fadeIn 0.35s ease; }
  @keyframes fadeIn { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }

  /* Cake */
  .cake-wrap { position: relative; width: 170px; margin: 0 auto 1.25rem; padding-top: 42px; }
  .candle {
    position: absolute; top: 0; transform: translateX(-50%);
    width: 8px; height: 34px; background: #fff; border-radius: 3px 3px 0 0; z-index: 3;
  }
  .candle::before {
    content: ""; position: absolute; top: 8px; left: 0; right: 0; height: 6px;
    background: #d9534f;
  }
  .flame {
    position: absolute; top: -15px; left: 50%; transform: translateX(-50%);
    width: 10px; height: 15px; border-radius: 50% 50% 50% 50% / 60% 60% 40% 40%;
    background: #ffd166;
    animation: flicker 1.4s ease-in-out infinite alternate;
    transition: transform 0.35s ease, opacity 0.35s ease;
  }
  .candle.out .flame { animation: none; transform: translateX(-50%) scale(0); opacity: 0; }
  @keyframes flicker {
    from { transform: translateX(-50%) scale(1); opacity: 0.9; }
    to { transform: translateX(-50%) scale(1.12); opacity: 1; }
  }
  .frosting {
    height: 16px; background: #fffdf7; border-radius: 8px 8px 4px 4px;
    position: relative; z-index: 2;
  }
  .layer { height: 16px; background: #9c8679; border-bottom: 2px solid #7f6b5f; }
  .plate { height: 5px; width: 190px; margin-left: -10px; background: #f4f4f6; border-radius: 4px; }

  h1 { font-weight: 600; font-size: 2.4rem; letter-spacing: 0.2px; margin-bottom: 0.35rem; }
  .recipient { font-weight: 600; color: #f2f1e1; font-size: 1.2rem; margin-bottom: 1.25rem; }
  .wish-btn {
    background: #d8bf5a; color: #23232e; border: none; border-radius: 999px;
    padding: 0.7rem 1.5rem; font-size: 0.95rem; font-weight: 700; cursor: pointer;
    transition: background 0.2s;
  }
  .wish-btn:hover { background: #e5cf7d; }
  .wish-btn:focus-visible, nav button:focus-visible {
    outline: 3px solid #ffffff; outline-offset: 2px;
  }
  .wish-status { margin-top: 0.85rem; color: #d8bf5a; font-weight: 600; font-size: 1.05rem; }
  .wish-form { text-align: left; max-width: 420px; margin: 1rem auto 0; }
  .wish-form label { display: block; font-weight: 600; margin-bottom: 0.4rem; }
  .wish-form textarea {
    width: 100%; background: rgba(255,255,255,0.08);
    border: 1px solid rgba(255,255,255,0.18); border-radius: 10px;
    color: #ffffff; padding: 0.7rem; font: inherit;
  }
  .wish-form textarea:focus-visible { outline: 3px solid #ffffff; outline-offset: 2px; }
  .wish-note { color: #c9c9d6; font-size: 0.85rem; margin-top: 0.4rem; }
  .wish-error { color: #f2b8b5; margin-top: 0.5rem; font-weight: 600; }
  .wish-actions { display: flex; gap: 0.5rem; justify-content: center; margin-top: 0.8rem; }
  .wish-cancel-btn {
    background: transparent; color: #d6d6e0; border: 1px solid rgba(255,255,255,0.2);
    border-radius: 999px; padding: 0.7rem 1.2rem; font-size: 0.95rem; cursor: pointer;
  }
  .wish-cancel-btn:hover { background: rgba(255,255,255,0.12); color: #fff; }
  .wish-cancel-btn:focus-visible { outline: 3px solid #ffffff; outline-offset: 2px; }
  .wish-list { display: grid; gap: 0.75rem; }
  .wish-lead { font-size: 1.08rem; }
  .card {
    background: rgba(255,255,255,0.06);
    border: 1px solid rgba(255,255,255,0.12);
    border-radius: 12px;
    padding: 1.25rem;
    line-height: 1.65;
    text-align: left;
    color: #e6e6ef;
    white-space: pre-wrap;
  }

  /* Balloons & confetti: static markup so they paint with the page, not after JS runs */
  .scene {
    position: fixed; inset: 0; overflow: hidden; pointer-events: none; z-index: 1;
  }
  .balloon-float {
    position: absolute; bottom: -140px; animation: floatUp linear infinite;
    will-change: transform;
  }
  .balloon {
    position: relative; border-radius: 50% 50% 50% 50% / 55% 55% 45% 45%;
    opacity: 0.9; animation: sway 2.6s ease-in-out infinite alternate;
  }
  .balloon::before {
    content: ""; position: absolute; bottom: -6px; left: 50%;
    width: 9px; height: 7px; transform: translateX(-50%);
    background: var(--c, #d8bf5a); clip-path: polygon(50% 100%, 0 0, 100% 0);
  }
  .balloon::after {
    content: ""; position: absolute; bottom: -48px; left: 50%; width: 1px; height: 42px;
    background: rgba(255,255,255,0.35);
  }
  @keyframes floatUp {
    from { transform: translate3d(0, 0, 0); }
    to { transform: translate3d(0, -130vh, 0); }
  }
  @keyframes sway {
    from { transform: translateX(-6px) rotate(-3deg); }
    to { transform: translateX(6px) rotate(3deg); }
  }
  .confetti {
    position: absolute; width: 6px; height: 6px; top: -12px; opacity: 0.75;
    animation: fall linear infinite; will-change: transform;
  }
  @keyframes fall {
    to { transform: translateY(112vh) rotate(360deg); }
  }
  .burst-piece {
    position: fixed; width: 7px; height: 10px; z-index: 20; pointer-events: none;
    animation: burst 0.95s cubic-bezier(0.17, 0.84, 0.44, 1) forwards;
  }
  @keyframes burst {
    to { transform: translate(var(--tx, 0), var(--ty, 0)) rotate(var(--rot, 0deg)); opacity: 0; }
  }
  @media (prefers-reduced-motion: reduce) {
    .balloon-float, .balloon, .confetti, .flame { animation: none; }
    .burst-piece { display: none; }
  }
</style>
</head>
<body>
  <nav aria-label="Birthday sections">
    <button type="button" class="active" data-page="home" aria-selected="true">Celebration</button>
    <button type="button" data-page="message" aria-selected="false">Personal Note</button>
    <button type="button" data-page="wishes" aria-selected="false">Wishes</button>
  </nav>

  <main>
    <section id="page-home" class="page active">
      <div class="cake-wrap" aria-hidden="true">
        <div class="candle" style="left:28%"><div class="flame"></div></div>
        <div class="candle" style="left:50%"><div class="flame"></div></div>
        <div class="candle" style="left:72%"><div class="flame"></div></div>
        <div class="frosting"></div>
        <div class="layer"></div>
        <div class="layer"></div>
        <div class="plate"></div>
      </div>
      <h1>happy birthday!</h1>
      <p class="recipient">Stella</p>
      <button type="button" id="make-wish-btn" class="wish-btn" aria-expanded="false" aria-controls="wish-form">Make a wish</button>
      <form id="wish-form" class="wish-form" hidden>
        <label for="wish-input">Your wish for this year</label>
        <textarea id="wish-input" rows="3" maxlength="500"></textarea>
        <p class="wish-note">Only the note owner can see this.</p>
        <p id="wish-error" class="wish-error" role="alert" hidden></p>
        <div class="wish-actions">
          <button type="submit" id="wish-send-btn" class="wish-btn">Send my wish</button>
          <button type="button" id="wish-cancel-btn" class="wish-cancel-btn">Cancel</button>
        </div>
      </form>
      <p id="wish-status" class="wish-status" role="status" hidden></p>
    </section>

    <section id="page-message" class="page">
      <div class="card" id="note-body">Wishing you a year filled with joy and memorable moments.</div>
    </section>

    <section id="page-wishes" class="page">
      <div class="wish-list">
        <p class="card wish-lead">May the year ahead be gentle with you: good health, quiet confidence, and time for the people and things you love.</p>
        <p class="card">Work that matters, and weekends that actually feel like rest.</p>
        <p class="card">At least one adventure this year you will still be talking about years from now.</p>
      </div>
    </section>
  </main>

  <div class="scene" aria-hidden="true">
    <div class="balloon-float" style="left:11%;animation-duration:13s;animation-delay:-4s;"><div class="balloon" style="--c:#d8bf5a;background:#d8bf5a;width:44px;height:54px;"></div></div>
    <div class="balloon-float" style="left:24%;animation-duration:11s;animation-delay:-9s;"><div class="balloon" style="--c:#99c4e6;background:#99c4e6;width:38px;height:47px;animation-delay:-1s;"></div></div>
    <div class="balloon-float" style="left:39%;animation-duration:15s;animation-delay:-2s;"><div class="balloon" style="--c:#f2f1e1;background:#f2f1e1;width:34px;height:42px;animation-delay:-0.6s;"></div></div>
    <div class="balloon-float" style="left:58%;animation-duration:12s;animation-delay:-7s;"><div class="balloon" style="--c:#d8bf5a;background:#d8bf5a;width:40px;height:49px;animation-delay:-1.8s;"></div></div>
    <div class="balloon-float" style="left:71%;animation-duration:14s;animation-delay:-5s;"><div class="balloon" style="--c:#99c4e6;background:#99c4e6;width:46px;height:56px;"></div></div>
    <div class="balloon-float" style="left:85%;animation-duration:10s;animation-delay:-10s;"><div class="balloon" style="--c:#f2f1e1;background:#f2f1e1;width:36px;height:44px;animation-delay:-2.2s;"></div></div>
    <div class="confetti" style="left:6%;background:#d8bf5a;animation-duration:7s;animation-delay:-2s;"></div>
    <div class="confetti" style="left:14%;background:#99c4e6;animation-duration:9s;animation-delay:-6s;"></div>
    <div class="confetti" style="left:22%;background:#f2f1e1;animation-duration:6s;animation-delay:-4s;"></div>
    <div class="confetti" style="left:31%;background:#7d7d8e;animation-duration:10s;animation-delay:-1s;"></div>
    <div class="confetti" style="left:40%;background:#d8bf5a;animation-duration:8s;animation-delay:-5s;"></div>
    <div class="confetti" style="left:48%;background:#99c4e6;animation-duration:7s;animation-delay:-3s;"></div>
    <div class="confetti" style="left:56%;background:#f2f1e1;animation-duration:11s;animation-delay:-8s;"></div>
    <div class="confetti" style="left:64%;background:#d8bf5a;animation-duration:6.5s;animation-delay:-0.5s;"></div>
    <div class="confetti" style="left:72%;background:#7d7d8e;animation-duration:9s;animation-delay:-4.5s;"></div>
    <div class="confetti" style="left:80%;background:#99c4e6;animation-duration:8s;animation-delay:-2.5s;"></div>
    <div class="confetti" style="left:88%;background:#f2f1e1;animation-duration:10s;animation-delay:-7s;"></div>
    <div class="confetti" style="left:95%;background:#d8bf5a;animation-duration:7s;animation-delay:-1.5s;"></div>
  </div>

  <script>
    (function () {
      var noteEl = document.getElementById('note-body');
      if (noteEl && window.ECHOWITHIN_NOTE && window.ECHOWITHIN_NOTE.content) {
        noteEl.textContent = window.ECHOWITHIN_NOTE.content;
      }

      var btns = document.querySelectorAll('nav button[data-page]');
      var pages = document.querySelectorAll('.page');
      btns.forEach(function (btn) {
        btn.addEventListener('click', function () {
          var target = btn.getAttribute('data-page');
          btns.forEach(function (b) {
            b.classList.toggle('active', b === btn);
            b.setAttribute('aria-selected', String(b === btn));
          });
          pages.forEach(function (p) { p.classList.toggle('active', p.id === 'page-' + target); });
        });
      });

      // Firefox can leave a CSS timeline frozen until a resize or focus change;
      // restarting after paint (keeping negative delays) starts balloons mid-flight.
      function restartAmbient() {
        document.querySelectorAll('.balloon-float, .confetti').forEach(function (el) {
          var dur = el.style.animationDuration;
          var delay = el.style.animationDelay;
          el.style.animation = 'none';
          void el.offsetWidth;
          el.style.animation = '';
          if (dur) el.style.animationDuration = dur;
          if (delay) el.style.animationDelay = delay;
        });
      }
      function scheduleRestart() {
        requestAnimationFrame(function () { requestAnimationFrame(restartAmbient); });
      }
      scheduleRestart();
      window.addEventListener('load', scheduleRestart);
      window.addEventListener('pageshow', scheduleRestart);
      document.addEventListener('visibilitychange', function () {
        if (!document.hidden) scheduleRestart();
      });

      var wishBtn = document.getElementById('make-wish-btn');
      var wishForm = document.getElementById('wish-form');
      var wishInput = document.getElementById('wish-input');
      var wishSendBtn = document.getElementById('wish-send-btn');
      var wishCancelBtn = document.getElementById('wish-cancel-btn');
      var wishStatus = document.getElementById('wish-status');
      var wishError = document.getElementById('wish-error');
      var wishAttempt = 0;
      var wishTimer = null;

      function showWishError(msg) {
        if (!wishError) return;
        wishError.textContent = msg || '';
        wishError.hidden = !msg;
      }
      function setCandlesOut(out) {
        document.querySelectorAll('.candle').forEach(function (c) { c.classList.toggle('out', out); });
      }
      function finishWish(ok, errorKey) {
        if (wishSendBtn) {
          wishSendBtn.disabled = false;
          wishSendBtn.removeAttribute('aria-busy');
          wishSendBtn.textContent = 'Send my wish';
        }
        if (ok) {
          if (wishForm) wishForm.hidden = true;
          if (wishBtn) wishBtn.hidden = true;
          showWishError('');
          if (wishStatus) {
            wishStatus.textContent = 'Your wish is received. Thanks for your response.';
            wishStatus.hidden = false;
          }
          return;
        }
        var msg = "Your wish didn't send. Try again.";
        if (errorKey === 'expired') msg = "This link has expired, so your wish can't be sent.";
        else if (errorKey === 'access_code') msg = 'Enter the access code first, then send your wish again.';
        else if (errorKey === 'locked') msg = "This wish isn't open yet.";
        else if (errorKey === 'unavailable') msg = 'This link is no longer available.';
        showWishError(msg);
      }
      window.addEventListener('message', function (e) {
        if (e.source !== window.parent) return;
        var d = e.data;
        if (!d || d.type !== 'echowithin:birthday-wish-ack' || d.id !== wishAttempt) return;
        clearTimeout(wishTimer);
        finishWish(!!d.ok, d.error || '');
      });

      function burstConfetti() {
        if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
        var wrap = document.querySelector('.cake-wrap');
        if (!wrap) return;
        var r = wrap.getBoundingClientRect();
        var cx = r.left + r.width / 2;
        var cy = r.top + 12;
        var colors = ['#d8bf5a', '#99c4e6', '#f2f1e1', '#d9534f'];
        for (var i = 0; i < 36; i++) {
          var piece = document.createElement('div');
          piece.className = 'burst-piece';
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

      if (wishBtn && wishForm && wishInput && wishSendBtn && wishStatus) {
        wishBtn.addEventListener('click', function () {
          wishForm.hidden = false;
          wishBtn.hidden = true;
          wishBtn.setAttribute('aria-expanded', 'true');
          wishInput.focus();
        });
        if (wishCancelBtn) {
          wishCancelBtn.addEventListener('click', function () {
            wishForm.hidden = true;
            wishBtn.hidden = false;
            wishBtn.setAttribute('aria-expanded', 'false');
            setCandlesOut(false);
            showWishError('');
          });
        }
        wishForm.addEventListener('submit', function (ev) {
          ev.preventDefault();
          var text = wishInput.value.trim();
          if (!text) {
            showWishError('Write your wish first.');
            wishInput.focus();
            return;
          }
          if (window.parent === window) {
            showWishError('Open this page from your shared link to send your wish.');
            return;
          }
          showWishError('');
          wishStatus.hidden = true;
          setCandlesOut(true);
          burstConfetti();
          wishAttempt += 1;
          var attempt = wishAttempt;
          wishSendBtn.disabled = true;
          wishSendBtn.setAttribute('aria-busy', 'true');
          wishSendBtn.textContent = 'Sending';
          var nameEl = document.querySelector('.recipient');
          window.parent.postMessage({
            type: 'echowithin:birthday-wish',
            id: attempt,
            text: text.slice(0, 500),
            wish_for: nameEl ? nameEl.textContent.trim().slice(0, 80) : ''
          }, '*');
          clearTimeout(wishTimer);
          wishTimer = setTimeout(function () {
            if (wishAttempt === attempt) finishWish(false, '');
          }, 10000);
        });
      }
    })();
  </script>
</body>
</html>`;

    const MULTIPAGE_TEMPLATE = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Interactive Note Site</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: Georgia, "Times New Roman", serif;
    background: #faf5f0;
    color: #2b1e16;
    min-height: 100vh;
    display: flex;
    flex-direction: column;
  }
  header {
    padding: 1rem 1.5rem;
    border-bottom: 1px solid #e4d8cc;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.75rem;
  }
  .brand { font-weight: 700; font-size: 1rem; color: #3e2217; }
  .tabs { display: flex; gap: 0.5rem; }
  .tabs button {
    background: transparent;
    border: 1px solid #d7c7b8;
    color: #3e2217;
    padding: 0.35rem 0.85rem;
    border-radius: 6px;
    cursor: pointer;
    font-size: 0.85rem;
  }
  .tabs button.active { background: #3e2217; color: #fff; border-color: #3e2217; }
  main {
    flex: 1;
    max-width: 680px;
    width: 100%;
    margin: 2rem auto;
    padding: 0 1.25rem;
  }
  .section { display: none; }
  .section.active { display: block; }
  h1 { font-size: 1.75rem; margin-bottom: 0.75rem; color: #3e2217; }
  p { line-height: 1.7; margin-bottom: 1rem; white-space: pre-wrap; }
</style>
</head>
<body>
  <header>
    <div class="brand">Shared Collection</div>
    <div class="tabs">
      <button type="button" class="active" data-tab="intro">Intro</button>
      <button type="button" data-tab="letter">Letter</button>
      <button type="button" data-tab="details">Details</button>
    </div>
  </header>
  <main>
    <section id="tab-intro" class="section active">
      <h1>Welcome</h1>
      <p>Use the navigation buttons above to move through each section of this note.</p>
    </section>
    <section id="tab-letter" class="section">
      <h1>The Note</h1>
      <p id="note-content">Your note content will appear here.</p>
    </section>
    <section id="tab-details" class="section">
      <h1>Reference &amp; Details</h1>
      <p id="note-ref">No reference attached.</p>
    </section>
  </main>
  <script>
    (function () {
      var note = window.ECHOWITHIN_NOTE || {};
      if (note.content) document.getElementById('note-content').textContent = note.content;
      if (note.reference) document.getElementById('note-ref').textContent = note.reference;
      var btns = document.querySelectorAll('.tabs button');
      var secs = document.querySelectorAll('.section');
      btns.forEach(function (b) {
        b.addEventListener('click', function () {
          var t = b.getAttribute('data-tab');
          btns.forEach(function (x) { x.classList.toggle('active', x === b); });
          secs.forEach(function (s) { s.classList.toggle('active', s.id === 'tab-' + t); });
        });
      });
    })();
  </script>
</body>
</html>`;

    const BLANK_TEMPLATE = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body { font-family: system-ui, sans-serif; padding: 2rem; background: #1e1e26; color: #f4f4f6; }
  h1 { font-size: 1.5rem; margin-bottom: 0.75rem; }
  pre { white-space: pre-wrap; line-height: 1.6; }
</style>
</head>
<body>
  <h1>Custom Note Site</h1>
  <pre id="content"></pre>
  <script>
    var note = window.ECHOWITHIN_NOTE || {};
    document.getElementById('content').textContent = note.content || 'Hello from your custom coded theme.';
  </script>
</body>
</html>`;

    window.CUSTOM_THEME_TEMPLATES = {
        birthday: BIRTHDAY_TEMPLATE,
        multipage: MULTIPAGE_TEMPLATE,
        blank: BLANK_TEMPLATE
    };

    window.initCustomThemeEditor = function (opts) {
        const textarea = document.getElementById(opts.textareaId);
        const charCount = opts.charCountId ? document.getElementById(opts.charCountId) : null;
        const previewBtn = opts.previewBtnId ? document.getElementById(opts.previewBtnId) : null;
        const previewWrap = opts.previewWrapId ? document.getElementById(opts.previewWrapId) : null;
        const previewFrame = opts.previewFrameId ? document.getElementById(opts.previewFrameId) : null;
        const maxChars = opts.maxChars || 100000;

        if (!textarea) return;

        function updateCount() {
            if (!charCount) return;
            charCount.textContent = textarea.value.length.toLocaleString() + ' / ' + maxChars.toLocaleString();
        }

        function refreshPreview() {
            if (!previewFrame) return;
            previewFrame.srcdoc = textarea.value || '<p style="font-family:sans-serif;padding:1rem;color:#666;">No code yet.</p>';
        }

        textarea.addEventListener('input', updateCount);
        textarea.addEventListener('keydown', function (e) {
            if (e.key === 'Tab') {
                e.preventDefault();
                const start = textarea.selectionStart;
                const end = textarea.selectionEnd;
                textarea.value = textarea.value.substring(0, start) + '  ' + textarea.value.substring(end);
                textarea.selectionStart = textarea.selectionEnd = start + 2;
                updateCount();
            }
        });

        if (opts.templateContainerId) {
            const container = document.getElementById(opts.templateContainerId);
            if (container) {
                container.querySelectorAll('[data-template]').forEach(function (btn) {
                    btn.addEventListener('click', function () {
                        const key = btn.getAttribute('data-template');
                        if (window.CUSTOM_THEME_TEMPLATES[key]) {
                            textarea.value = window.CUSTOM_THEME_TEMPLATES[key];
                            updateCount();
                            if (previewWrap && previewWrap.style.display !== 'none') {
                                refreshPreview();
                            }
                        }
                    });
                });
            }
        }

        if (previewBtn && previewWrap && previewFrame) {
            previewBtn.addEventListener('click', function () {
                const isHidden = previewWrap.style.display === 'none';
                if (isHidden) {
                    refreshPreview();
                    previewWrap.style.display = 'block';
                    previewBtn.textContent = 'Hide Preview';
                } else {
                    previewWrap.style.display = 'none';
                    previewBtn.textContent = 'Preview Site';
                }
            });
        }

        updateCount();
    };
})();
