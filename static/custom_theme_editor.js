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
  .cake-wrap { position: relative; width: 140px; margin: 0 auto 1.25rem; padding-top: 38px; }
  .candle {
    position: absolute; top: 0; left: 50%; transform: translateX(-50%);
    width: 8px; height: 32px; background: #fff; border-radius: 3px 3px 0 0;
  }
  .candle::before {
    content: ""; position: absolute; top: 8px; left: 0; right: 0; height: 6px;
    background: #d9534f;
  }
  .flame {
    position: absolute; top: -14px; left: 50%; transform: translateX(-50%);
    width: 10px; height: 14px; border-radius: 50% 50% 50% 50% / 60% 60% 40% 40%;
    background: #ffd166;
    box-shadow: 0 0 18px 6px rgba(255, 209, 102, 0.45);
    animation: flicker 1.4s ease-in-out infinite alternate;
  }
  @keyframes flicker {
    from { transform: translateX(-50%) scale(1); opacity: 0.9; }
    to { transform: translateX(-50%) scale(1.12); opacity: 1; }
  }
  .frosting {
    height: 16px; background: #fffdf7; border-radius: 8px 8px 4px 4px;
    position: relative; z-index: 2;
  }
  .layer { height: 16px; background: #9c8679; border-bottom: 2px solid #7f6b5f; }
  .plate { height: 5px; width: 160px; margin-left: -10px; background: #f4f4f6; border-radius: 4px; }

  h1 { font-weight: 300; font-style: italic; font-size: 2.1rem; letter-spacing: 0.5px; margin-bottom: 0.35rem; }
  .recipient { font-style: italic; color: #b8b8c7; font-size: 1.05rem; margin-bottom: 1.25rem; }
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

  /* Balloons & confetti */
  .balloon {
    position: fixed; bottom: -120px; width: 42px; height: 52px; border-radius: 50%;
    opacity: 0.88; z-index: 1; animation: floatUp linear infinite;
  }
  .balloon::after {
    content: ""; position: absolute; bottom: -42px; left: 50%; width: 1px; height: 42px;
    background: rgba(255,255,255,0.35);
  }
  @keyframes floatUp {
    from { transform: translateY(0); }
    to { transform: translateY(-125vh); }
  }
  .confetti {
    position: fixed; width: 6px; height: 6px; top: -10px; opacity: 0.7; z-index: 1;
    animation: fall linear infinite;
  }
  @keyframes fall {
    to { transform: translateY(110vh) rotate(360deg); }
  }
</style>
</head>
<body>
  <nav>
    <button type="button" class="active" data-page="home">Celebration</button>
    <button type="button" data-page="message">Personal Note</button>
    <button type="button" data-page="wishes">Wishes</button>
  </nav>

  <main>
    <section id="page-home" class="page active">
      <div class="cake-wrap">
        <div class="candle"><div class="flame"></div></div>
        <div class="frosting"></div>
        <div class="layer"></div>
        <div class="layer"></div>
        <div class="plate"></div>
      </div>
      <h1>happy birthday!</h1>
      <p class="recipient">Stella</p>
    </section>

    <section id="page-message" class="page">
      <div class="card" id="note-body">Wishing you a year filled with joy and memorable moments.</div>
    </section>

    <section id="page-wishes" class="page">
      <div class="card">
        <strong>Three wishes for the year ahead:</strong>
        <br><br>1. Quiet mornings and meaningful work.
        <br>2. Adventures worth remembering.
        <br>3. Good health and laughter with people you love.
      </div>
    </section>
  </main>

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
          btns.forEach(function (b) { b.classList.toggle('active', b === btn); });
          pages.forEach(function (p) { p.classList.toggle('active', p.id === 'page-' + target); });
        });
      });

      var balloonColors = ['#d8bf5a', '#99c4e6', '#f2f1e1'];
      balloonColors.forEach(function (c, i) {
        var b = document.createElement('div');
        b.className = 'balloon';
        b.style.background = c;
        b.style.left = (15 + i * 32) + '%';
        b.style.animationDuration = (11 + i * 2.5) + 's';
        b.style.animationDelay = (-i * 3) + 's';
        document.body.appendChild(b);
      });

      var confettiColors = ['#d8bf5a', '#99c4e6', '#f2f1e1', '#7d7d8e'];
      for (var i = 0; i < 28; i++) {
        var dot = document.createElement('div');
        dot.className = 'confetti';
        dot.style.background = confettiColors[i % confettiColors.length];
        dot.style.left = (Math.random() * 100) + '%';
        dot.style.animationDuration = (5 + Math.random() * 6) + 's';
        dot.style.animationDelay = (-Math.random() * 8) + 's';
        document.body.appendChild(dot);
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
