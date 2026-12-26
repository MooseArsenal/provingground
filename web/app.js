// Proving Ground: single-page UI. Everything is rendered with textContent;
// no HTML is ever built from server or learner text.
(function () {
  'use strict';

  var root = document.getElementById('app');
  var TOKEN_KEY = 'provingground-token';
  var drafts = {};   // unsaved editor text, kept while moving between tabs

  // ── helpers ────────────────────────────────────────────────────
  function el(tag, attrs, kids) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) return;
      if (k === 'class') node.className = v;
      else if (k === 'text') node.textContent = v;
      else if (k.slice(0, 2) === 'on') node.addEventListener(k.slice(2), v);
      else if (k === 'value') node.value = v;
      else if (k === 'checked' || k === 'disabled' || k === 'open') node[k] = !!v;
      else node.setAttribute(k, v === true ? '' : v);
    });
    [].concat(kids || []).forEach(function (kid) {
      if (kid === null || kid === undefined || kid === false) return;
      node.appendChild(typeof kid === 'string' ? document.createTextNode(kid) : kid);
    });
    return node;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }
  function token() { try { return sessionStorage.getItem(TOKEN_KEY) || ''; } catch (e) { return ''; } }

  function api(method, path, body) {
    var headers = { 'Content-Type': 'application/json' };
    if (token()) headers.Authorization = 'Bearer ' + token();
    var opts = { method: method, headers: headers, credentials: 'same-origin' };
    if (method !== 'GET') opts.body = JSON.stringify(body || {});
    return fetch(path, opts).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (res.status === 401) { askToken(); throw new Error('Access token required'); }
        if (!res.ok) {
          var detail = data && data.detail;
          if (Array.isArray(detail)) detail = detail.map(function (d) { return d.msg; }).join('; ');
          throw new Error(detail || ('Request failed (' + res.status + ')'));
        }
        return data;
      });
    });
  }

  function notice(kind, text) { return el('div', { class: 'notice ' + kind, role: kind === 'error' ? 'alert' : 'status', text: text }); }
  function dots(n) {
    var wrap = el('span', { class: 'dots', title: 'Difficulty ' + n + ' of 3', 'aria-label': 'Difficulty ' + n + ' of 3' });
    for (var i = 1; i <= 3; i++) wrap.appendChild(i <= n ? document.createTextNode('●') : el('i', { text: '●' }));
    return wrap;
  }
  function editor(key, initial, tall) {
    var ta = el('textarea', {
      class: 'code' + (tall ? ' tall' : ''), spellcheck: 'false', autocomplete: 'off',
      autocapitalize: 'off', 'aria-label': 'Editor', value: drafts[key] !== undefined ? drafts[key] : initial,
      oninput: function () { drafts[key] = ta.value; },
      onkeydown: function (ev) {       // Tab inserts two spaces; Escape releases focus for keyboard users
        if (ev.key === 'Tab' && !ev.shiftKey && !ev.ctrlKey && !ev.altKey) {
          ev.preventDefault();
          var s = ta.selectionStart;
          ta.value = ta.value.slice(0, s) + '  ' + ta.value.slice(ta.selectionEnd);
          ta.selectionStart = ta.selectionEnd = s + 2;
          drafts[key] = ta.value;
        } else if (ev.key === 'Escape') { ta.blur(); }
      }
    });
    return ta;
  }
  function busy(button, promise) {
    button.disabled = true;
    return promise.then(function (v) { button.disabled = false; return v; },
      function (e) { button.disabled = false; throw e; });
  }
  function hintBox(shown, total, fetchNext) {
    var list = el('ol', { class: 'hints' }, shown.map(function (h) { return el('li', { text: h }); }));
    var count = shown.length;
    var msg = el('span', { class: 'muted small' });
    var btn = el('button', { class: 'btn sm', type: 'button' });
    function label() {
      btn.textContent = count < total ? 'Show a hint (' + (total - count) + ' left, −20 points)' : 'No more hints';
      btn.disabled = count >= total;
    }
    btn.addEventListener('click', function () {
      busy(btn, fetchNext()).then(function (r) {
        count = r.number; list.appendChild(el('li', { text: r.hint })); label();
      }).catch(function (e) { msg.textContent = e.message; label(); });
    });
    label();
    return el('div', { class: 'stack' }, [count || total ? list : null, el('div', { class: 'row' }, [btn, msg])]);
  }

  // ── shell ──────────────────────────────────────────────────────
  var scoreEl = el('span', { class: 'score' });
  var main = el('main', { id: 'main', tabindex: '-1' });
  var navButtons = {};

  function shell() {
    clear(root);
    var themeBtn = el('button', {
      class: 'btn sm theme-toggle', type: 'button', 'aria-label': 'Switch between light and dark',
      text: window.pgTheme.current() === 'dark' ? 'Light' : 'Dark',
      onclick: function () { themeBtn.textContent = window.pgTheme.toggle() === 'dark' ? 'Light' : 'Dark'; }
    });
    var nav = el('nav', { class: 'nav', 'aria-label': 'Sections' });
    [['#/', 'Range'], ['#/sandbox', 'Policy sandbox']].forEach(function (item) {
      var b = el('button', { type: 'button', text: item[1], onclick: function () { location.hash = item[0]; } });
      navButtons[item[0]] = b; nav.appendChild(b);
    });
    root.appendChild(el('header', { class: 'topbar' }, [
      el('div', { class: 'brand' }, [el('img', { src: 'favicon.svg', alt: '' }), 'Proving Ground']),
      nav, el('span', { class: 'spacer' }), scoreEl, themeBtn
    ]));
    root.appendChild(main);
  }
  function setNav(hash) {
    Object.keys(navButtons).forEach(function (k) {
      if (k === hash) navButtons[k].setAttribute('aria-current', 'page'); else navButtons[k].removeAttribute('aria-current');
    });
  }
  function setScore(score) { scoreEl.textContent = score ? score.earned + ' / ' + score.total + ' points' : ''; }
  function refreshScore() { api('GET', '/api/overview').then(function (o) { setScore(o.score); }).catch(function () {}); }

  function askToken() {
    clear(main);
    var input = el('input', { type: 'password', autocomplete: 'off', 'aria-label': 'Access token' });
    var form = el('form', { class: 'panel stack', onsubmit: function (ev) {
      ev.preventDefault();
      try { sessionStorage.setItem(TOKEN_KEY, input.value.trim()); } catch (e) { /* ignore */ }
      route();
    } }, [
      el('h2', { text: 'Access token' }),
      el('p', { class: 'muted', text: 'This Proving Ground was started with PROVINGGROUND_ACCESS_TOKEN. Enter that value to continue. It is kept for this browser tab only.' }),
      input, el('div', {}, [el('button', { class: 'btn primary', type: 'submit', text: 'Continue' })])
    ]);
    main.appendChild(el('div', { class: 'login-wrap' }, [el('div', { class: 'login' }, [form])]));
    input.focus();
  }

  // ── range (home) ───────────────────────────────────────────────
  // First-run cue on the range: points at the easiest scenario and puzzle.
  // Shown only while no points are earned; dismissing it is remembered in
  // this browser and nothing is sent to the server.
  var START_KEY = 'provingground-start-hidden';
  function startHidden() { try { return localStorage.getItem(START_KEY) === '1'; } catch (e) { return false; } }
  function easiest(list) {
    return list.slice().sort(function (a, b) { return a.difficulty - b.difficulty; })[0];
  }
  function startHere(o) {
    if (startHidden() || (o.score && o.score.earned > 0)) return null;
    var s = easiest(o.scenarios), p = easiest(o.puzzles);
    if (!s && !p) return null;
    function step(label, text, hash) {
      return el('li', {}, [
        el('button', { class: 'btn link', type: 'button', text: label, onclick: function () { location.hash = hash; } }),
        el('span', { class: 'small muted', text: text })
      ]);
    }
    var panel = el('section', { class: 'panel start-here', 'aria-label': 'Start here' });
    var hide = el('button', { class: 'btn sm', type: 'button', text: 'Hide this', onclick: function () {
      try { localStorage.setItem(START_KEY, '1'); } catch (e) { /* hidden for this page view only */ }
      panel.parentNode.removeChild(panel);
    } });
    panel.appendChild(el('div', { class: 'row' }, [el('h2', { text: 'First time on the range? Start here' }), el('span', { class: 'spacer' }), hide]));
    panel.appendChild(el('p', { class: 'small muted', text: 'Every scenario has three stages: read the workload as an attacker would, write a detection, then fix the manifest. Hints are there if you get stuck.' }));
    var steps = [];
    if (s) steps.push(step('Begin with \u201c' + s.title + '\u201d', 'The gentlest Kubernetes scenario. Its briefing explains what you are looking at.', '#/scenario/' + s.id));
    if (p) steps.push(step('Or try \u201c' + p.title + '\u201d', 'The gentlest identity puzzle, if IAM or RBAC is what you came for.', '#/puzzle/' + p.id));
    steps.push(step('Experiment in the policy sandbox', 'Paste a policy and ask what it allows. Nothing there is scored.', '#/sandbox'));
    panel.appendChild(el('ol', {}, steps));
    return panel;
  }

  function viewRange() {
    setNav('#/');
    clear(main).appendChild(el('p', { class: 'muted', text: 'Loading…' }));
    api('GET', '/api/overview').then(function (o) {
      setScore(o.score);
      clear(main);
      main.appendChild(el('div', { class: 'page-head' }, [el('div', {}, [
        el('h1', { text: 'The range' }),
        el('p', { text: 'Each scenario is a misconfigured workload. Read it the way an attacker would, write a detection that catches the abuse, then fix the manifest. The identity puzzles train the same instinct for IAM and RBAC. Everything runs on this machine; nothing here touches a real cluster or cloud account.' })
      ])]));
      var cue = startHere(o);
      if (cue) main.appendChild(cue);
      main.appendChild(el('div', { class: 'section-title' }, [el('h2', { text: 'Kubernetes scenarios' }), el('span', { text: 'recon, detect, fix' })]));
      main.appendChild(el('div', { class: 'cards' }, o.scenarios.map(function (s) {
        return el('button', { class: 'card', type: 'button', onclick: function () { location.hash = '#/scenario/' + s.id; } }, [
          el('div', { class: 'row' }, [dots(s.difficulty), el('span', { class: 'spacer' }), el('span', { class: 'small muted', text: s.points + ' / ' + s.max_points })]),
          el('h3', { text: s.title }), el('p', { text: s.summary }),
          el('div', { class: 'foot' }, ['recon', 'detect', 'fix'].map(function (st) {
            return el('span', { class: 'tag ' + (s.stages[st] ? 'done' : 'todo'), text: (s.stages[st] ? '✓ ' : '') + st });
          }).concat(s.attack.slice(0, 2).map(function (a) { return el('span', { class: 'tag', title: a.name, text: a.id }); })))
        ]);
      })));
      main.appendChild(el('div', { class: 'section-title' }, [el('h2', { text: 'Identity puzzles' }), el('span', { text: 'cloud IAM and Kubernetes RBAC' })]));
      main.appendChild(el('div', { class: 'cards' }, o.puzzles.map(function (p) {
        return el('button', { class: 'card', type: 'button', onclick: function () { location.hash = '#/puzzle/' + p.id; } }, [
          el('div', { class: 'row' }, [dots(p.difficulty), el('span', { class: 'spacer' }), el('span', { class: 'small muted', text: p.points + ' / ' + p.max_points })]),
          el('h3', { text: p.title }), el('p', { text: p.summary }),
          el('div', { class: 'foot' }, [el('span', { class: 'tag ' + (p.solved ? 'done' : 'todo'), text: p.solved ? '✓ solved' : 'open' }), el('span', { class: 'tag', text: p.track })])
        ]);
      })));
      var resetBtn = el('button', { class: 'btn sm danger', type: 'button', text: 'Clear all progress' });
      var sure = el('span', { class: 'small muted' });
      var armed = false;
      resetBtn.addEventListener('click', function () {
        if (!armed) { armed = true; resetBtn.textContent = 'Yes, clear everything'; sure.textContent = 'This removes every solved stage and cannot be undone.'; return; }
        busy(resetBtn, api('POST', '/api/reset', { confirm: true })).then(function () { drafts = {}; viewRange(); })
          .catch(function (e) { sure.textContent = e.message; });
      });
      main.appendChild(el('div', { class: 'section-title' }, [resetBtn, sure]));
    }).catch(function (e) { if (e.message !== 'Access token required') clear(main).appendChild(notice('error', e.message)); });
  }

  // ── scenario ───────────────────────────────────────────────────
  function viewScenario(id, tab) {
    setNav('');
    clear(main).appendChild(el('p', { class: 'muted', text: 'Loading…' }));
    api('GET', '/api/scenarios/' + encodeURIComponent(id)).then(function (s) {
      var solved = {}; s.solved.forEach(function (x) { solved[x] = true; });
      var body = el('div');
      var tabs = el('div', { class: 'tabs', role: 'tablist' });
      var names = [['briefing', 'Briefing'], ['recon', '1. Recon'], ['detect', '2. Detect'], ['fix', '3. Fix'], ['debrief', 'Debrief']];
      var buttons = {};
      function markSolved(list, debrief) {
        list.forEach(function (x) { solved[x] = true; });
        if (debrief) s.debrief = debrief;
        names.forEach(function (n) { paintTab(n[0]); });
        refreshScore();
      }
      function paintTab(key) {
        var b = buttons[key]; var label = names.filter(function (n) { return n[0] === key; })[0][1];
        clear(b);
        if (solved[key]) b.appendChild(el('span', { class: 'tick', text: '✓', 'aria-label': 'solved' }));
        b.appendChild(document.createTextNode(label));
      }
      function show(key) {
        Object.keys(buttons).forEach(function (k) { buttons[k].setAttribute('aria-selected', k === key ? 'true' : 'false'); });
        // The key can come from the address bar, so it is compared with the
        // known tabs rather than used to look a function up.
        var draw = key === 'recon' ? tabRecon : key === 'detect' ? tabDetect
          : key === 'fix' ? tabFix : key === 'debrief' ? tabDebrief : tabBriefing;
        if (draw === tabBriefing) key = 'briefing';
        clear(body).appendChild(draw());
        history.replaceState(null, '', '#/scenario/' + id + '/' + key);
      }
      names.forEach(function (n) {
        buttons[n[0]] = el('button', { type: 'button', role: 'tab', onclick: function () { show(n[0]); } });
        tabs.appendChild(buttons[n[0]]); paintTab(n[0]);
      });

      function manifestPanel(title) {
        return el('div', { class: 'panel' }, [el('h2', { text: title || 'The manifest as deployed' }), el('pre', { class: 'code', tabindex: '0', text: s.manifest })]);
      }
      function tabBriefing() {
        return el('div', { class: 'two' }, [
          el('div', { class: 'panel stack' }, [
            el('h2', { text: 'Situation' }), el('p', { class: 'prose', text: s.briefing }),
            el('div', { class: 'row' }, s.attack.map(function (a) { return el('span', { class: 'tag', text: a.id + ' ' + a.name }); })),
            el('div', {}, [el('button', { class: 'btn primary', type: 'button', text: 'Start with recon', onclick: function () { show('recon'); } })])
          ]), manifestPanel()
        ]);
      }
      function tabRecon() {
        var answers = (s.recon.answers) || {};
        var form = el('form', { class: 'panel' }, [el('h2', { text: 'Read it like an attacker' }), el('p', { class: 'muted', text: s.recon.intro })]);
        var verdicts = {};
        s.recon.questions.forEach(function (q) {
          var known = answers[q.id];
          var block = el('fieldset', { class: 'q' }, [el('legend', { class: 'prompt', text: q.prompt })]);
          q.options.forEach(function (opt, i) {
            block.appendChild(el('label', { class: 'opt' }, [
              el('input', { type: 'radio', name: q.id, value: String(i), checked: known && known.answer === i }), el('span', { text: opt })
            ]));
          });
          verdicts[q.id] = el('div', { class: 'verdict' + (known ? ' good' : ''), text: known ? known.explain : '' });
          block.appendChild(verdicts[q.id]);
          form.appendChild(block);
        });
        var out = el('div');
        var btn = el('button', { class: 'btn primary', type: 'submit', text: 'Check answers' });
        form.appendChild(el('div', { class: 'row' }, [btn]));
        form.appendChild(out);
        form.addEventListener('submit', function (ev) {
          ev.preventDefault();
          var picked = {};
          s.recon.questions.forEach(function (q) {
            var c = form.querySelector('input[name="' + q.id + '"]:checked');
            if (c) picked[q.id] = parseInt(c.value, 10);
          });
          busy(btn, api('POST', '/api/scenarios/' + id + '/recon', { answers: picked })).then(function (r) {
            r.results.forEach(function (x) {
              verdicts[x.id].className = 'verdict ' + (x.correct ? 'good' : 'bad');
              verdicts[x.id].textContent = x.correct ? x.explain : 'Not this one. Look at the manifest again.';
            });
            clear(out).appendChild(notice(r.passed ? 'ok' : 'warn', r.passed ? 'All correct. Next: catch it in the logs.' : 'Some answers are wrong. Change them and check again.'));
            if (r.passed) markSolved(r.solved, r.debrief);
          }).catch(function (e) { clear(out).appendChild(notice('error', e.message)); });
        });
        return el('div', { class: 'two' }, [form, manifestPanel()]);
      }
      function tabDetect() {
        var d = s.detect, key = id + ':detect';
        var ta = editor(key, d.starter, false);
        var out = el('div');
        var events = {};
        var list = el('div', {}, d.samples.map(function (smp) {
          var det = el('details', { class: 'event' }, [
            el('summary', {}, [el('span', { class: 'tag ' + smp.label, text: smp.label }), el('span', { text: smp.note }), el('span', { class: 'spacer' }), el('span', { class: 'small muted res' })]),
            el('pre', { text: JSON.stringify(smp.event, null, 2) })
          ]);
          events[smp.id] = det; return det;
        }));
        var btn = el('button', { class: 'btn primary', type: 'button', text: 'Run rule against the events' });
        btn.addEventListener('click', function () {
          busy(btn, api('POST', '/api/scenarios/' + id + '/detect', { rule: ta.value })).then(function (r) {
            d.samples.forEach(function (smp) {
              var det = events[smp.id], res = det.querySelector('.res');
              det.classList.remove('hit', 'miss', 'noise');
              if (r.caught.indexOf(smp.id) >= 0) { det.classList.add('hit'); res.textContent = 'fired (correct)'; }
              else if (r.missed.indexOf(smp.id) >= 0) { det.classList.add('miss'); res.textContent = 'missed'; }
              else if (r.false_positives.indexOf(smp.id) >= 0) { det.classList.add('noise'); res.textContent = 'false positive'; }
              else res.textContent = 'quiet (correct)';
            });
            var text = r.passed ? 'The rule catches every attack event and nothing else.'
              : 'Caught ' + r.caught.length + ' of ' + r.attack_events + ' attack events, with ' + r.false_positives.length + ' false positive(s).';
            clear(out).appendChild(notice(r.passed ? 'ok' : 'warn', text));
            if (r.passed) {
              if (r.reference) out.appendChild(el('details', { class: 'policy' }, [el('summary', { text: 'Compare with the reference rule' }), el('pre', { text: r.reference })]));
              markSolved(r.solved, r.debrief);
            }
          }).catch(function (e) { clear(out).appendChild(notice('error', e.message)); });
        });
        var liveOut = el('div'), liveBtn = null;
        if (s.replay && s.replay.audit) {
          liveBtn = el('button', { class: 'btn', type: 'button', text: 'Try it on a real attack' });
          liveBtn.hidden = true;   // shown only when live mode is on and its cluster is up
          api('GET', '/api/live').then(function (st) { liveBtn.hidden = !(st.enabled && st.cluster); }).catch(function () {});
          liveBtn.addEventListener('click', function () {
            clear(liveOut).appendChild(el('p', { class: 'small muted', text: 'Replaying the attack on the live cluster and reading its audit log… about 15 seconds.' }));
            busy(liveBtn, api('POST', '/api/scenarios/' + id + '/live/detect', { rule: ta.value })).then(function (r) {
              var caught = r.steps.filter(function (x) { return x.caught; }).length;
              clear(liveOut).appendChild(notice(r.ok ? 'ok' : 'warn', r.ok
                ? 'On the real audit log your rule caught every step of the attack and stayed quiet for everything else.'
                : 'On the real audit log your rule caught ' + caught + ' of ' + r.steps.length + ' attack steps, with ' + r.false_positives + ' false positive(s).'));
              liveOut.appendChild(el('p', { class: 'small muted', text: 'The attack was replayed as ' + r.identity + '. The API server recorded ' + r.attack_events + ' attack event(s) and ' + r.benign_events + ' other event(s) from the cluster\'s own activity. A lab cluster is quieter than production, so the sample events on this page include cases this log never saw: passing here does not replace them, and does not change your score.' }));
              r.steps.forEach(function (st) {
                var cls = !st.recorded ? 'miss' : (st.caught ? 'hit' : 'miss');
                var word = !st.recorded ? 'not recorded' : (st.caught ? 'fired (correct)' : 'missed');
                liveOut.appendChild(el('details', { class: 'event ' + cls }, [
                  el('summary', {}, [el('span', { class: 'tag attack', text: 'attack' }), el('span', { text: st.title }), el('span', { class: 'spacer' }), el('span', { class: 'small muted res', text: word })]),
                  el('pre', { text: st.example ? JSON.stringify(st.example, null, 2) : 'The audit log has no event for this step.' })
                ]));
              });
              r.false_positive_examples.forEach(function (ev) {
                liveOut.appendChild(el('details', { class: 'event noise' }, [
                  el('summary', {}, [el('span', { class: 'tag benign', text: 'benign' }), el('span', { text: (ev.user && ev.user.username || 'someone') + ': ' + ev.verb + ' ' + ((ev.objectRef && ev.objectRef.resource) || ev.requestURI || '') }), el('span', { class: 'spacer' }), el('span', { class: 'small muted res', text: 'false positive' })]),
                  el('pre', { text: JSON.stringify(ev, null, 2) })
                ]));
              });
            }).catch(function (e) { clear(liveOut).appendChild(notice('error', e.message)); });
          });
        }
        return el('div', { class: 'two' }, [
          el('div', { class: 'panel stack' }, [
            el('h2', { text: 'Write the detection' }), el('p', { class: 'prose muted', text: d.intro }),
            el('p', { class: 'small muted', text: 'Sigma-style: selections of field: value, the modifiers |contains |startswith |endswith |all |exists, and a condition with and / or / not / "1 of name*". Dotted names reach into nested fields.' }),
            ta, el('div', { class: 'row' }, [btn, liveBtn]), out, liveOut,
            hintBox(d.hints || [], d.hint_count, function () { return api('POST', '/api/scenarios/' + id + '/hint', { stage: 'detect' }); }),
            d.reference ? el('details', { class: 'policy' }, [el('summary', { text: 'Reference rule' }), el('pre', { text: d.reference })]) : null
          ]),
          el('div', { class: 'panel' }, [el('h2', { text: d.log_source }), el('p', { class: 'small muted', text: 'Open an event to see its fields.' }), list])
        ]);
      }
      function tabFix() {
        var f = s.fix, key = id + ':fix';
        var ta = editor(key, s.manifest, true);
        var out = el('div');
        var items = {};
        var checks = el('ul', { class: 'checks' }, f.checks.map(function (c) {
          var li = el('li', { class: 'pending' }, [el('span', { class: 'mark', text: '·' }), el('span', { text: c.title }), el('span', { class: 'why' })]);
          items[c.id] = li; return li;
        }));
        var btn = el('button', { class: 'btn primary', type: 'button', text: 'Check my fix' });
        var resetBtn = el('button', { class: 'btn', type: 'button', text: 'Start over from the original', onclick: function () { ta.value = s.manifest; drafts[key] = s.manifest; } });
        btn.addEventListener('click', function () {
          busy(btn, api('POST', '/api/scenarios/' + id + '/fix', { manifest: ta.value })).then(function (r) {
            r.results.forEach(function (x) {
              var li = items[x.id]; if (!li) return;
              li.className = x.passed ? 'pass' : 'fail';
              li.querySelector('.mark').textContent = x.passed ? '✓' : '✗';
              li.querySelector('.why').textContent = x.passed ? '' : x.message;
            });
            var failed = r.results.filter(function (x) { return !x.passed; }).length;
            clear(out).appendChild(notice(r.passed ? 'ok' : 'warn', r.passed ? 'Every check passes. The hole is closed and the workload still runs.' : failed + ' check(s) still fail.'));
            if (r.passed) {
              if (r.reference) out.appendChild(el('details', { class: 'policy' }, [el('summary', { text: 'Compare with the reference fix' }), el('pre', { text: r.reference })]));
              markSolved(r.solved, r.debrief);
            }
          }).catch(function (e) { clear(out).appendChild(notice('error', e.message)); });
        });
        return el('div', { class: 'two' }, [
          el('div', { class: 'panel stack' }, [el('h2', { text: 'Fix the manifest' }), el('p', { class: 'prose muted', text: f.intro }), ta, el('div', { class: 'row' }, [btn, resetBtn]), out]),
          el('div', { class: 'stack' }, [
            el('div', { class: 'panel' }, [el('h2', { text: 'Checks' }), checks]),
            livePanel(function () { return ta.value; }),
            el('div', { class: 'panel' }, [el('h2', { text: 'Hints' }), hintBox(f.hints || [], f.hint_count, function () { return api('POST', '/api/scenarios/' + id + '/hint', { stage: 'fix' }); })]),
            f.reference ? el('details', { class: 'policy' }, [el('summary', { text: 'Reference fix' }), el('pre', { text: f.reference })]) : null
          ])
        ]);
      }
      function livePanel(getManifest) {
        var box = el('div', { class: 'stack' }, [el('p', { class: 'small muted', text: 'Checking…' })]);
        var out = el('div');
        var timer = null;
        function line(ok, text) { return el('li', { class: ok ? 'pass' : 'fail' }, [el('span', { class: 'mark', text: ok ? '✓' : '✗' }), el('span', { text: text })]); }
        function cluster(action, button) {
          busy(button, api('POST', '/api/live/cluster', { action: action, confirm: true })).then(refresh)
            .catch(function (e) { clear(out).appendChild(notice('error', e.message)); });
        }
        function render(st) {
          clear(box);
          if (!st.enabled) { box.appendChild(el('p', { class: 'small muted', text: st.reason })); return; }
          var running = st.job && st.job.state === 'running';
          box.appendChild(el('ul', { class: 'checks' }, [
            line(st.tools.docker && st.docker_running, st.tools.docker ? (st.docker_running ? 'Docker is running' : 'Docker is installed but not running') : 'Docker is not installed'),
            line(st.tools.kind, st.tools.kind ? 'kind is installed' : 'kind is not installed'),
            line(st.tools.kubectl, st.tools.kubectl ? 'kubectl is installed' : 'kubectl is not installed'),
            line(st.cluster, st.cluster ? 'Cluster "' + st.cluster_name + '" is up' : (running && st.job.action === 'create' ? 'Creating the cluster… this takes a minute or two' : 'No cluster yet'))
          ]));
          if (st.job && st.job.state === 'error') box.appendChild(notice('error', 'Last cluster step failed: ' + st.job.message));
          var ready = st.tools.docker && st.docker_running && st.tools.kind && st.tools.kubectl;
          var row = el('div', { class: 'row' });
          if (st.cluster) {
            var go = el('button', { class: 'btn primary', type: 'button', text: 'Verify on the cluster' });
            go.addEventListener('click', function () {
              clear(out).appendChild(el('p', { class: 'small muted', text: 'Applying and asking the API server… up to a minute.' }));
              busy(go, api('POST', '/api/scenarios/' + id + '/live', { manifest: getManifest() })).then(showResult)
                .catch(function (e) { clear(out).appendChild(notice('error', e.message)); });
            });
            var del = el('button', { class: 'btn', type: 'button', text: 'Delete cluster' });
            del.addEventListener('click', function () { cluster('delete', del); });
            row.appendChild(go);
            if (s.replay) {
              var rp = el('button', { class: 'btn', type: 'button', text: 'Replay the attack' });
              rp.addEventListener('click', function () {
                clear(out).appendChild(el('p', { class: 'small muted', text: 'Replaying against the original manifest, then against your fix… about half a minute.' }));
                busy(rp, api('POST', '/api/scenarios/' + id + '/live/replay', { manifest: getManifest() })).then(showReplay)
                  .catch(function (e) { clear(out).appendChild(notice('error', e.message)); });
              });
              row.appendChild(rp);
            }
            row.appendChild(del);
          } else if (ready && !running) {
            var mk = el('button', { class: 'btn', type: 'button', text: 'Create cluster' });
            mk.addEventListener('click', function () { cluster('create', mk); });
            row.appendChild(mk);
            box.appendChild(el('p', { class: 'small muted', text: 'Creates a kind cluster named "' + st.cluster_name + '" in Docker. The first time, kind downloads its node image.' }));
          }
          if (!running) row.appendChild(el('button', { class: 'btn', type: 'button', text: 'Re-check', onclick: function () { refresh(); } }));
          box.appendChild(row);
          if (running) timer = setTimeout(refresh, 3000);
        }
        function showResult(r) {
          if (r.ok === null) clear(out).appendChild(notice('info', 'The API server accepted the manifest. This scenario has no access checks to ask a cluster; its checks are about the pod itself, so read the Pod Security notes below.'));
          else clear(out).appendChild(notice(r.ok ? 'ok' : 'warn', r.ok ? 'The live API server agrees with every access check.' : 'The live cluster does not agree yet.'));
          r.errors.forEach(function (e) { out.appendChild(notice('error', e)); });
          if (r.checks.length) out.appendChild(el('ul', { class: 'checks' }, r.checks.map(function (c) {
            var li = line(c.agrees, c.title);
            li.appendChild(el('span', { class: 'why', text: c.answer ? 'kubectl auth can-i answered "' + c.answer + '" (expected "' + c.expected + '")' : c.note }));
            return li;
          })));
          out.appendChild(el('p', { class: 'small muted', text: r.applied + ' object(s) applied, ' + r.dry_run + ' workload(s) checked by server-side dry run (never started).' }));
          if (r.pod_security.length) out.appendChild(el('details', { class: 'policy' }, [el('summary', { text: 'What the "restricted" Pod Security profile would still flag (' + r.pod_security.length + ')' }), el('ul', { class: 'small' }, r.pod_security.map(function (w) { return el('li', { text: w }); }))]));
          if (r.skipped.length) out.appendChild(el('ul', { class: 'small muted' }, r.skipped.map(function (w) { return el('li', { text: w }); })));
        }
        function showReplay(r) {
          var words = { allowed: 'succeeded', denied: 'refused', error: 'could not run' };
          clear(out).appendChild(notice(r.ok ? 'ok' : 'warn', r.ok ? 'With your fix, every attack step is refused and the application still works.' : 'The attack still gets somewhere, or the application lost something it needs.'));
          r.errors.forEach(function (e) { out.appendChild(notice('error', e)); });
          if (!r.attack_worked_before) out.appendChild(notice('warn', 'Part of the attack did not work even against the original manifest, so this run proves less than it should.'));
          out.appendChild(el('p', { class: 'small muted', text: r.intro }));
          out.appendChild(el('p', { class: 'small muted', text: 'Requests were sent to the API server as ' + r.identity + ', using a real token that expires in ten minutes.' }));
          out.appendChild(el('ul', { class: 'checks' }, r.steps.map(function (st) {
            var li = line(st.good, (st.role === 'attack' ? 'Attack: ' : 'Normal use: ') + st.title);
            li.appendChild(el('span', { class: 'why', text: 'Original manifest: ' + words[st.before] + '. ' + st.before_detail + '.' }));
            li.appendChild(el('span', { class: 'why', text: 'Your fix: ' + words[st.after] + '. ' + st.after_detail + '.' }));
            return li;
          })));
          out.appendChild(el('p', { class: 'small muted', text: 'Reads were sent as they are. Anything that would change the cluster was sent as a dry run, which the API server still allows or refuses for real.' }));
        }
        function refresh() {
          if (timer) { clearTimeout(timer); timer = null; }
          if (!panel.isConnected && panel.dataset.shown) return;      // the learner moved on: stop polling
          panel.dataset.shown = '1';
          return api('GET', '/api/live').then(render).catch(function (e) { clear(box).appendChild(el('p', { class: 'small muted', text: e.message })); });
        }
        var panel = el('div', { class: 'panel stack' }, [el('h2', { text: 'Live cluster' }), el('p', { class: 'small muted', text: 'Optional: apply your fix to a local kind cluster and let a real API server answer the access checks' + (s.replay ? ', or replay the attack against it.' : '.') }), box, out]);
        setTimeout(refresh, 0);
        return panel;
      }
      function tabDebrief() {
        if (!s.debrief) {
          return el('div', { class: 'panel stack' }, [el('h2', { text: 'Debrief' }), el('p', { class: 'muted', text: 'The debrief opens when recon, detect and fix are all solved.' }),
            el('div', { class: 'row' }, ['recon', 'detect', 'fix'].map(function (st) { return el('span', { class: 'tag ' + (solved[st] ? 'done' : 'todo'), text: (solved[st] ? '✓ ' : '') + st }); }))]);
        }
        return el('div', { class: 'panel stack' }, [el('h2', { text: 'Debrief' }), el('p', { class: 'prose', text: s.debrief }),
          el('div', {}, [el('button', { class: 'btn', type: 'button', text: 'Back to the range', onclick: function () { location.hash = '#/'; } })])]);
      }

      clear(main);
      main.appendChild(el('div', { class: 'back' }, [el('button', { class: 'btn link', type: 'button', text: '← The range', onclick: function () { location.hash = '#/'; } })]));
      main.appendChild(el('div', { class: 'page-head' }, [el('div', {}, [el('h1', { text: s.title }), el('p', { text: s.summary })])]));
      main.appendChild(tabs); main.appendChild(body);
      show(buttons[tab] ? tab : 'briefing');
    }).catch(function (e) { if (e.message !== 'Access token required') clear(main).appendChild(notice('error', e.message)); });
  }

  // ── puzzles ────────────────────────────────────────────────────
  function policyBlock(name, doc, open) {
    return el('details', { class: 'policy', open: open }, [el('summary', { text: name }), el('pre', { text: JSON.stringify(doc, null, 2) })]);
  }
  function accountPanel(acct, highlight) {
    var kids = [el('h2', { text: 'Account ' + acct.id })];
    function who(kind, name, ent) {
      var bits = [el('b', { text: kind + '/' + name }), ' — policies: ' + ((ent.policies || []).join(', ') || 'none')];
      if (ent.boundary) bits.push('; boundary: ' + ent.boundary);
      if (ent.note) bits.push(' (' + ent.note + ')');
      kids.push(el('p', { class: 'who' }, bits));
      if (ent.trust) kids.push(policyBlock('trust policy of ' + name, ent.trust, false));
    }
    Object.keys(acct.users || {}).forEach(function (n) { who('user', n, acct.users[n]); });
    Object.keys(acct.roles || {}).forEach(function (n) { who('role', n, acct.roles[n]); });
    kids.push(el('h3', { text: 'Policies' }));
    Object.keys(acct.policies || {}).forEach(function (n) { kids.push(policyBlock(n, acct.policies[n], n === highlight || Object.keys(acct.policies).length <= 3)); });
    return el('div', { class: 'panel stack' }, kids);
  }
  function allowDeny(name) {
    return el('div', { class: 'ad', role: 'radiogroup' }, [
      el('label', {}, [el('input', { type: 'radio', name: name, value: 'allow' }), 'Allowed']),
      el('label', {}, [el('input', { type: 'radio', name: name, value: 'deny' }), 'Denied'])
    ]);
  }

  function viewPuzzle(id) {
    setNav('');
    clear(main).appendChild(el('p', { class: 'muted', text: 'Loading…' }));
    api('GET', '/api/puzzles/' + encodeURIComponent(id)).then(function (p) {
      var out = el('div');
      var work = el('form', { class: 'panel stack' });
      var btn = el('button', { class: 'btn primary', type: 'submit', text: 'Check' });
      var collect, after = function () {};

      function finish(r) {
        if (r.error) { clear(out).appendChild(notice('error', r.error)); return; }
        after(r);
        clear(out).appendChild(notice(r.passed ? 'ok' : 'warn', r.passed ? 'Solved.' : (r.summary || 'Not yet. Adjust and check again.')));
        if (r.passed) {
          if (r.paths) {
            Object.keys(r.paths).forEach(function (who) {
              out.appendChild(el('p', { class: 'who' }, [el('b', { text: who }), ': ' + r.paths[who].map(function (s) { return s.technique + ' → ' + s.to; }).join(', then ')]));
              r.paths[who].forEach(function (s) { out.appendChild(el('p', { class: 'small muted', text: s.why })); });
            });
          }
          if (r.reference) out.appendChild(el('details', { class: 'policy' }, [el('summary', { text: 'Reference answer' }), el('pre', { text: r.reference })]));
          if (r.debrief) out.appendChild(el('div', { class: 'panel stack' }, [el('h2', { text: 'Debrief' }), el('p', { class: 'prose', text: r.debrief })]));
          refreshScore();
        }
      }

      work.appendChild(el('h2', { text: 'Your answer' }));
      if (p.kind === 'decide' || p.kind === 'rbac') {
        var verdicts = {};
        p.questions.forEach(function (q, i) {
          var ask = p.kind === 'decide'
            ? [el('dt', { text: 'Who' }), el('dd', { text: q.principal }), el('dt', { text: 'Action' }), el('dd', { text: q.action }), el('dt', { text: 'Resource' }), el('dd', { text: q.resource })]
            : [el('dt', { text: 'Who' }), el('dd', { text: q.subject }), el('dt', { text: 'Request' }), el('dd', { text: q.verb + ' ' + q.resource + (q.name ? ' "' + q.name + '"' : '') }), el('dt', { text: 'Where' }), el('dd', { text: q.namespace ? 'namespace ' + q.namespace : 'cluster-wide' })];
          if (q.context && Object.keys(q.context).length) { ask.push(el('dt', { text: 'Context' })); ask.push(el('dd', { text: Object.keys(q.context).map(function (k) { return k + ' = ' + q.context[k]; }).join(', ') })); }
          verdicts[q.id] = el('div', { class: 'verdict' });
          work.appendChild(el('fieldset', { class: 'q' }, [el('legend', { class: 'prompt', text: 'Request ' + (i + 1) }), el('dl', { class: 'kv' }, ask), allowDeny(q.id), verdicts[q.id]]));
        });
        collect = function () {
          var answers = {};
          p.questions.forEach(function (q) { var c = work.querySelector('input[name="' + q.id + '"]:checked'); if (c) answers[q.id] = c.value === 'allow'; });
          return { answers: answers };
        };
        after = function (r) {
          (r.results || []).forEach(function (x) {
            verdicts[x.id].className = 'verdict ' + (x.correct ? 'good' : 'bad');
            verdicts[x.id].textContent = x.correct ? x.explain : 'Not right. Walk the evaluation order again.';
          });
        };
      } else if (p.kind === 'find') {
        work.appendChild(el('p', { class: 'muted', text: 'Tick every identity that can reach administrator access.' }));
        p.principals.forEach(function (name) {
          work.appendChild(el('label', { class: 'opt' }, [el('input', { type: 'checkbox', name: 'principal', value: name }), el('code', { text: name })]));
        });
        collect = function () { return { principals: [].map.call(work.querySelectorAll('input[name="principal"]:checked'), function (c) { return c.value; }) }; };
        after = function (r) { if (!r.passed) r.summary = 'Not yet: ' + r.missed + ' missing and ' + r.wrong + ' that cannot get there.'; };
      } else {
        var initial = p.kind === 'least' ? p.starter : JSON.stringify(p.account.policies[p.editable], null, 2);
        var ta = editor(id + ':policy', initial, false);
        var req = p.requirements, list = el('ul', { class: 'checks' });
        (req.keep_working || req.must_allow || []).forEach(function (m) {
          list.appendChild(el('li', { class: 'pending' }, [el('span', { class: 'mark', text: '·' }), el('span', { text: 'Must work: ' + m.principal + ' → ' + m.action + ' on ' + m.resource })]));
        });
        work.appendChild(el('p', { class: 'muted', text: 'Rewrite the policy "' + p.editable + '". ' + (p.kind === 'fix' ? 'No path to administrator may remain from ' + req.close_paths_from.join(', ') + '.' : 'It is tested against ' + req.must_deny_count + ' requests the job should never make.') }));
        work.appendChild(ta); work.appendChild(list);
        var results = el('ul', { class: 'checks' }); work.appendChild(results);
        collect = function () { return { policy: ta.value }; };
        after = function (r) {
          clear(results); clear(list);
          (r.results || []).forEach(function (x) {
            results.appendChild(el('li', { class: x.passed ? 'pass' : 'fail' }, [el('span', { class: 'mark', text: x.passed ? '✓' : '✗' }), el('span', { text: x.title }), x.passed ? null : el('span', { class: 'why', text: x.message })]));
          });
        };
      }
      work.appendChild(el('div', { class: 'row' }, [btn]));
      work.appendChild(out);
      work.addEventListener('submit', function (ev) {
        ev.preventDefault();
        busy(btn, api('POST', '/api/puzzles/' + id + '/answer', collect())).then(finish)
          .catch(function (e) { clear(out).appendChild(notice('error', e.message)); });
      });
      if (p.solved) {
        out.appendChild(notice('ok', 'You have solved this one. You can still try other answers.'));
        if (p.reference) out.appendChild(el('details', { class: 'policy' }, [el('summary', { text: 'Reference answer' }), el('pre', { text: p.reference })]));
        if (p.debrief) out.appendChild(el('div', { class: 'panel stack' }, [el('h2', { text: 'Debrief' }), el('p', { class: 'prose', text: p.debrief })]));
      }

      var left = el('div', { class: 'stack' }, [
        el('div', { class: 'panel stack' }, [el('h2', { text: 'Briefing' }), el('p', { class: 'prose', text: p.briefing })]), work,
        el('div', { class: 'panel' }, [el('h2', { text: 'Hints' }), hintBox(p.hints || [], p.hint_count, function () { return api('POST', '/api/puzzles/' + id + '/hint', {}); })])
      ]);
      var right = p.kind === 'rbac'
        ? el('div', { class: 'panel' }, [el('h2', { text: 'RBAC objects' }), el('pre', { class: 'code', tabindex: '0', text: p.manifest })])
        : accountPanel(p.account, p.editable);
      clear(main);
      main.appendChild(el('div', { class: 'back' }, [el('button', { class: 'btn link', type: 'button', text: '← The range', onclick: function () { location.hash = '#/'; } })]));
      main.appendChild(el('div', { class: 'page-head' }, [el('div', {}, [el('h1', { text: p.title }), el('p', { text: p.summary })])]));
      main.appendChild(el('div', { class: 'two' }, [left, right]));
    }).catch(function (e) { if (e.message !== 'Access token required') clear(main).appendChild(notice('error', e.message)); });
  }

  // ── sandbox ────────────────────────────────────────────────────
  function viewSandbox() {
    setNav('#/sandbox');
    var starter = JSON.stringify({ Version: '2012-10-17', Statement: [
      { Sid: 'ReadReports', Effect: 'Allow', Action: ['s3:GetObject', 's3:ListBucket'], Resource: ['arn:aws:s3:::reports', 'arn:aws:s3:::reports/*'] },
      { Sid: 'NoDrafts', Effect: 'Deny', Action: 's3:*', Resource: 'arn:aws:s3:::reports/drafts/*' }
    ] }, null, 2);
    var ta = editor('sandbox:policy', starter, false);
    var action = el('input', { type: 'text', id: 'sb-action', value: 's3:GetObject', autocomplete: 'off', spellcheck: 'false' });
    var resource = el('input', { type: 'text', id: 'sb-resource', value: 'arn:aws:s3:::reports/drafts/q4.pdf', autocomplete: 'off', spellcheck: 'false' });
    var out = el('div');
    var btn = el('button', { class: 'btn primary', type: 'submit', text: 'Evaluate' });
    var form = el('form', { class: 'panel stack', onsubmit: function (ev) {
      ev.preventDefault();
      busy(btn, api('POST', '/api/sandbox/iam', { policy: ta.value, action: action.value.trim(), resource: resource.value.trim() || '*' })).then(function (r) {
        clear(out).appendChild(notice(r.allowed ? 'ok' : 'warn', r.explanation));
        var b = r.breadth, flags = [];
        if (b.wildcard_action) flags.push(b.wildcard_action + ' statement(s) allow every action');
        if (b.service_wide_action) flags.push(b.service_wide_action + ' service-wide action(s) such as s3:*');
        if (b.wildcard_resource) flags.push(b.wildcard_resource + ' statement(s) apply to every resource');
        out.appendChild(el('p', { class: 'small muted', text: flags.length ? 'A reviewer would circle: ' + flags.join('; ') + '.' : 'No wildcard actions or resources in the Allow statements.' }));
      }).catch(function (e) { clear(out).appendChild(notice('error', e.message)); });
    } }, [
      el('h2', { text: 'Policy' }), ta,
      el('div', { class: 'field-row' }, [el('div', {}, [el('label', { for: 'sb-action', text: 'Action' }), action]), el('div', {}, [el('label', { for: 'sb-resource', text: 'Resource' }), resource])]),
      el('div', { class: 'row' }, [btn]), out
    ]);
    clear(main);
    main.appendChild(el('div', { class: 'page-head' }, [el('div', {}, [el('h1', { text: 'Policy sandbox' }),
      el('p', { text: 'Paste an identity policy and ask whether a request would be allowed, and why. It is evaluated on this machine and not saved. Supports Allow and Deny, Action and NotAction, Resource and NotResource, wildcards, and the String, Arn, Bool and Null condition operators.' })])]));
    main.appendChild(form);
  }

  // ── routing ────────────────────────────────────────────────────
  function route() {
    var parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
    if (parts[0] === 'scenario' && parts[1]) viewScenario(parts[1], parts[2]);
    else if (parts[0] === 'puzzle' && parts[1]) viewPuzzle(parts[1]);
    else if (parts[0] === 'sandbox') viewSandbox();
    else viewRange();
    main.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }

  shell();
  window.addEventListener('hashchange', route);
  route();
}());
