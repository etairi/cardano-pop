/* One person, one vote: the live demo UI (plain JavaScript, no dependencies).
   The server runs the real commands; this page asks it to, polls its state and shows the values
   pop and cardano-cli printed. Everything is inserted with textContent: no HTML from data. */
'use strict';
(function () {
  const $ = (sel, root) => (root || document).querySelector(sel);
  const PEOPLE = ['alice', 'bob', 'carol', 'dave', 'erin', 'frank', 'mallory'];
  const DISPLAY = { alice: 'Alice', bob: 'Bob', carol: 'Carol', dave: 'Dave', erin: 'Erin', frank: 'Frank', mallory: 'Mallory' };
  const SCREENS = ['overview', 'issuer', 'voter', 'relayer', 'governance', 'results', 'attacks'];

  const S = {
    status: null, state: null, stateSig: '', route: { screen: 'overview', arg: null },
    log: { id: null, lines: [], data: null, sig: '' }, run: { id: null, lines: [] }, consoleSel: null, consoleOpen: false,
    jobs: [], jobsAt: 0, mine: new Set(), notified: new Set(), answers: {}, changeAnswers: {},
    pinnedTheme: null, timer: null, scrolled: null, offline: false, expanded: {},
    shot: new URLSearchParams(location.search).get('shot') === '1', polls: 0, ticker: null,
  };

  // ------------------------------------------------------------------ DOM helper
  function h(tag, attrs) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const k of Object.keys(attrs)) {
        const v = attrs[k];
        if (v === null || v === undefined || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
        else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
        else if (k === 'disabled' || k === 'checked') el[k] = !!v;
        else el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    for (let i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  function add(el, c) {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) { c.forEach((x) => add(el, x)); return; }
    el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  function svgIcon(kind) {
    const ns = 'http://www.w3.org/2000/svg';
    const s = document.createElementNS(ns, 'svg');
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('aria-hidden', 'true');
    const p = document.createElementNS(ns, 'path');
    const d = {
      copy: 'M9 9h10v11H9zM5 15V4h10',
      lock: 'M7 11V8a5 5 0 0 1 10 0v3M5 11h14v10H5z',
      check: 'M5 12.5l4.5 4.5L19 7.5',
      dash: 'M6 12h12',
    }[kind];
    p.setAttribute('d', d);
    s.appendChild(p);
    return s;
  }

  // ------------------------------------------------------------------ formatting
  const NF = new Intl.NumberFormat('en-US');
  function fmtInt(n) { return n === null || n === undefined || n === '' || isNaN(Number(n)) ? '—' : NF.format(Number(n)); }
  function fmtAda(lovelace) {
    if (lovelace === null || lovelace === undefined) return '—';
    const n = BigInt(Math.round(Number(lovelace)));
    const whole = n / 1000000n, frac = n % 1000000n;
    return NF.format(Number(whole)) + '.' + String(frac).padStart(6, '0') + ' ADA';
  }
  function fmtPct(x, d) { return (x * 100).toFixed(d === undefined ? 1 : d) + ' %'; }
  function short(s, head, tail) {
    if (!s) return '—';
    s = String(s);
    head = head || 8; tail = tail || 6;
    return s.length <= head + tail + 1 ? s : s.slice(0, head) + '…' + s.slice(-tail);
  }
  function dayToDate(day) {
    if (day === null || day === undefined || day === '') return '—';
    return new Date(Number(day) * 86400000).toISOString().slice(0, 10);
  }
  function popDay(s) { // "13981 (2008-04-12)"
    const m = /\((\d{4}-\d{2}-\d{2})\)/.exec(String(s || ''));
    return m ? m[1] : null;
  }
  function utcTime(ms) { return new Date(ms).toISOString().slice(11, 19) + ' UTC'; }
  function fmtClock(ms) {
    if (ms === null || isNaN(ms)) return '—';
    ms = Math.max(0, ms);
    const s = Math.floor(ms / 1000), hh = Math.floor(s / 3600), mm = Math.floor((s % 3600) / 60), ss = s % 60;
    return (hh ? hh + ':' + String(mm).padStart(2, '0') : String(mm)) + ':' + String(ss).padStart(2, '0');
  }
  function fmtLeft(ms) {
    const m = Math.max(0, Math.floor(ms / 60000));
    return m >= 60 ? Math.floor(m / 60) + ' h ' + String(m % 60).padStart(2, '0') + ' min' : m + ' min';
  }
  function secs(x) { return x === null || x === undefined ? '—' : Number(x).toFixed(1) + ' s'; }
  function cap(s) { return s ? s.charAt(0).toUpperCase() + s.slice(1) : s; }

  // ------------------------------------------------------------------ components
  function copyBtn(value) {
    const b = h('button', { class: 'copy', type: 'button', title: 'Copy', 'aria-label': 'Copy the full value' }, svgIcon('copy'));
    b.addEventListener('click', (ev) => {
      ev.preventDefault();
      copyText(String(value)).then(() => {
        b.classList.add('done');
        b.replaceChildren(svgIcon('check'));
        setTimeout(() => { b.classList.remove('done'); b.replaceChildren(svgIcon('copy')); }, 1400);
      });
    });
    return b;
  }
  function copyText(t) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(t).catch(() => fallbackCopy(t));
    return Promise.resolve(fallbackCopy(t));
  }
  function fallbackCopy(t) {
    const ta = h('textarea', { style: { position: 'fixed', top: '-1000px', opacity: '0' } });
    ta.value = t;
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (e) { /* ignore */ }
    ta.remove();
  }
  function hashEl(value, o) {
    o = o || {};
    if (!value) return h('span', { class: 'muted' }, '—');
    const text = o.full ? String(value) : short(value, o.head, o.tail);
    return h('span', { class: 'hash' + (o.full ? ' full' : ''), title: String(value) }, h('span', { text }), copyBtn(value));
  }
  function badge(kind, text) {
    const ic = { good: '✓', bad: '✗', warn: '!', info: '•', wait: '○' }[kind];
    return h('span', { class: 'badge ' + kind }, kind === 'run' ? h('span', { class: 'spin' }) : h('span', { class: 'ic', text: ic }), text);
  }
  function explain(text) { return h('p', { class: 'explain' }, text); }
  function source() {
    const p = h('p', { class: 'source' }, 'Source: ');
    for (const part of arguments) add(p, typeof part === 'string' ? part : h('code', { text: part.code }));
    return p;
  }
  function kv(rows, cls) {
    const dl = h('dl', { class: 'kv' + (cls ? ' ' + cls : '') });
    for (const r of rows) {
      if (!r) continue;
      dl.appendChild(h('dt', { text: r[0] }));
      dl.appendChild(h('dd', {}, r[1], r[2] ? explain(r[2]) : null));
    }
    return dl;
  }
  function card(o, ...kids) {
    o = o || {};
    const c = h('section', { class: 'card' + (o.accent ? ' accent' : '') + (o.actor ? ' actor-' + o.actor : ''), id: o.id || null });
    if (o.title || o.right) {
      c.appendChild(h('div', { class: 'card-head' },
        h('div', {}, o.title ? h('h2', { text: o.title }) : null, o.sub ? h('div', { class: 'card-sub', text: o.sub }) : null),
        h('div', { class: 'spacer' }), o.right || null));
    }
    add(c, kids);
    return c;
  }
  function notice(kind, title, text, extra) {
    const ic = { warn: '!', bad: '✗', good: '✓', info: 'i' }[kind] || 'i';
    return h('div', { class: 'notice ' + kind }, h('span', { class: 'ic', text: ic }),
      h('div', {}, title ? h('p', { class: 'title', text: title }) : null, text ? h('p', { text }) : null, extra || null));
  }
  function metric(k, v, e) {
    return h('div', { class: 'metric' }, h('div', { class: 'k', text: k }), h('div', { class: 'v' }, v), e ? h('div', { class: 'e', text: e }) : null);
  }
  function pageHead(actor, actorText, title, lede, actions) {
    return h('div', { class: 'page-head actor-' + actor },
      h('div', {}, h('div', { class: 'eyebrow-actor', text: actorText }), h('h1', { text: title }), lede ? h('p', { class: 'lede', text: lede }) : null),
      actions && actions.length ? h('div', { class: 'actions' }, actions) : null);
  }

  // ------------------------------------------------------------------ jobs and actions
  function runningJob() { return S.status && S.status.job && S.status.job.status === 'running' ? S.status.job : null; }
  function isBusy() { return !!runningJob(); }
  function jobIs(kinds, person) {
    const j = runningJob();
    if (!j) return false;
    if (kinds.indexOf(j.kind) < 0) return false;
    if (person === undefined) return true;
    const p = j.params || {};
    return p.person === person || (j.kind === 'double_vote' && person === 'bob');
  }
  function actBtn(label, action, params, o) {
    o = o || {};
    const running = o.runningWhen ? o.runningWhen() : false;
    const b = h('button', { class: 'btn ' + (o.kind || ''), type: 'button' }, running ? h('span', { class: 'spin' }) : null, running ? (o.runningLabel || label) : label);
    const reason = o.disabled || (isBusy() ? 'Another action is running.' : null);
    if (reason) { b.disabled = true; b.title = reason; } else if (o.title) b.title = o.title;
    b.addEventListener('click', () => {
      if (o.confirm && !window.confirm(o.confirm)) return;
      act(action, typeof params === 'function' ? params() : (params || {}));
    });
    return b;
  }
  async function act(action, params, force) {
    const body = { action, params: Object.assign({}, params || {}, force ? { force: true } : {}) };
    let r, j;
    try {
      r = await fetch('/api/action', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Pop-UI': '1' }, body: JSON.stringify(body) });
      j = await r.json();
    } catch (e) {
      toast('The demo server did not answer', 'Is python3 demo/ui/server.py still running? (' + e + ')');
      return null;
    }
    if (r.status === 202 && j.job) {
      S.mine.add(j.job.id);
      S.consoleSel = j.job.id;
      kick();
      return j.job;
    }
    if (j.code === 'near_midnight') {
      toast('Close to UTC midnight', j.error, [
        { label: 'Wait for the next UTC day', fn: () => act('wait_midnight', {}) },
        { label: 'Go ahead anyway', fn: () => act(action, params, true) },
      ], 'warn');
      return null;
    }
    toast(j.code === 'busy' ? 'Busy' : 'Not possible yet', j.error || ('HTTP ' + r.status));
    return null;
  }
  function toast(title, text, actions, kind) {
    const box = $('#toasts');
    const t = h('div', { class: 'toast' + (kind === 'ok' ? ' ok' : ''), role: 'status' },
      h('div', { class: 't-title', text: title }), text ? h('div', { text }) : null);
    const row = h('div', { class: 't-actions' });
    (actions || []).forEach((a) => row.appendChild(h('button', { class: 'btn small', type: 'button', onclick: () => { t.remove(); a.fn(); } }, a.label)));
    row.appendChild(h('button', { class: 'btn small', type: 'button', onclick: () => t.remove() }, 'Dismiss'));
    t.appendChild(row);
    box.appendChild(t);
    setTimeout(() => t.remove(), actions && actions.length ? 45000 : kind === 'ok' ? 7000 : 15000);
  }

  // ------------------------------------------------------------------ theme
  function initTheme() {
    const q = new URLSearchParams(location.search);
    const t = q.get('theme');
    if (t === 'light' || t === 'dark') { S.pinnedTheme = t; document.documentElement.setAttribute('data-theme', t); }
    else {
      let saved = null;
      try { saved = localStorage.getItem('pop-ui-theme'); } catch (e) { saved = null; }
      if (saved === 'light' || saved === 'dark') document.documentElement.setAttribute('data-theme', saved);
      else document.documentElement.removeAttribute('data-theme');
    }
    if (q.get('console') === 'open') S.consoleOpen = true;
    $('#theme-toggle').addEventListener('click', () => {
      const cur = document.documentElement.getAttribute('data-theme') ||
        (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
      const next = cur === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      if (!S.pinnedTheme) { try { localStorage.setItem('pop-ui-theme', next); } catch (e) { /* ignore */ } }
    });
  }

  // ------------------------------------------------------------------ routing
  function parseRoute() {
    const parts = (location.hash || '').replace(/^#\/?/, '').split('/').filter(Boolean);
    const screen = SCREENS.indexOf(parts[0]) >= 0 ? parts[0] : 'overview';
    S.route = { screen, arg: parts[1] || null, anchor: parts[2] || (screen !== 'voter' ? parts[1] : null) || null };
    document.querySelectorAll('.tab').forEach((a) => {
      const on = a.getAttribute('data-screen') === screen;
      a.classList.toggle('active', on);
      if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
      if (a.getAttribute('data-screen') === 'voter' && screen === 'voter' && S.route.arg) a.setAttribute('href', '#/voter/' + S.route.arg);
    });
    S.scrolled = null;
    renderScreen(true);
  }

  // ------------------------------------------------------------------ header
  function tipAgeMs() { return S.status && S.status.tip_at ? Date.now() - S.status.tip_at * 1000 : 0; }
  function epochLeftMs() {
    const st = S.status;
    if (!st || !st.tip || st.tip.slots_to_epoch_end === undefined) return null;
    const slotMs = st.slot_length_ms || 1000;
    return st.tip.slots_to_epoch_end * slotMs - tipAgeMs();
  }
  const HDR = {};
  function stat(cls) {
    const box = h('div', { class: 'stat ' + (cls || '') });
    const main = h('span', { class: 'stat-main' });
    const sub = h('span', { class: 'stat-sub' });
    box.append(main, sub);
    return { box, main, sub };
  }
  function setText(el, t) { if (el.textContent !== t) el.textContent = t; }
  function renderHeader() {
    const el = $('#status');
    if (!HDR.built) {
      HDR.dev = stat(); HDR.devDot = h('span', { class: 'dot' }); HDR.devText = h('span'); HDR.dev.main.append(HDR.devDot, HDR.devText);
      HDR.epoch = stat(); HDR.epoch.sub.setAttribute('data-live', 'epoch-left');
      HDR.slot = stat('optional');
      HDR.utc = stat(); HDR.utc.box.setAttribute('data-live', 'utc-box'); HDR.utc.main.setAttribute('data-live', 'utc'); HDR.utc.sub.setAttribute('data-live', 'day-left');
      HDR.job = stat('job'); HDR.jobText = h('span'); HDR.job.main.append(h('span', { class: 'spin', style: { marginRight: '8px', color: 'var(--c-voter)' } }), HDR.jobText);
      HDR.job.sub.setAttribute('data-live', 'job-step');
      el.replaceChildren(HDR.dev.box, HDR.epoch.box, HDR.slot.box, HDR.utc.box, HDR.job.box);
      HDR.built = true;
    }
    const st = S.status;
    const show = (o, on) => { o.box.style.display = on ? '' : 'none'; };
    if (!st || S.offline) {
      HDR.dev.box.className = 'stat warn';
      setText(HDR.devText, st ? 'Server not reachable' : 'Connecting…');
      setText(HDR.dev.sub, st ? 'is python3 demo/ui/server.py running?' : '');
      [HDR.epoch, HDR.slot, HDR.job].forEach((o) => show(o, false));
      tickLive();
      return;
    }
    const dv = st.devnet;
    const tip = st.tip;
    HDR.dev.box.className = 'stat ' + dv;
    setText(HDR.devText, { running: 'Devnet running', stopped: 'Devnet stopped', starting: 'Devnet starting', unknown: 'Devnet: checking' }[dv] || dv);
    setText(HDR.dev.sub, tip ? 'block ' + fmtInt(tip.block) : (dv === 'stopped' ? 'start it on the Overview' : 'waiting for the node'));
    show(HDR.epoch, !!tip); show(HDR.slot, !!tip);
    if (tip) {
      setText(HDR.epoch.main, 'Epoch ' + tip.epoch);
      setText(HDR.slot.main, 'Slot ' + fmtInt(tip.slot));
      setText(HDR.slot.sub, 'UTC day ' + (tip.utc_day !== undefined ? tip.utc_day : '—'));
    }
    const j = runningJob();
    show(HDR.job, !!j);
    if (j) { setText(HDR.jobText, j.title); HDR.job.box.title = j.title; }
    tickLive();
  }
  function msToMidnight() { return 86400000 - (Date.now() % 86400000); }
  function jobStepText(j) {
    if (!j) return '';
    const el = j.current_start ? (Date.now() / 1000 - j.current_start) : (Date.now() / 1000 - j.started);
    return (j.current ? j.current : 'working') + ', ' + Math.max(0, el).toFixed(0) + ' s';
  }

  // ------------------------------------------------------------------ live bits (every second)
  function tickLive() {
    document.querySelectorAll('[data-live]').forEach((el) => {
      const k = el.getAttribute('data-live');
      if (k === 'utc') el.textContent = utcTime(Date.now());
      else if (k === 'day-left') el.textContent = 'UTC day ends in ' + fmtLeft(msToMidnight());
      else if (k === 'utc-box') el.classList.toggle('warn', msToMidnight() < 20 * 60000);
      else if (k === 'epoch-left') el.textContent = (el.getAttribute('data-prefix') || 'ends in ') + fmtClock(epochLeftMs());
      else if (k === 'job-step') el.textContent = jobStepText(runningJob());
      else if (k === 'last-line') {
        const lines = jobLines().filter((l) => l.t !== 'meta');
        const t = lines.length ? lines[lines.length - 1].x : '';
        if (el.textContent !== t) { el.textContent = t; el.title = t; }
      }
      else if (k === 'elapsed') {
        const t0 = Number(el.getAttribute('data-t0'));
        if (t0) el.textContent = ((Date.now() / 1000 - t0)).toFixed(1) + ' s';
      }
    });
  }

  // ------------------------------------------------------------------ shared lookups
  function legend(kh) { return (S.state && S.state.legend && kh && S.state.legend[kh]) || null; }
  function optionLabel(i) { const o = (S.state && S.state.options) || []; return o[i] !== undefined ? o[i] : '#' + i; }
  function stepDone(k) { const s = S.state && S.state.steps && S.state.steps[k]; return !!(s && s.done); }
  function scenarioReady() { return stepDone('survey') && stepDone('credentials') && stepDone('deploy'); }
  function linkTo(href, text) { return h('a', { href, text }); }
  function jobLines() { const j = runningJob(); return j && S.run.id === j.id ? S.run.lines : []; }

  // ================================================================== OVERVIEW
  function renderOverview() {
    const st = S.state;
    const intro = h('div', {},
      h('h1', { text: 'One person, one vote for Cardano governance' }),
      h('p', { class: 'lede', text: 'Persons answer a CIP-179 survey as Keyholders. Each answer carries a zero-knowledge proof that its fresh key belongs to an adult holding a credential from a registered issuer, and the Plutus V3 script pop_attest verifies that proof on chain. The tally counts one response per nullifier, that is per person, and shows the stake-weighted DRep vote on the linked Info action beside it, never merged with it. In this scenario one large DRep outvotes everyone by stake, while the persons decide the other way.' }));
    const tpl = document.getElementById('diagram-template');
    const diagram = card({ title: 'How a vote flows', sub: 'Issuance and proving happen off-chain. On chain, issuer_registry anchors the issuer’s key, and pop_attest verifies each proof inside its vote transaction.' },
      tpl.content.cloneNode(true),
      h('p', { class: 'source', text: 'The holder’s funded wallet never appears on chain: a relayer builds and pays for the vote transaction, and the holder co-signs it with a fresh key kh made for this survey only.' }));
    return h('div', {},
      h('div', { class: 'ov-top' }, intro, runPanel(st)),
      diagram,
      h('div', { class: 'section ov-steps' }, stepsCard(st), checklistCard(st)),
      h('div', { class: 'section' }, deploymentCard(st)));
  }

  function runPanel(st) {
    const cl = st.checklist || [];
    const n = cl.filter((x) => x.done).length;
    const j = runningJob();
    const prep = st.steps && st.steps.devnet;
    const prepareBtn = actBtn('Prepare scenario', 'prepare', {}, {
      kind: 'primary big', runningWhen: () => jobIs(['prepare']), runningLabel: 'Preparing…',
      confirm: prep ? 'Prepare the scenario from scratch? This stops the devnet, deletes demo/ui/state and starts a fresh chain.' : null,
    });
    let live = null;
    if (j && (j.kind === 'prepare' || j.kind === 'step')) {
      live = h('div', { class: 'inset small' }, h('div', { class: 'row' }, badge('run', 'Running'), h('strong', { text: j.title })),
        h('div', { class: 'ink2', style: { marginTop: '6px', overflowWrap: 'anywhere' } }, h('code', { text: '$ ' + (j.current_cmd || '…') })),
        h('div', { class: 'timer', style: { marginTop: '4px' }, 'data-live': 'job-step' }, jobStepText(j)),
        lastLineOf());
    }
    return card({ title: 'Scenario', actor: 'tally', right: badge(n === cl.length && cl.length ? 'good' : 'info', n + ' of ' + cl.length + ' done') },
      h('div', { class: 'ov-run' },
        h('div', { class: 'progress', 'aria-hidden': 'true' }, h('span', { style: { width: (cl.length ? (100 * n / cl.length) : 0) + '%' } })),
        h('div', { class: 'row' }, prepareBtn),
        h('p', { class: 'explain', style: { marginTop: 0 }, text: 'Runs steps 1 to 8 below, as run-demo.sh sections 0 to 5 do. About 2 to 5 minutes; then the persons vote on the Voter screen.' }),
        live,
        h('div', { class: 'row' },
          actBtn('Stop the devnet', 'stop', {}, { kind: 'small' }),
          actBtn('Reset scenario', 'reset', {}, { kind: 'small danger', confirm: 'Reset the scenario? This stops the devnet and deletes demo/ui/state.' }))));
  }

  function stepsCard(st) {
    const order = st.step_order || [];
    const j = runningJob();
    const list = h('ul', { class: 'checklist' });
    order.forEach((k, i) => {
      const done = stepDone(k);
      const prevDone = i <= 1 || (stepDone('devnet') && order.slice(1, i).every(stepDone));
      const running = j && ((j.kind === 'step' && j.params && j.params.step === k) || (j.kind === 'prepare' && !done && order.slice(0, i).every(stepDone)));
      list.appendChild(h('li', { class: (done ? 'done' : '') + (running ? ' running' : '') },
        h('span', { class: 'mark' }, done ? '✓' : running ? h('span', { class: 'spin' }) : String(i + 1)),
        h('span', { class: 'lbl', text: st.step_titles[k] }),
        done ? badge('good', 'Done') : actBtn('Run', 'step', { step: k }, { kind: 'small', disabled: !prevDone ? 'Run the steps above first.' : null })));
    });
    return card({ title: 'Preparation, step by step', sub: 'The same commands as Prepare scenario, one step at a time.' }, list);
  }

  function checklistCard(st) {
    const cl = st.checklist || [];
    const list = h('ul', { class: 'checklist' });
    const groups = [['vote', 'Votes (Voter screen)'], ['attack', 'Attacks (Attacks screen)'], ['tally', 'Tally (Results screen)']];
    for (const [g, title] of groups) {
      list.appendChild(h('li', { class: 'group-title', text: title }));
      cl.filter((x) => x.group === g).forEach((x) => list.appendChild(h('li', { class: x.done ? 'done' : '' },
        h('span', { class: 'mark' }, x.done ? '✓' : ''), h('span', { class: 'lbl', text: x.label }))));
    }
    return card({ title: 'The demo', sub: 'What the scenario shows once it is prepared.' }, list);
  }

  function lastLineOf() {
    return h('div', { class: 'timer', 'data-live': 'last-line', style: { marginTop: '6px', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' } });
  }

  function deploymentCard(st) {
    const d = st.deployment;
    if (!d) {
      return card({ title: 'Deployment', sub: 'From ' + st.deployment_file }, h('p', { class: 'empty' }, h('strong', { text: 'Not built yet. ' }), 'Step 3 builds the scripts with pop onchain build and deploys them with pop deploy.'));
    }
    const c = d.chain || {};
    const fact = (k, v, e) => h('div', { class: 'fact' }, h('div', { class: 'k', text: k }), h('div', { class: 'v' }, v), e ? h('div', { class: 'e', text: e }) : null);
    return card({ title: 'Deployment', sub: 'The UI’s own deployment file, ' + d.file + ', written by pop onchain build and completed by pop deploy.' },
      h('div', { class: 'facts' },
        fact('issuer_registry script', hashEl(d.issuer_registry.hash, { head: 10, tail: 8 }), 'Policy id of the registry NFTs; ' + fmtInt(d.issuer_registry.size) + ' bytes.'),
        fact('pop_attest verifier', hashEl(d.pop_attest.hash, { head: 10, tail: 8 }), 'The published template applied to the registry and the verifying key; ' + fmtInt(d.pop_attest.size) + ' bytes.'),
        fact('circuit_id', hashEl(d.circuit_id, { head: 10, tail: 8 }), 'BLAKE2b-256 of the Groth16 verifying key; surveys name it in key 9.'),
        fact('pop_attest template', hashEl(d.pop_attest.template_hash, { head: 10, tail: 8 }), 'Before parameter application.'),
        fact('Registry address', hashEl(d.issuer_registry.address, { head: 14, tail: 8 }), 'Holds one UTxO per issuer entry.'),
        fact('pop_attest reward account', hashEl(d.pop_attest.reward_address, { head: 14, tail: 8 }), 'Each vote withdraws its balance, which runs the script.'),
        fact('Reference scripts', h('span', {}, hashEl(c.pop_attest_ref, { head: 8, tail: 4 }), ' ', hashEl(c.issuer_registry_ref, { head: 8, tail: 4 })), c.reference_tx ? 'Published by pop deploy at an address nobody can spend from.' : 'Not deployed yet.'),
        fact('Chain', h('span', { text: c.system_start ? 'system start ' + c.system_start : 'not deployed' }), c.deployed_at ? 'Deployed at ' + c.deployed_at + '.' : null),
        fact('Compiled with', h('span', { text: d.aiken_version || '—' }), d.sources ? d.sources.files + ' source files, BLAKE2b-256 ' + short(d.sources.blake2b_256, 8, 4) : null)));
  }

  // ================================================================== ISSUER
  function renderIssuer() {
    const st = S.state, iss = st.issuer || {};
    const reg = iss.registry, e = iss.entry;
    const head = pageHead('issuer', 'Issuer', 'Mock National ID Authority',
      'It checks each applicant’s national id once (a mock of the paper’s PAV oracle) and signs personhood credentials. Its key is anchored on chain in issuer_registry, the root of trust that pop_attest reads in every vote.',
      stepDone('credentials') ? [] : [actBtn('Issue the missing credentials', 'step', { step: 'credentials' }, { disabled: !stepDone('issuer') ? 'Register the issuer first (Overview, step 4).' : null })]);

    let entry;
    if (!reg) {
      entry = card({ title: 'Registry entry', actor: 'issuer', accent: true }, h('p', { class: 'empty' }, h('strong', { text: 'Not registered yet. ' }), 'Step 4 runs pop issuer init and pop issuer register.'),
        actBtn('Register the issuer', 'step', { step: 'issuer' }, { kind: 'primary', disabled: !stepDone('deploy') ? 'Deploy the scripts first (Overview, step 3).' : null }));
    } else {
      const pt = (x, y) => h('span', { class: 'stack', style: { gap: '4px' } }, h('span', {}, 'x ', hashEl(x, { head: 12, tail: 8 })), h('span', {}, 'y ', hashEl(y, { head: 12, tail: 8 })));
      entry = card({ title: 'Registry entry', actor: 'issuer', accent: true, sub: 'The issuer’s UTxO at issuer_registry: one NFT and an inline datum, read from the chain.', right: badge('good', 'Registered and authorized') },
        kv([
          ['Entry NFT', h('span', {}, hashEl(reg.registry_policy, { head: 8, tail: 4 }), ' . ', hashEl(reg.asset_name, { head: 10, tail: 6 })), 'Policy id = the issuer_registry script hash; asset name = BLAKE2b-256 of a domain tag and the spent seed UTxO’s reference, so there is only one.'],
          ['Issuer key ipk', e ? pt(e.ipk_x, e.ipk_y) : hashEl(iss.info && iss.info.ipk_x), 'A Jubjub point. The registry refused it unless it is on the curve and not of small order (SPEC v1.2 §6.1).'],
          ['H(ipk)', e ? pt(e.prf_base_x, e.prf_base_y) : '—', 'The PRF base for pseudonyms and nullifiers. At registration issuer_registry checked it against a hint (SPEC §6.1), so no other base can be listed for this key.'],
          ['Admin', hashEl(e ? e.admin : reg.admin), 'Key hash that signed the registration; it alone can update or close the entry.'],
          ['Authorization', e ? hashEl(e.info, { head: 16, tail: 8 }) : '—', 'The issuer’s Schnorr signature on the entry and the admin, in the datum’s info field. The script does not read it; pop issuer register verified it after reading the entry back, and pop survey create lists only authorized entries.'],
          ['Revocation root', h('span', { class: 'mono', text: e ? e.revocation_root : '—' }), 'Reserved: revocation is designed (SPEC §4) but not in the v1 circuit.'],
          ['Registration', hashEl(reg.register_tx), 'Seed ' + short(reg.seed, 10, 4) + '; registered ' + (reg.registered_at || '') + '.'],
          ['Registry UTxO', hashEl(e ? e.utxo : reg.utxo, { head: 10, tail: 6 }), e ? fmtAda(e.lovelace) + ' locked with the NFT.' : null],
        ], 'wide'),
        source('the datum from ', { code: 'cardano-cli conway query utxo --address <registry address> --output-json' }, ' (the query pop issuer register makes to read the entry back); the NFT, seed and transaction from pop’s ', { code: 'issuers/mock-nid/registry.json' }, '.'));
    }

    const pav = (iss.pav && iss.pav.records) || {};
    const pavRows = Object.keys(pav).sort();
    const pavCard = card({ title: 'Applicant check', actor: 'issuer', sub: 'The mock PAV oracle: one PRF key per national id.' },
      explain('The holder sends P_U = [K]·H(ipk) with proofs of knowledge of K and of the holder key. The same P_U for a known id is a renewal (same K, same nullifiers); another P_U for a known id is refused. That is the issuer’s Sybil-resistance duty: a second credential would mean a second nullifier.'),
      pavRows.length ? h('div', { class: 'table-wrap', style: { marginTop: '12px' } }, h('table', { class: 't' },
        h('thead', {}, h('tr', {}, h('th', { text: 'National id' }), h('th', { class: 'num', text: 'Revocation id' }), h('th', { text: 'P_U (certified PRF point)' }))),
        h('tbody', {}, pavRows.map((id) => h('tr', {}, h('td', { class: 'mono', text: id }), h('td', { class: 'num', text: String(pav[id].revocation_id) }), h('td', {}, hashEl(pav[id].prf_point, { head: 10, tail: 4 }))))))) : h('p', { class: 'empty', text: 'No applicant admitted yet.' }),
      source('pop’s ', { code: 'issuers/mock-nid/pav.json' }, '.'));

    const people = st.people || {};
    const rows = PEOPLE.map((n) => people[n]).filter(Boolean);
    const issued = rows.filter((p) => p.credential);
    const credTable = card({ title: 'Credentials issued', actor: 'issuer', sub: 'Issuance is off-chain; nothing about the holders is published.' },
      issued.length ? h('div', { class: 'table-wrap' }, h('table', { class: 't' },
        h('thead', {}, h('tr', {}, ['Holder', 'National id', 'Revocation id', 'Adult since', 'Expiry', 'Admission', 'Eligible today'].map((t, i) => h('th', { class: i === 2 ? 'num' : null, text: t })))),
        h('tbody', {}, issued.map((p) => {
          const a = p.credential.attributes || {};
          const is = p.issuance || {};
          const adult = popDay(is.adult_since) || dayToDate(a.adult_since);
          const elig = is.eligible_today === 'true';
          const tipDay = S.status && S.status.tip && S.status.tip.utc_day !== undefined ? S.status.tip.utc_day : Math.floor(Date.now() / 86400000);
          const why = a.adult_since > tipDay ? 'No, under 18' : a.expiry < tipDay ? 'No, expired' : 'No';
          return h('tr', {}, h('td', { class: 'who', text: p.display }), h('td', { class: 'mono', text: (p.request && p.request.identifier) || p.nid }),
            h('td', { class: 'num', text: String(a.revocation_id) }), h('td', { text: adult }), h('td', { text: popDay(is.expiry) || dayToDate(a.expiry) }),
            h('td', { text: is.admission || '—' }), h('td', {}, is.eligible_today ? (elig ? badge('good', 'Yes') : badge('bad', why)) : '—'));
        })))) : h('p', { class: 'empty', text: 'No credential yet.' }),
      source({ code: 'pop issuer issue' }, ' and ', { code: 'pop holder accept' }, ' output; the attributes from each holder’s credential file.'));

    const pending = rows.filter((p) => !p.credential);
    const reqCard = card({ title: 'Requests', actor: 'issuer', sub: 'Requests without a credential.' },
      pending.length ? h('div', { class: 'stack' }, pending.map((p) => {
        const is = p.issuance;
        const refused = is && is.refused;
        return h('div', { class: 'inset' },
          h('div', { class: 'row' }, h('strong', { text: p.display }), h('span', { class: 'mono ink2', text: 'national id ' + p.nid }),
            refused ? badge('bad', 'Refused') : p.request ? badge('wait', 'Pending') : badge('info', 'Not requested'), h('span', { class: 'spacer' }),
            actBtn(refused ? 'Try again' : 'Issue credential', 'issue', { person: p.name }, { kind: 'small', runningWhen: () => jobIs(['issue'], p.name), disabled: !stepDone('issuer') ? 'Register the issuer first.' : null })),
          refused ? h('p', { class: 'explain' }, h('strong', { text: 'pop issuer issue: ' }), refused) : null,
          p.name === 'mallory' ? explain('Mallory asks for a second credential under Alice’s national id with a fresh key K. The oracle refuses it: a different P_U for a known id is not a renewal.') : null);
      })) : h('p', { class: 'empty', text: 'No pending request.' }));
    return h('div', {}, head, h('div', { class: 'grid-main' }, entry, h('div', { class: 'stack' }, pavCard, reqCard)), h('div', { class: 'section' }, credTable));
  }

  // ================================================================== VOTER
  function renderVoter() {
    const st = S.state;
    const name = PEOPLE.indexOf(S.route.arg) >= 0 ? S.route.arg : 'alice';
    const p = st.people[name];
    const rounds = p.rounds || [];
    const latest = rounds.length ? rounds[rounds.length - 1] : null;
    const picker = h('div', { class: 'picker', role: 'tablist', 'aria-label': 'Person' }, PEOPLE.map((n) => {
      const q = st.people[n];
      const voted = (q.rounds || []).some((r) => r.submit && r.submit.tx_id);
      const refused = (q.rounds || []).some((r) => r.refusal) || (q.issuance && q.issuance.refused);
      const tag = n === 'frank' ? 'under 18' : n === 'mallory' ? 'no credential' : null;
      return h('a', { class: 'pick' + (n === name ? ' active' : ''), href: '#/voter/' + n, role: 'tab', 'aria-selected': n === name ? 'true' : 'false' },
        h('span', { class: 'avatar', text: DISPLAY[n][0] }), DISPLAY[n],
        voted ? h('span', { class: 'tag good', text: '✓ voted' }) : refused ? h('span', { class: 'tag bad', text: '✗ refused' }) : tag ? h('span', { class: 'tag', text: tag }) : null);
    }));
    const head = pageHead('voter', 'Voter', name === 'mallory' ? 'Mallory has no credential' : p.display + ' answers the survey',
      'The holder’s device. The credential and its secrets stay here; only a proof, a fresh key kh and the answer leave it, through a relayer.');
    if (name === 'mallory') return h('div', {}, head, picker, mallory(p));
    const left = h('div', { class: 'stack' }, credentialCard(p), latest && latest.prepare && latest.prepare.ok && latest.kind !== 'change' ? chainSees(latest) : null);
    const submitted = rounds.some((r) => r.submit && r.submit.tx_id);
    const inFlight = latest && latest.prepare && latest.prepare.ok && !(latest.submit && latest.submit.tx_id);
    // the vote under way (or done) comes first; the question, or the change of answer, follows
    const right = h('div', { class: 'stack' }, inFlight || (submitted && latest && latest.submit) ? [flowCard(p, latest), inFlight ? null : questionCard(p, latest)] : [questionCard(p, latest), flowCard(p, latest)]);
    const older = rounds.slice(0, -1).reverse();
    return h('div', {}, head, picker, h('div', { class: 'grid-voter' }, left, right),
      older.length ? h('div', { class: 'section' }, historyCard(p, older)) : null);
  }

  function mallory(p) {
    const is = p.issuance;
    return h('div', { class: 'grid-voter' },
      card({ title: 'No credential', actor: 'issuer', accent: true },
        is && is.refused ? notice('bad', 'The issuer refused Mallory’s request', is.refused) : notice('info', 'Not requested yet', 'Step 5 (or the Issuer screen) sends Mallory’s request.'),
        explain('Mallory asked for a credential under national id ' + p.nid + ', which Alice already holds, with a fresh PRF key K. A second credential would give her a second nullifier, that is a second vote. The mock PAV oracle admits each national id once; the same P_U again would only be a renewal.'),
        source({ code: 'pop issuer issue mock-nid --request …/holders/mallory/requests/mock-nid.json' }, ' (expected to fail).')),
      card({ title: 'What this means for voting' },
        explain('Without a credential Mallory cannot produce an attestation: pop vote prepare needs one, and pop_attest verifies a Groth16 proof of a credential signed under a registered issuer key. She can still answer as a plain Keyholder, like the Sybil on the Attacks screen, but the personhood tally does not count such a response.'),
        h('div', { class: 'row', style: { marginTop: '12px' } }, linkTo('#/attacks', 'See the Sybil attack'))));
  }

  function credentialCard(p) {
    const c = p.credential;
    if (!c) {
      return card({ title: 'No credential yet', actor: 'issuer', accent: true }, explain('Step 5 on the Overview (or the Issuer screen) issues ' + p.display + '’s credential.'),
        actBtn('Issue credential', 'issue', { person: p.name }, { kind: 'primary', disabled: !stepDone('issuer') ? 'Register the issuer first.' : null, runningWhen: () => jobIs(['issue'], p.name) }));
    }
    const a = c.attributes || {};
    const tip = S.status && S.status.tip;
    const today = tip && tip.utc_day !== undefined ? tip.utc_day : Math.floor(Date.now() / 86400000);
    const adult = a.adult_since <= today, valid = today <= a.expiry;
    const chipProof = (t) => h('span', { class: 'chip proof' }, svgIcon('lock'), t);
    const chipUnused = (t) => h('span', { class: 'chip unused' }, svgIcon('dash'), t);
    const rows = [
      ['Holder key', hashEl(a.pk, { head: 8, tail: 6 }), chipProof('checked, hidden')],
      ['Pseudonym k_U', hashEl(a.pseudonym, { head: 8, tail: 6 }), chipProof('checked, hidden')],
      ['Name', h('span', { text: a.name }), chipUnused('not used')],
      ['Date of birth', h('span', { text: a.date_of_birth }), chipUnused('not used')],
      ['Citizenship', h('span', { text: String(a.citizenship) }), chipUnused('not used')],
      ['Adult since', h('span', { text: dayToDate(a.adult_since) + ' (day ' + a.adult_since + ')' }), adult ? chipProof('≤ today, hidden') : h('span', { class: 'chip fail' }, '✗ after today')],
      ['Expiry', h('span', { text: dayToDate(a.expiry) + ' (day ' + a.expiry + ')' }), valid ? chipProof('≥ today, hidden') : h('span', { class: 'chip fail' }, '✗ expired')],
      ['Revocation id', h('span', { text: String(a.revocation_id) }), chipUnused('reserved')],
    ];
    return h('section', { class: 'idcard' },
      h('div', { class: 'idcard-band' }, h('div', {}, h('div', { class: 'issuer', text: 'Mock National ID Authority' }), h('div', { class: 'doc', text: 'Personhood credential' })),
        h('span', { class: 'schema', text: c.schema_id || 'PHCADA01' })),
      h('div', { class: 'idcard-who' }, h('span', { class: 'avatar', text: p.display[0] }),
        h('div', {}, h('div', { class: 'name', text: p.display }), h('div', { class: 'meta', text: 'National id ' + ((p.request && p.request.identifier) || p.nid) + ', revocation id ' + a.revocation_id }))),
      h('table', { class: 'attrs' }, h('tbody', {}, rows.map((r) => h('tr', {}, h('td', { text: r[0] }), h('td', { class: 'val' }, r[1]), h('td', { class: 'use' }, r[2]))))),
      h('div', { class: 'idcard-note' }, 'The proof opens four attributes inside the circuit and checks them: the holder key signs the statement, the pseudonym equals PRF_K(ipk) = x([K]·H(ipk)), and adult_since ≤ today ≤ expiry. None of their values is disclosed; the chain learns only that the checks hold. The other attributes are not used.'),
      h('div', { class: 'idcard-foot' }, badge('good', 'Issuer signature verified'), ' ', 'by pop holder accept, which also checked that the credential certifies this holder’s keys.'));
  }

  function chainSees(r) {
    const pk = r.prepare || {};
    const iss = (S.state.issuer && S.state.issuer.entry) || {};
    const sc = S.state.scenario || {};
    return card({ title: 'What the chain sees', sub: 'The proof’s public inputs (SPEC §5.2), all that a verifier learns.' },
      kv([
        ['Issuer key x', hashEl(iss.ipk_x, { head: 10, tail: 6 }), 'Which registry entry vouches: the same for every holder of this issuer.'],
        ['Statement', h('span', {}, 'digest of the survey ', hashEl(sc.survey, { head: 8, tail: 4 }), ' and kh ', hashEl(pk.kh, { head: 8, tail: 4 })), 'Binds the proof to this survey and this voting key.'],
        ['Nullifier', hashEl(pk.nullifier, { head: 10, tail: 8 }), 'x([K]·H(ctx)): the same for every key attested with this credential in this survey, and unlinkable across surveys (under DDH).'],
        ['H(ipk), H(ctx)', h('span', { text: 'from the registry datum, and derived on chain from the survey reference' })],
        ['Today', h('span', { text: 'day ' + pk.today + ' (' + pk.today_date + ')' }), 'The validity interval of the vote transaction must lie inside this UTC day.'],
      ], 'tight'));
  }

  function questionCard(p, latest) {
    const sv = S.state.governance && S.state.governance.survey;
    const opts = S.state.options || [];
    const submitted = (p.rounds || []).filter((r) => r.submit && r.submit.tx_id);
    const onChain = submitted.length ? submitted[submitted.length - 1] : null;
    const inFlight = latest && latest.prepare && latest.prepare.ok && !(latest.submit && latest.submit.tx_id);
    const name = p.name;
    if (!scenarioReady()) {
      return card({ title: 'The survey', actor: 'voter' }, notice('info', 'Not ready yet', 'Prepare the scenario on the Overview first: the survey, the issuer and the credentials must exist.'),
        h('div', { class: 'row', style: { marginTop: '12px' } }, linkTo('#/overview', 'Go to the Overview')));
    }
    const mode = onChain && !inFlight ? 'change' : 'vote';
    const store = mode === 'change' ? S.changeAnswers : S.answers;
    if (!store[name]) {
      const cur = onChain ? onChain.answer : null;
      store[name] = mode === 'change' ? (opts.find((o) => o !== cur) || opts[0]) : (p.planned || opts[0]);
    }
    const locked = inFlight || isBusy();
    const group = h('div', { class: 'options', role: 'radiogroup', 'aria-label': 'Answer' }, opts.map((o) => {
      const sel = inFlight ? latest.answer === o : store[name] === o;
      const input = h('input', { type: 'radio', name: 'answer-' + name, value: o, checked: sel, disabled: locked });
      input.addEventListener('change', () => { store[name] = o; renderScreen(true); });
      return h('label', { class: 'option' + (sel ? ' selected' : '') + (locked ? ' disabled' : '') }, input, o);
    }));
    const question = (sv && sv.questions && sv.questions[0] && sv.questions[0].prompt) || 'Should Cardano fund a personhood pilot?';
    const near = msToMidnight() < 20 * 60000;
    let actions;
    if (inFlight) actions = h('p', { class: 'explain', text: 'Your answer “' + latest.answer + '” is on its way; follow the steps below.' });
    else if (mode === 'vote') {
      actions = h('div', { class: 'row' },
        actBtn('Generate proof', 'vote_prepare', () => ({ person: name, answer: store[name] }), { kind: 'primary big', runningWhen: () => jobIs(['vote_prepare', 'vote_all'], name), runningLabel: 'Proving…' }),
        name !== 'frank' ? actBtn('Run all four steps', 'vote_all', () => ({ person: name, answer: store[name] }), { kind: 'small', title: 'Prove, build, co-sign and submit in one go (as run-demo.sh does).' }) : null);
    } else {
      actions = h('div', { class: 'row' },
        actBtn('Change my answer', 'vote_change', () => ({ person: name, answer: store[name] }), { kind: 'primary', disabled: store[name] === onChain.answer ? 'Choose a different answer first.' : null, runningWhen: () => jobIs(['vote_change', 'change_all'], name) }),
        actBtn('Change in one go', 'change_all', () => ({ person: name, answer: store[name] }), { kind: 'small', disabled: store[name] === onChain.answer ? 'Choose a different answer first.' : null }));
    }
    const sref = String((S.state.scenario || {}).survey || '').split('#');
    if (mode === 'change') {
      return card({ title: 'Change your answer', actor: 'voter', sub: 'Now on chain: “' + onChain.answer + '”. A new response by the same key kh, relayed the same way, needs no new proof; CIP-179 counts a key’s latest response.' },
        h('div', { class: 'question', style: { fontSize: '19px' }, text: question }), group, actions);
    }
    return card({ title: 'The survey', actor: 'voter', sub: 'CIP-179 v5 survey ' + short(sref[0], 10, 6) + ' #' + (sref[1] || '0') + ', open until the end of epoch ' + ((S.state.scenario || {}).end_epoch || '—') + '.' },
      h('div', { class: 'question', text: question }),
      group,
      near && !inFlight ? notice('warn', 'Less than 20 minutes left in the UTC day', 'An attestation is valid only within its UTC day. run-demo.sh waits for the next day here; the server asks before proving.') : null,
      actions);
  }

  function flowCard(p, r) {
    const name = p.name;
    if (!scenarioReady()) return null;
    const kind = r ? r.kind : 'attested';
    const change = kind === 'change';
    const pk = (r && r.prepare) || {};
    const b = r && r.build, c = r && r.cosign, s = r && r.submit;
    const proving = jobIs(['vote_prepare', 'vote_all', 'double_vote', 'vote_change', 'change_all'], name) && (!r || !pk.ok && !r.refusal);
    const items = [];
    // 1. proof
    let st1 = 'pending', body1 = null;
    if (r && r.refusal) {
      st1 = 'refused';
      body1 = [notice('bad', 'pop vote prepare refused before proving', r.refusal.message),
        explain(p.display + ' turns 18 on ' + (p.credential ? dayToDate(p.credential.attributes.adult_since) : '—') + '. The circuit checks adult_since ≤ today, so no proof can exist; pop vote prepare refused' + (r.refusal.secs !== undefined && r.refusal.secs !== null ? ' after ' + secs(r.refusal.secs) : '') + ', before loading the 72 MB proving key.')];
    } else if (pk.ok === false) {
      st1 = 'refused';
      body1 = notice('bad', 'The command failed', pk.error);
    } else if (pk.ok) {
      st1 = 'done';
      body1 = change ? [kv([['kh', hashEl(pk.kh, { head: 10, tail: 8 }), 'The same key as before: it is already bound to the nullifier, so no proof is needed.'],
        ['Package', h('span', { class: 'mono', text: pk.package_name }), 'A new response only: ' + pk.metadata_bytes + ' bytes of label-17 metadata, no attestation.']])]
        : [h('div', { class: 'metrics' },
          metric('Proof size', h('span', {}, fmtInt(pk.proof_bytes), h('small', { text: ' bytes' })), 'Groth16 A, B, C on BLS12-381'),
          metric('Proving time', h('span', {}, pk.prove_s !== null ? Number(pk.prove_s).toFixed(1) : '—', h('small', { text: ' s' })), 'plus ' + secs(pk.key_load_s) + ' to load the 72 MB proving key'),
          metric('Today', h('span', {}, 'day ' + pk.today), pk.today_date + ' (UTC)'),
          metric('Redeemer', h('span', {}, fmtInt(pk.redeemer_bytes), h('small', { text: ' bytes' })), 'the attestation, H(ctx) hint counter ' + pk.h2c_counter)),
        kv([['Fresh key kh', hashEl(pk.kh, { head: 10, tail: 8 }), 'A payment key made for this survey only; it signs the vote transaction.'],
          ['Nullifier', hashEl(pk.nullifier, { head: 10, tail: 8 }), 'One per credential and survey: a second key attested with the same credential gets the same nullifier.'],
          ['Package', h('span', { class: 'mono', text: pk.package_name }), 'What the relayer receives. The file name says nothing about who made it.']]),
        source({ code: 'pop vote prepare' }, ' output and the package file it wrote.')];
    } else if (proving) {
      st1 = 'current';
      body1 = provingLive(change);
    } else st1 = 'current';
    const sum1 = pk.ok ? (change ? h('span', {}, 'Same key kh ', hashEl(pk.kh), '; no proof needed.')
      : h('span', {}, fmtInt(pk.proof_bytes) + '-byte proof in ' + secs(pk.prove_s) + ' (plus ' + secs(pk.key_load_s) + ' to load the proving key); kh ', hashEl(pk.kh), ', nullifier ', hashEl(pk.nullifier))) : null;
    items.push(flowItem(1, change ? 'New answer, same key' : 'Prove personhood', 'voter', 'on this device', st1, body1, sum1, name, !b));
    // 2. relayer builds
    let st2 = 'pending', body2 = null;
    if (b) {
      st2 = 'done';
      const u = b.attest_units || {};
      const lim = (S.state.limits && S.state.limits.steps) || 10000000000;
      body2 = [kv([
        ['Transaction id', hashEl(b.tx_id, { head: 10, tail: 8 })],
        ['Fee', h('span', {}, fmtInt(b.fee) + ' lovelace', h('span', { class: 'muted', text: ' (' + fmtAda(b.fee) + ')' })), 'Paid by the relayer.'],
        u.steps ? ['pop_attest', meter(u.steps / lim, fmtInt(u.steps) + ' CPU steps, ' + fmtPct(u.steps / lim) + ' of the per-transaction limit'), fmtInt(u.memory) + ' memory units; evaluated by cardano-cli with the ledger’s evaluator while building.'] : null,
        ['Size', h('span', { text: fmtInt(b.body_bytes) + ' bytes before signatures' }), 'The fee covers the two witnesses still to come.'],
      ]), source({ code: 'pop relay build' }, ' and ', { code: 'cardano-cli debug transaction view' }, ' of the body it wrote.')];
    } else if (pk.ok) {
      st2 = 'current';
      body2 = jobIs(['relay_build', 'vote_all', 'change_all', 'double_vote'], name) ? h('div', { class: 'live' }, phase('on', 'The relayer verifies the proof against the registry datum, then cardano-cli builds and evaluates pop_attest'))
        : h('div', {}, explain('The relayer checks the package and verifies the proof before paying for it, then builds the transaction with cardano-cli, which runs pop_attest with the ledger’s evaluator.'),
          h('div', { class: 'row', style: { marginTop: '10px' } }, actBtn('Send to relayer', 'relay_build', { person: name }, { kind: 'primary' })));
    }
    const u2 = (b && b.attest_units) || {};
    const lim2 = (S.state.limits && S.state.limits.steps) || 10000000000;
    const sum2 = b ? h('span', {}, 'Transaction ', hashEl(b.tx_id), '; fee ' + fmtInt(b.fee) + ' lovelace' + (u2.steps ? '; pop_attest ' + fmtPct(u2.steps / lim2) + ' of the CPU limit.' : '.')) : null;
    items.push(flowItem(2, 'The relayer builds the transaction', 'relayer', 'relayer', st2, body2, sum2, name, false));
    // 3. co-sign
    let st3 = 'pending', body3 = null;
    if (b) {
      st3 = c ? 'done' : 'current';
      body3 = [signList(r, !!c)];
      if (!c) body3.push(h('div', { class: 'row', style: { marginTop: '6px' } }, actBtn('Co-sign as kh', 'vote_cosign', { person: name }, { kind: 'primary', runningWhen: () => jobIs(['vote_cosign'], name), runningLabel: 'Checking and signing…' })));
      else body3.push(source({ code: 'pop vote cosign' }, ' checked all of the above, then witnessed the body with kh.'));
    }
    const sum3 = c ? h('span', {}, 'pop vote cosign checked the body against the package and witnessed it with kh ', hashEl(pk.kh), '.') : null;
    items.push(flowItem(3, 'Check and co-sign', 'voter', 'on this device', st3, body3, sum3, name, !s));
    // 4. on chain
    let st4 = 'pending', body4 = null;
    if (s) {
      st4 = 'done';
      body4 = [notice('good', 'Included in block ' + fmtInt(s.block) + ' (slot ' + fmtInt(s.slot) + ')', 'The node ran pop_attest again on submission and accepted the transaction' + (s.confirm_s !== null && s.confirm_s !== undefined ? '; confirmed after ' + secs(s.confirm_s) : '') + '.'),
        kv([['Transaction id', hashEl(s.tx_id, { head: 12, tail: 8 })], ['Signed size', h('span', { text: fmtInt(s.signed_bytes) + ' bytes' })]]),
        source({ code: 'pop relay submit' }, ', which waits until the node and Yaci Store have the transaction.')];
    } else if (c) {
      st4 = 'current';
      body4 = jobIs(['relay_submit', 'vote_all', 'change_all', 'double_vote'], name) ? h('div', { class: 'live' }, phase('on', 'The relayer adds its witness, submits, and waits for the block'))
        : h('div', {}, explain('The witness went back to the relayer, who adds its own and submits.'), h('div', { class: 'row', style: { marginTop: '10px' } }, actBtn('Relayer: submit', 'relay_submit', { person: name }, { kind: 'primary' })));
    }
    items.push(flowItem(4, 'On chain', 'relayer', 'relayer submits', st4, body4, null, name, true));
    const title = !r || r.refusal || pk.ok === false ? 'The vote, step by step'
      : r.kind === 'attested-new-key' ? 'A second key, voting “' + r.answer + '”'
        : change ? 'Changing the answer to “' + r.answer + '”' : 'Voting “' + r.answer + '”, step by step';
    return card({ title, actor: 'voter', sub: r && r.submit ? 'On chain. Folded steps open with Details.' : null }, h('ol', { class: 'flow' }, items));
  }

  function flowItem(n, title, actor, who, state, body, summary, person, keepOpen) {
    // a completed step folds to one line once a later step is under way; its details stay one click away
    const key = (person || '') + ':' + n;
    const folded = state === 'done' && summary && !keepOpen && !S.expanded[key];
    const toggle = state === 'done' && summary && !keepOpen ? h('button', { class: 'btn small', type: 'button', onclick: () => { S.expanded[key] = !S.expanded[key]; renderScreen(true); } }, folded ? 'Details' : 'Fold') : null;
    return h('li', { class: state + ' actor-' + actor, id: 'flow-' + n },
      h('span', { class: 'n' }, state === 'done' ? '✓' : state === 'refused' ? '✗' : String(n)),
      h('div', {}, h('div', { class: 'head' }, h('h3', { text: title }), h('span', { class: 'who', text: who }),
        state === 'done' ? badge('good', 'Done') : state === 'refused' ? badge('bad', 'Refused') : null, toggle ? h('span', { class: 'spacer' }) : null, toggle),
      folded ? h('div', { class: 'fold' }, summary) : body ? h('div', { class: 'body' }, body) : null));
  }
  function phase(state, text, extra) {
    return h('div', { class: 'phase ' + state }, h('span', { class: 'pm' }, state === 'ok' ? '✓' : state === 'on' ? h('span', { class: 'spin' }) : '○'), h('span', {}, text), extra || null);
  }
  function provingLive(change) {
    const lines = jobLines().map((l) => l.x);
    const has = (re) => lines.find((x) => re.test(x));
    const key = has(/^voting key kh = /);
    const loaded = has(/proving key loaded in ([0-9.]+)s/);
    const proved = has(/attestation proved in ([0-9.]+)s/);
    const j = runningJob();
    const t0 = j && j.current_start ? j.current_start : null;
    if (change) return h('div', { class: 'live' }, phase('on', 'Writing the new response package'));
    const lm = loaded ? /loaded in ([0-9.]+)s/.exec(loaded) : null, pm = proved ? /proved in ([0-9.]+)s/.exec(proved) : null;
    return h('div', { class: 'live' },
      phase(key ? 'ok' : 'on', 'Check the survey’s key 9, the issuer entry and the credential; make the fresh key kh'),
      phase(loaded ? 'ok' : key ? 'on' : 'wait', 'Load the 72 MB proving key', lm ? h('span', { class: 'timer', text: lm[1] + ' s' }) : null),
      phase(proved ? 'ok' : loaded ? 'on' : 'wait', 'Prove: Groth16 over BLS12-381, 256,611 constraints', pm ? h('span', { class: 'timer', text: pm[1] + ' s' }) : null),
      phase(proved ? 'on' : 'wait', 'Verify it against the on-chain registry datum and write the package'),
      t0 ? h('div', { class: 'timer' }, 'elapsed ', h('span', { 'data-live': 'elapsed', 'data-t0': String(t0) }, ((Date.now() / 1000 - t0)).toFixed(1) + ' s')) : null);
  }
  function meter(frac, label, inline) {
    return h('div', { class: 'meter' + (inline ? ' inline' : '') }, h('div', { class: 'track' }, h('div', { class: 'fill', style: { width: Math.min(100, frac * 100).toFixed(1) + '%' } })), h('span', { class: 'lbl', text: label }));
  }

  function signList(r, checked) {
    const b = r.build, pk = r.prepare || {};
    const u = b.attest_units || {};
    const lim = (S.state.limits && S.state.limits.steps) || 10000000000;
    const dep = S.state.deployment || {};
    const reward = dep.pop_attest && dep.pop_attest.reward_address;
    const w = (b.withdrawals || []).find((x) => x.address === reward) || (b.withdrawals || [])[0];
    const l17 = b.label17 || {};
    const ans = (l17.answers || [])[0];
    const opt = Array.isArray(ans) ? ans[ans.length - 1] : null;
    const mine = (b.required_signers || []).indexOf(pk.kh) >= 0;
    const lo = b.validity && b.validity.lower, up = b.validity && b.validity.upper;
    const items = [
      ['Transaction id', hashEl(b.tx_id, { head: 12, tail: 8 }), 'The co-signature covers exactly this body.'],
    ];
    if (r.kind !== 'change') {
      items.push(['Your attestation, as the redeemer of pop_attest’s withdrawal', null,
        'Withdraws ' + (w ? fmtAda(w.lovelace) : '—') + ' (the account’s whole balance) from ' + short(w && w.address, 14, 6) + '. cardano-cli ran pop_attest on it: ' + fmtInt(u.steps) + ' CPU steps (' + (u.steps ? fmtPct(u.steps / lim) : '—') + ' of the 10×10⁹ limit) and ' + fmtInt(u.memory) + ' memory units.']);
    }
    items.push(['kh among the required signers', h('span', {}, hashEl(pk.kh, { head: 10, tail: 6 }), mine ? h('span', { class: 'muted', text: '  your key' }) : null), 'Mechanism A of CIP-179: the response’s credential [0, kh] proves itself by this signature.']);
    items.push(['Your label-17 Keyholder response', null, 'Role ' + (l17.role !== undefined ? l17.role : '4') + ' (Keyholder), credential [0, kh], answer “' + (opt !== null ? optionLabel(opt) : r.answer) + '” (question 0, option ' + (opt !== null ? opt : '?') + '), CIP-179 spec version ' + (l17.spec_version || 5) + '; ' + pk.metadata_bytes + ' bytes of metadata.']);
    const window = b.posix ? utcTime(b.posix[0]) + ' to ' + utcTime(b.posix[1]) : null;
    items.push(['Validity interval', null, 'Slots ' + fmtInt(lo === null || lo === undefined ? 0 : lo) + ' to ' + fmtInt(up) + ' (upper bound exclusive)' + (window ? ', ' + window : '') + (pk.today_date ? ', inside the UTC day ' + pk.today_date : '') + '. It expires ' + (b.ttl !== null && b.ttl !== undefined ? fmtInt(b.ttl) + ' slots' : 'shortly') + ' after the tip the relayer built at, so it cannot be replayed after a newer answer.']);
    items.push(['The fee, paid by the relayer', null, fmtInt(b.fee) + ' lovelace (' + fmtAda(b.fee) + '). Your own wallet never appears on chain.']);
    return h('ul', { class: 'signlist' }, items.map((it) => h('li', {},
      h('span', { class: 'ic' + (checked ? ' ok' : ''), text: checked ? '✓' : '○' }),
      h('div', {}, h('div', { class: 'what' }, it[0], it[1] ? h('span', {}, ' ', it[1]) : null), it[2] ? h('div', { class: 'detail', text: it[2] }) : null))),
      h('li', {}, h('span', { class: 'ic' + (checked ? ' ok' : ''), text: checked ? '✓' : 'i' }), h('div', { class: 'detail', text: checked ? 'pop vote cosign checked each item against your package before witnessing.' : 'pop vote cosign checks each item against your package and refuses to sign anything else.' })));
  }

  function historyCard(p, older) {
    return card({ title: 'Earlier steps', sub: p.display + '’s earlier packages and transactions, newest first.' },
      h('div', { class: 'table-wrap' }, h('table', { class: 't' },
        h('thead', {}, h('tr', {}, ['Kind', 'Answer', 'kh', 'Nullifier', 'Transaction', 'Block'].map((t) => h('th', { text: t })))),
        h('tbody', {}, older.map((r) => h('tr', {},
          h('td', { text: r.kind === 'change' ? 'answer change' : r.kind === 'attested-new-key' ? 'second key' : r.refusal ? 'refused' : 'attested vote' }),
          h('td', { text: r.answer }), h('td', {}, hashEl((r.prepare || {}).kh)), h('td', {}, hashEl((r.prepare || {}).nullifier)),
          h('td', {}, hashEl((r.submit || {}).tx_id || (r.build || {}).tx_id)), h('td', { class: 'num', text: r.submit ? fmtInt(r.submit.block) : '—' })))))));
  }

  // ================================================================== RELAYER
  function renderRelayer() {
    const st = S.state;
    const rw = st.relayer_wallet && st.relayer_wallet.wallet;
    const head = pageHead('relayer', 'Relayer', 'Relayer',
      'It builds and pays for vote transactions, so a voter’s funded wallet never appears on chain. It sees only what a package carries: a fresh key, a nullifier, an answer and a proof. It can delay or drop a vote, but not change it or replay an older one.',
      [actBtn('Refresh wallet', 'relayer_show', {}, { disabled: !stepDone('survey') ? 'The relayer wallet is created in step 7.' : null }),
        actBtn('Fund +100 ADA', 'relayer_fund', {}, { disabled: !stepDone('survey') ? 'The relayer wallet is created in step 7.' : null, title: 'Another UTxO: pop relay build reserves the inputs of builds not yet submitted.' })]);
    const wallet = card({ title: 'Wallet', actor: 'relayer', accent: true },
      rw ? kv([['Address', hashEl(rw.address, { head: 14, tail: 8 })], ['Balance', h('span', { class: 'num', text: fmtAda(rw.lovelace) })], ['UTxOs', h('span', { text: String(rw.utxos) }), 'A build reserves its inputs until it is submitted or expires, so several UTxOs let votes overlap.']], 'stacked') : h('p', { class: 'empty', text: 'Not created yet (step 7).' }),
      st.relayer_wallet ? source({ code: 'pop wallet show relayer' }, ' at ' + st.relayer_wallet.at + '.') : null);
    const pkgs = st.packages || [];
    const pkgTable = card({ title: 'Packages received', actor: 'relayer', sub: 'Files under demo/ui/state/packages; their names are random.' },
      pkgs.length ? h('div', { class: 'table-wrap' }, h('table', { class: 't' },
        h('thead', {}, h('tr', {}, ['Package', 'Kind', 'kh', 'Nullifier', 'Day', 'Status', ''].map((t) => h('th', { text: t })))),
        h('tbody', {}, pkgs.map((pk) => {
          const rd = pk.round || {};
          const status = rd.submit ? badge('good', 'On chain') : rd.cosign ? badge('warn', 'Co-signed') : rd.build ? badge('wait', 'Built, awaiting co-signature') : badge('info', 'Received');
          const canBuild = rd.person && !rd.build;
          const canSubmit = rd.person && rd.cosign && !rd.submit;
          return h('tr', {}, h('td', { class: 'mono nowrap', text: pk.file }), h('td', { text: pk.attested ? 'attested vote' : 'answer change' }),
            h('td', {}, hashEl(pk.kh)), h('td', {}, pk.nullifier ? hashEl(pk.nullifier) : h('span', { class: 'muted', text: 'none (no proof)' })),
            h('td', { class: 'num', text: String(pk.today) }), h('td', {}, status),
            h('td', {}, canBuild ? actBtn('Build', 'relay_build', { package: pk.file }, { kind: 'small' }) : canSubmit ? actBtn('Submit', 'relay_submit', { package: pk.file }, { kind: 'small' }) : null));
        })))) : h('p', { class: 'empty', text: 'No package yet: a voter sends one with “Send to relayer”.' }));
    const txs = [];
    PEOPLE.forEach((n) => (st.people[n].rounds || []).forEach((r) => { if (r.build) txs.push({ n, r }); }));
    txs.sort((a, b) => String(a.r.build.at).localeCompare(String(b.r.build.at)));
    const lim = (st.limits && st.limits.steps) || 10000000000;
    const txTable = card({ title: 'Transactions', actor: 'relayer', sub: 'Every vote transaction this relayer built: fee, size and the execution units cardano-cli evaluated.' },
      txs.length ? h('div', { class: 'table-wrap' }, h('table', { class: 't' },
        h('thead', {}, h('tr', {}, [['Transaction'], ['Kind'], ['Fee (lovelace)', 'num'], ['Size (bytes)', 'num'], ['pop_attest CPU steps', 'num'], ['Memory', 'num'], ['Share of the CPU limit'], ['Status']].map((t) => h('th', { class: t[1] || null, text: t[0] })))),
        h('tbody', {}, txs.reverse().map(({ r }) => {
          const b = r.build, u = b.attest_units || {};
          const status = r.submit ? badge('good', 'Block ' + fmtInt(r.submit.block)) : r.cosign ? badge('warn', 'Co-signed, not submitted') : badge('wait', 'Awaiting co-signature');
          return h('tr', {}, h('td', {}, hashEl(b.tx_id)), h('td', { text: r.kind === 'change' ? 'answer change' : 'attested vote' }),
            h('td', { class: 'num', text: fmtInt(b.fee) }), h('td', { class: 'num', text: fmtInt(r.submit ? r.submit.signed_bytes : b.body_bytes) }),
            h('td', { class: 'num', text: u.steps ? fmtInt(u.steps) : '—' }), h('td', { class: 'num', text: u.memory ? fmtInt(u.memory) : '—' }),
            h('td', { style: { minWidth: '170px' } }, u.steps ? meter(u.steps / lim, fmtPct(u.steps / lim), true) : h('span', { class: 'muted', text: 'no script' })), h('td', {}, status));
        })))) : h('p', { class: 'empty', text: 'No transaction yet.' }),
      txs.length ? source({ code: 'cardano-cli debug transaction view' }, ' of the bodies pop relay build wrote; the size is the signed transaction once submitted; the limit is maxTxExecutionUnits from the protocol parameters pop fetched' + (st.limits && st.limits.steps ? ' (' + fmtInt(st.limits.steps) + ' steps, ' + fmtInt(st.limits.memory) + ' memory)' : '') + '.') : null);
    const sees = card({ title: 'What the relayer can and cannot do' },
      h('ul', { class: 'signlist cols' },
        [['✓', 'It sees', 'kh, the nullifier, the answer and the proof: nothing that names the person. The package file name is random.'],
          ['✓', 'It pays', 'The fee, and the collateral that a failing script would forfeit. The fees are listed below.'],
          ['✗', 'It cannot change a vote', 'pop vote cosign refuses a body that carries anything but the voter’s own response and attestation.'],
          ['✗', 'It cannot replay an older answer', 'Every relayed transaction expires within 600 slots, and the voter makes no new answer while one is pending.']].map((x) => h('li', {}, h('span', { class: 'ic' + (x[0] === '✓' ? ' ok' : ''), text: x[0] }), h('div', {}, h('div', { class: 'what', text: x[1] }), h('div', { class: 'detail', text: x[2] }))))));
    return h('div', {}, head, h('div', { class: 'grid-relayer' }, wallet, pkgTable), h('div', { class: 'section' }, txTable), h('div', { class: 'section' }, sees));
  }

  // ================================================================== GOVERNANCE
  function renderGovernance() {
    const st = S.state, g = st.governance || {};
    const sv = g.survey, sc = g.scenario || {};
    const head = pageHead('gov', 'Governance', 'The survey, the Info action and the DReps',
      'A CIP-179 v5 survey, linked from an Info action, asks the question. DReps vote on the action in the ledger, weighted by stake; persons answer the survey, one counted response each.',
      [actBtn('Query the DRep stake distribution', 'query_stake', {}, { disabled: !stepDone('dreps') ? 'Register the DReps first (step 6).' : null })]);
    let survey, policy = null;
    if (!sv) survey = card({ title: 'Survey', actor: 'gov', accent: true }, h('p', { class: 'empty', text: 'Not created yet (step 7).' }));
    else {
      const ph = sv.personhood_policy || {};
      const q = (sv.questions || [])[0] || {};
      const sref = String(sv.survey_ref || '').split('#');
      survey = card({ title: 'Survey', actor: 'gov', accent: true, sub: 'The definition, read back from the chain.', right: (sv.problems || []).length ? badge('bad', 'Problems') : badge('good', 'Valid CIP-179 v5') },
        h('div', { class: 'question', text: sv.title }),
        kv([
          ['Survey', h('span', {}, hashEl(sref[0], { head: 12, tail: 6 }), ' #' + (sref[1] || '0')), 'The survey reference that every response names.'],
          ['Question', h('span', { text: (q.prompt || '') }), (q.type || '') + ': ' + (q.options || []).join(', ') + '.'],
          ['Eligible roles', h('span', { text: (sv.eligible_roles || []).join(', ') }), 'DReps answer as DReps; persons answer as Keyholders with a fresh key.'],
          ['Owner', h('span', { class: 'mono', text: short(sv.owner, 14, 6) }), 'Its key signed the definition transaction.'],
          ['End epoch', h('span', { text: String(sv.end_epoch) }), 'The Info action’s expiry epoch, as CIP-179 requires for a linked survey.'],
        ]),
        source({ code: 'pop survey show' }, ' (the label-17 bytes from Yaci Store, decoded by pop).'));
      if (ph.script_hash) {
        policy = card({ title: 'Key 9: the personhood policy', actor: 'gov', sub: 'The only addition to CIP-179’s wire format. An optional key, so spec_version stays 5; a tool that ignores it shows raw Keyholder counts.',
          right: (ph.deployment_mismatches || []).length ? badge('bad', 'Differs from this deployment') : badge('good', 'Matches this deployment') },
        h('div', { class: 'datum-grid' },
          kv([['Verifier', hashEl(ph.script_hash, { head: 12, tail: 8 }), 'The pop_attest script hash that every counted attestation must run.'],
            ['circuit_id', hashEl(ph.circuit_id, { head: 12, tail: 8 }), 'The Groth16 verifying key that verifier embeds.']]),
          kv([['Issuer entries', h('div', { class: 'stack', style: { gap: '8px' } }, (ph.issuers || []).map((i) => h('div', { class: 'row' }, hashEl(i.issuer_ref, { head: 10, tail: 8 }), h('span', { text: i.issuer || '' }), i.on_chain ? badge('good', 'On chain') : badge('bad', 'Missing'), i.authorized ? badge('good', 'Authorized') : badge('bad', 'Not authorized')))), 'Registry entries, named by policy id and NFT.'],
            ['sybil_model', h('span', { text: String(ph.sybil_model) }), '0: the accepted issuers jointly certify at most one PRF key per person.']])),
        source({ code: 'pop survey show' }, ', which also checks each entry on chain and compares the policy with this deployment.'));
      }
    }
    const a = g.action, an = g.anchor;
    const action = card({ title: 'Info action', actor: 'gov', accent: true },
      a ? kv([
        ['Action', hashEl(a.action_id, { head: 12, tail: 6 }), 'A governance action the ledger never enacts: it only gathers votes.'],
        ['Proposed in', h('span', { text: 'epoch ' + a.proposed_in }), 'Expires after epoch ' + a.expires_after + ' (govActionLifetime 6 epochs, as on mainnet).'],
        ['Anchor', hashEl(a.anchor_url, { head: 22, tail: 10 }), 'CIP-108 JSON-LD, served on 127.0.0.1 while cardano-cli built the proposal.'],
        ['Anchor hash', hashEl(a.anchor_hash, { head: 12, tail: 6 }), 'BLAKE2b-256 of the document, checked by cardano-cli and by the tally.'],
        an && an.body ? ['Title', h('span', { text: an.body.title })] : null,
        an && an.body && an.body.cip179 ? ['Survey link', h('span', {}, 'body.cip179 = ', h('code', { text: an.body.cip179.kind }), ' → ', hashEl(an.body.cip179.surveyTxId, { head: 10, tail: 6 }), ' #' + an.body.cip179.surveyIndex), 'How the action names its survey (CIP-179 “Governance Action Linkage”).'] : null,
        an && an.body ? ['Abstract', h('span', { class: 'ink2', text: an.body.abstract })] : null,
      ], 'wide') : h('p', { class: 'empty', text: 'Not proposed yet (step 7).' }),
      a ? source({ code: 'pop gov info-action' }, ' and its records ', { code: 'gov/<action>.json' }, ', ', { code: an ? an.file.split('/').slice(-2).join('/') : 'anchors/' }, '.') : null);
    const stake = g.stake;
    const dreps = card({ title: 'DReps', actor: 'gov', sub: 'Each registered a DRep key, delegated its own stake to it, voted on the Info action and answered the survey as a DRep in the same transaction.' },
      h('div', { class: 'grid-2' }, (g.dreps || []).map((d) => {
        const sk = stake && stake.dreps && stake.dreps[d.wallet];
        const res = st.results && st.results.stake && (st.results.stake.dreps || []).find((x) => d.drep && x.hash === d.drep.drep_key_hash);
        const power = res ? res.power : sk ? sk.node : null;
        return h('div', { class: 'inset' },
          h('div', { class: 'row' }, h('h3', { text: d.display, style: { margin: 0 } }), h('span', { class: 'spacer' }),
            d.vote ? h('span', { class: 'badge vote' }, 'Voted ' + cap(d.vote.vote)) : badge('wait', 'No vote yet')),
          h('div', { style: { marginTop: '10px' } }, kv([
            ['DRep id', d.drep ? hashEl(d.drep.drep_id, { head: 12, tail: 6 }) : h('span', { class: 'muted', text: 'not registered' })],
            ['Stake (voting power)', power !== null && power !== undefined ? h('span', { class: 'num', text: fmtAda(power) }) : h('span', { class: 'muted', text: stake ? 'not in the distribution yet' : 'not queried yet' }), power !== null && power !== undefined ? 'From the node’s DRep stake distribution' + (stake && stake.epoch !== null ? ', epoch ' + stake.epoch : '') + '.' : 'A new delegation counts from the next epoch boundary.'],
            ['Ledger vote', d.vote ? h('span', {}, cap(d.vote.vote) + ' ', hashEl(d.vote.tx_id)) : h('span', { class: 'muted', text: '—' })],
            ['Survey answer', d.vote ? h('span', { text: d.vote.answer + ' (role DRep, same transaction)' }) : h('span', { class: 'muted', text: '—' })],
          ], 'tight')));
      })),
      st.results && st.results.stake ? source('the tally’s ', { code: 'ledger.json' }, ': the node’s DRep stake distribution (' + (st.results.stake.power_source || '') + '), and pop drep vote for the votes and answers.')
        : stake ? source({ code: 'cardano-cli conway query drep-stake-distribution --all-dreps' }, ' (the query pop tally makes) at ' + stake.at + '.') : null);
    return h('div', {}, head, h('div', { class: 'grid-2' }, survey, action), policy ? h('div', { class: 'section' }, policy) : null, h('div', { class: 'section' }, dreps));
  }

  // ================================================================== RESULTS
  function winner(rows) {
    const y = (rows.find((r) => r.label === 'Yes') || {}).value || 0;
    const n = (rows.find((r) => r.label === 'No') || {}).value || 0;
    return y > n ? 'Yes' : n > y ? 'No' : null;
  }
  function barsPanel(o) {
    const max = Math.max.apply(null, o.rows.map((r) => r.value).concat([0]));
    const win = winner(o.rows);
    return h('section', { class: 'card panel actor-' + o.actor },
      h('div', { class: 'ptitle', text: o.title }), h('div', { class: 'psub', text: o.sub }),
      h('div', { class: 'outcome' }, h('span', { class: 'big', text: win || 'Tie' }), h('span', { class: 'cap', text: o.caption })),
      h('div', { class: 'bars', role: 'table', 'aria-label': o.title }, o.rows.map((r) => [h('span', { class: 'bl', role: 'rowheader', text: r.label }),
        h('div', { class: 'track', role: 'cell' }, h('div', { class: 'bar' + (r.label === win ? ' win' : '') + (r.value ? '' : ' zero'), style: { width: max ? Math.max(0.5, 100 * r.value / max).toFixed(2) + '%' : '0' }, title: r.label + ': ' + r.text })),
        h('span', { class: 'bar-val', role: 'cell' }, r.text, r.pct ? h('small', { text: '  ' + r.pct }) : null)])),
      o.foot ? h('p', { class: 'source', style: { marginTop: '2px' } }, o.foot) : null);
  }
  function renderResults() {
    const st = S.state, R = st.results;
    const head = pageHead('chain', 'Tally', 'Results',
      'pop tally reads the chain (Ogmios chain-sync for order and validity, Yaci Store for the label-17 bytes), applies the CIP-179 v5 rules and then the personhood rule, and reports the stake-weighted DRep vote beside the result, never merged with it.',
      [actBtn('Run the tally', 'tally', {}, { kind: R ? '' : 'primary', disabled: !stepDone('survey') ? 'Create the survey first.' : null, runningWhen: () => jobIs(['tally']) }),
        actBtn('Wait for the stake snapshot, then tally', 'wait_and_tally', {}, { kind: R ? '' : 'primary', disabled: !stepDone('dreps') || !stepDone('survey') ? 'Prepare the scenario first.' : null, runningWhen: () => jobIs(['wait_and_tally', 'wait_snapshot']) }),
        R ? h('a', { class: 'btn', href: '/report/' + R.tag + '/report.html', target: '_blank', rel: 'noopener' }, 'Open the full report') : null]);
    const snap = snapshotCard(st);
    if (!R) return h('div', {}, head, snap || card({}, h('p', { class: 'empty' }, h('strong', { text: 'No tally yet. ' }), 'Run it once the votes are in. The stake-weighted part needs the DReps in the stake distribution, which the ledger takes at the next epoch boundary.')));
    const t = (R.stake && R.stake.totals) || {};
    const lv = (k) => (t[k] && t[k].lovelace) || 0;
    const tot = lv('yes') + lv('no') + lv('abstain');
    const stakeRows = ['Yes', 'No', 'Abstain'].filter((k) => k !== 'Abstain' || t.abstain).map((k) => {
      const v = lv(k.toLowerCase());
      return { label: k, value: v, text: fmtAda(v), pct: tot ? fmtPct(v / tot) : null };
    });
    const pRows = (R.personhood.options || []).map((o) => ({ label: o.label, value: o.count, text: fmtInt(o.count) + (o.count === 1 ? ' person' : ' persons') }));
    const kRows = (R.keyholder.options || []).map((o) => ({ label: o.label, value: o.count, text: fmtInt(o.count) + (o.count === 1 ? ' key' : ' keys') }));
    const sw = winner(stakeRows), pw = winner(pRows);
    const headline = sw && pw && sw !== pw ? 'The two signals disagree: the stake says ' + sw + ', the persons say ' + pw + '.'
      : sw && pw ? 'Both signals say ' + sw + '.' : 'At least one of the two signals has no outcome (a tie).';
    const stakeNote = R.stake ? (R.stake.complete ? '✓ complete' : '✗ incomplete: a voting DRep is missing from the distribution') + (R.stake.sources_agree ? ', Yaci Store agrees' : ', Yaci Store differs') : 'No attached Info action.';
    const versus = h('div', { class: 'versus' },
      barsPanel({ actor: 'gov', title: 'Stake-weighted DRep vote', sub: 'The ledger votes on the Info action, weighted by each DRep’s stake.', caption: tot ? fmtPct(Math.max(lv('yes'), lv('no')) / tot) + ' of the stake that voted' : '', rows: stakeRows, foot: (R.stake ? R.stake.power_source : '') + '. ' + stakeNote + '.' }),
      barsPanel({ actor: 'voter', title: 'One person, one vote', sub: 'Keyholder responses, at most one per nullifier (SPEC §8).', caption: fmtInt(R.personhood.persons) + ' persons, ' + fmtInt(R.personhood.counted) + ' counted responses', rows: pRows, foot: 'Personhood rule ' + R.personhood.status + '; ' + fmtInt(R.personhood.accepted) + ' of ' + fmtInt(R.personhood.seen) + ' attestations accepted.' }),
      barsPanel({ actor: 'neutral', title: 'Without the personhood rule', sub: 'For comparison: CIP-179 v5 Keyholder responses, one per key.', caption: fmtInt(R.keyholder.counted) + ' keys counted', rows: kRows, foot: 'What a CIP-179 tool that ignores key 9 would show: keys, not persons.' }));
    return h('div', {}, head,
      h('div', { class: 'card', style: { marginBottom: '20px' } },
        h('p', { class: 'headline', text: headline }),
        h('div', { class: 'row' }, badge(R.status === 'final' ? 'good' : 'info', cap(R.status || '')), h('span', { class: 'ink2', text: 'Tallied ' + R.at + ' in epoch ' + R.current_epoch + '; the survey is open until the end of epoch ' + R.end_epoch + '.' }),
          R.offline && /reproduced/.test(R.offline) ? badge('good', 'Reproduced offline, byte for byte') : null)),
      versus, snap ? h('div', { class: 'section' }, snap) : null,
      h('div', { class: 'section', id: 'audit' }, auditCard(R)),
      h('div', { class: 'section' }, responsesCard(R)),
      h('div', { class: 'section' }, source({ code: 'pop tally --survey …' }, ': ', { code: R.dir + '/report.json' }, ' (CIP-179 and personhood) and ', { code: 'ledger.json' }, ' (the stake-weighted votes). ', { code: 'pop tally --offline' }, ' recomputed the report from the saved inputs.')));
  }
  function snapshotCard(st) {
    const sk = st.governance && st.governance.stake;
    const R = st.results;
    if (R && R.stake && R.stake.complete) return null;
    if (!stepDone('dreps')) return null;
    const running = jobIs(['wait_snapshot', 'wait_and_tally']);
    const ready = sk && sk.ready;
    return card({ title: ready ? 'The stake snapshot includes both DReps' : 'Waiting for the epoch boundary', actor: 'gov', accent: true, right: ready ? badge('good', 'Ready') : running ? badge('run', 'Waiting') : badge('wait', 'Not yet') },
      ready ? explain('Both delegations are in the node’s DRep stake distribution, and Yaci Store agrees. The tally can weigh the DRep votes.')
        : h('div', {}, explain('On Cardano a new delegation counts for DRep voting power only from the next epoch boundary, when the ledger takes the stake distribution. Until then the stake-weighted result is incomplete.'),
          h('div', { class: 'row', style: { marginTop: '10px' } }, h('span', { class: 'outcome' }, h('span', { class: 'big', style: { fontSize: '44px' }, 'data-live': 'epoch-left', 'data-prefix': '' }, fmtClock(epochLeftMs())), h('span', { class: 'cap', text: 'until epoch ' + (S.status && S.status.tip ? S.status.tip.epoch + 1 : '…') + ' begins (5-minute epochs); Yaci Store follows a few seconds later' })))),
      sk ? kv([['Whale', h('span', { text: sk.dreps.whale.node ? fmtAda(sk.dreps.whale.node) : 'not in the distribution' })], ['Minnow', h('span', { text: sk.dreps.minnow.node ? fmtAda(sk.dreps.minnow.node) : 'not in the distribution' })]], 'tight') : null,
      sk ? source({ code: 'cardano-cli conway query drep-stake-distribution --all-dreps' }, ' and Yaci Store, at ' + sk.at + ' (epoch ' + sk.epoch + ').') : null);
  }
  function auditCard(R) {
    const statusBadge = (a) => a.status === 'binding' ? badge('good', 'Binding: its key counts')
      : a.status === 'superseded' ? badge('warn', 'Superseded by ' + short(a.by_tx, 6, 4))
        : badge('bad', 'Ignored: ' + (a.reason || a.status));
    const groups = {};
    (R.audit || []).forEach((a) => { groups[a.nullifier] = (groups[a.nullifier] || 0) + 1; });
    return card({ title: 'Attestation audit', actor: 'chain', sub: 'Every attestation pop_attest verified for this survey. The latest per nullifier binds its key; the earlier ones are superseded.' },
      h('div', { class: 'table-wrap' }, h('table', { class: 't' },
        h('thead', {}, h('tr', {}, ['Transaction', 'Key kh', 'Person (demo legend)', 'Nullifier', 'Day', 'Status'].map((t, i) => h('th', { class: i === 4 ? 'num' : null, text: t })))),
        h('tbody', {}, (R.audit || []).map((a) => h('tr', {}, h('td', {}, hashEl(a.tx)), h('td', {}, hashEl(a.voter_kh)),
          h('td', { class: 'who', text: legend(a.voter_kh) || '—' }),
          h('td', {}, hashEl(a.nullifier), groups[a.nullifier] > 1 ? h('span', { class: 'muted small', text: '  same as another key' }) : null),
          h('td', { class: 'num', text: String(a.today) }), h('td', {}, statusBadge(a))))))),
      explain('The person column is the presenter’s legend from this UI’s own records; the tally knows only keys and nullifiers.'));
  }
  function responsesCard(R) {
    const v = (x) => x === 'counted' ? badge('good', 'Counted') : x === 'not_attested' ? badge('bad', 'Not attested') : x === 'attestation_superseded' ? badge('warn', 'Attestation superseded') : x ? badge('info', x.replace(/_/g, ' ')) : h('span', { class: 'muted', text: '—' });
    const c = (e) => e.cip179_counted ? badge('good', 'Counted') : badge('warn', e.cip179_reason && e.cip179_reason.code === 'superseded' ? 'Superseded by a newer answer of this key' : 'Excluded');
    const rows = R.responses || [];
    const excludedPerson = rows.filter((e) => e.verdict && e.verdict !== 'counted').length;
    return card({ title: 'Keyholder responses', actor: 'chain', sub: 'Each label-17 response by a key: what CIP-179 v5 counts, and what the personhood rule then keeps.' },
      h('div', { class: 'table-wrap' }, h('table', { class: 't' },
        h('thead', {}, h('tr', {}, ['Transaction', 'Key kh', 'Who (demo legend)', 'CIP-179 v5', 'Personhood rule'].map((t) => h('th', { text: t })))),
        h('tbody', {}, rows.map((e) => h('tr', {}, h('td', {}, hashEl(e.tx)), h('td', {}, hashEl(e.kh)), h('td', { class: 'who', text: legend(e.kh) || '—' }), h('td', {}, c(e)), h('td', {}, e.cip179_counted ? v(e.verdict) : h('span', { class: 'muted', text: 'not reached' }))))))),
      explain('Excluded by the personhood rule: ' + excludedPerson + (excludedPerson === 1 ? ' response' : ' responses') + ' (a key without an attestation, or a key whose attestation a later one with the same nullifier superseded). Excluded already by CIP-179: ' + ((R.excluded || []).length) + ' (an older answer of a key that answered again).'));
  }

  // ================================================================== ATTACKS
  function renderAttacks() {
    const st = S.state, A = st.attacks || {};
    const head = pageHead('attacker', 'Attacks', 'What the protocol refuses',
      'Misbehaving clients, built the way run-demo.sh builds them: with demo/lib/adversary.py and plain cardano-cli where pop refuses to misbehave. Each card shows the command’s real outcome.');
    const ready = scenarioReady();
    const bobFirst = (st.people.bob.rounds || []).some((r) => r.kind === 'attested' && r.submit);
    const bobSecond = (st.people.bob.rounds || []).filter((r) => r.kind === 'attested-new-key');
    const carol = (st.people.carol.rounds || []).some((r) => r.kind.indexOf('attested') === 0 && r.prepare && r.prepare.ok);
    const sy = A.sybil, fo = A.forgery, so = A.small_order;
    const R = st.results;
    const verdictOf = (kh) => { const e = R && (R.responses || []).find((x) => x.kh === kh); return e ? e.verdict : null; };
    const auditOf = (kh) => { const a = R && (R.audit || []).find((x) => x.voter_kh === kh); return a ? a.status : null; };
    const syV = sy ? verdictOf(sy.kh) : null;
    const sybilCard = card({ title: 'A Sybil without personhood', actor: 'attacker', accent: true, right: !sy ? null : syV === 'not_attested' ? badge('good', 'Excluded by the personhood rule') : syV ? badge('bad', 'Personhood verdict: ' + syV) : badge('info', 'On chain; run the tally') },
      h('p', { class: 'tries', text: 'A wallet answers Yes as a plain CIP-179 Keyholder, without any attestation: a valid survey response that costs nothing but a fee, and can be repeated with any number of keys.' }),
      sy ? h('div', { class: 'result-box' }, h('div', { class: 'rh' }, badge('info', 'On chain'), h('span', {}, 'block ' + fmtInt(sy.block) + ', ', hashEl(sy.tx_id))),
        kv([['Key', hashEl(sy.kh)], ['Answer', h('span', { text: sy.answer })], ['Fee', h('span', { text: fmtInt(sy.fee) + ' lovelace' })]], 'tight'),
        explain(syV === 'not_attested' ? 'The tally confirms it: CIP-179 v5 counts it, the personhood rule does not, because no attestation binds its key to a nullifier (“not attested” on the Results screen).' : 'A valid CIP-179 v5 response. The personhood rule should exclude it, since no attestation binds its key to a nullifier; the tally on the Results screen shows the verdict.'))
        : h('div', { class: 'row' }, actBtn('Send the Sybil response', 'sybil', { answer: 'Yes' }, { kind: 'primary', disabled: !ready ? 'Prepare the scenario first.' : null, runningWhen: () => jobIs(['sybil']) })),
      source({ code: 'demo/lib/adversary.py plain-response' }, ', then ', { code: 'cardano-cli conway transaction build / sign / submit' }, '.'));
    const last2 = bobSecond.length ? bobSecond[bobSecond.length - 1] : null;
    const first = (st.people.bob.rounds || []).find((r) => r.kind === 'attested' && r.prepare && r.prepare.ok);
    const a1 = first && first.prepare ? auditOf(first.prepare.kh) : null, a2 = last2 && last2.prepare ? auditOf(last2.prepare.kh) : null;
    const doubleCard = card({ title: 'A double vote', actor: 'attacker', accent: true, right: !(last2 && last2.submit) ? null : a1 === 'superseded' && a2 === 'binding' ? badge('good', 'Counted once') : a1 || a2 ? badge('bad', 'Audit: ' + a1 + ', ' + a2) : badge('info', 'On chain; run the tally') },
      h('p', { class: 'tries', text: 'Bob makes a second fresh key and a second attestation for the same survey, answering Yes after his No. Both proofs are valid.' }),
      last2 && last2.prepare && last2.prepare.ok ? h('div', { class: 'result-box' },
        kv([['First key', hashEl(first && first.prepare.kh)], ['Second key', hashEl(last2.prepare.kh)],
          ['Nullifiers', h('span', {}, first && first.prepare.nullifier === last2.prepare.nullifier ? badge('good', 'Identical') : badge('bad', 'Different'), ' ', hashEl(last2.prepare.nullifier))],
          ['Second vote', last2.submit ? h('span', {}, 'block ' + fmtInt(last2.submit.block) + ' ', hashEl(last2.submit.tx_id)) : h('span', { class: 'muted', text: 'not on chain yet' })]], 'tight'),
        explain('The nullifier depends only on Bob’s PRF key and the survey, so both keys share it. The tally binds the latest attestation per nullifier' + (a1 === 'superseded' && a2 === 'binding' ? ': the audit shows the second key binding and the first superseded.' : ', so only the second key should count; the attestation audit on the Results screen shows it.')))
        : h('div', { class: 'row' }, actBtn('Bob votes Yes with a second key', 'double_vote', { answer: 'Yes' }, { kind: 'primary', disabled: !bobFirst ? 'Bob must vote with his first key first (Voter screen).' : null, runningWhen: () => jobIs(['double_vote']) })),
      source({ code: 'pop vote prepare bob … --new-key' }, ', then relay build, co-sign and submit.'));
    const forgeryCard = card({ title: 'Forged attestations', actor: 'attacker', accent: true, right: fo ? badge('good', 'Both refused at build') : null },
      h('p', { class: 'tries', text: 'Reusing Carol’s package: (a) relay her attestation with another required signer, so her key does not sign; (b) relay it with its nullifier plus q, the same value modulo q, to get a second nullifier from one credential.' }),
      fo ? h('div', { class: 'stack', style: { gap: '10px' } }, ['wrong_signer', 'tampered_nullifier'].map((k) => {
        const x = fo.results[k];
        return h('div', { class: 'result-box' }, h('div', { class: 'rh' }, badge('good', 'Refused'), h('strong', { text: k === 'wrong_signer' ? '(a) Carol’s key does not sign' : '(b) nullifier + q' })),
          h('div', { class: 'ink2', text: 'Rule: ' + x.rule }), h('pre', { text: x.reason }));
      }), explain('cardano-cli conway transaction build runs the ledger’s Plutus evaluator before anything is submitted: pop_attest fails, no transaction is built, and no collateral is spent.'))
        : h('div', { class: 'row' }, actBtn('Try both forgeries', 'forgery', {}, { kind: 'primary', disabled: !carol ? 'Carol must generate her proof first (Voter screen).' : null, runningWhen: () => jobIs(['forgery']) })),
      source({ code: 'pop relay build' }, ' of Carol’s package, its arguments changed, ', { code: 'demo/lib/adversary.py tamper-redeemer' }, ', ', { code: 'cardano-cli conway transaction build' }, '.'));
    const smallCard = card({ title: 'Issuer keys of small order', actor: 'attacker', accent: true, right: so ? badge('good', 'Both refused by issuer_registry') : null },
      h('p', { class: 'tries', text: 'A squatter registers the issuer keys (0, 1), the identity, and (0, q − 1), of order 2. Under either key anyone could sign credentials and attest any number of nullifiers. Every other part of each Register is honest; a key of prime order, built the same way, is the control.' }),
      so ? h('div', { class: 'stack', style: { gap: '10px' } },
        h('div', { class: 'table-wrap' }, h('table', { class: 't' }, h('thead', {}, h('tr', {}, ['Key', 'Register rules that fail', 'cardano-cli build'].map((t) => h('th', { text: t })))),
          h('tbody', {}, [['identity', '(0, 1), the identity'], ['order2', '(0, q − 1), order 2'], ['prime', 'control, prime order']].map((k) => {
            const x = so.keys[k[0]] || {};
            const fails = (x.rules || []).filter((r) => /^FAILS/.test(r)).map((r) => r.replace(/^FAILS\s+/, ''));
            return h('tr', {}, h('td', { text: k[1] }), h('td', { text: fails.length ? fails.join(', ') : 'none' }), h('td', {}, x.accepted ? badge('info', 'Accepted, not submitted') : badge('good', 'Refused by issuer_registry')));
          })))),
        so.replay && so.replay.length ? h('div', { class: 'result-box' }, h('div', { class: 'rh' }, badge('good', 'Replayed offline')), h('pre', { text: so.replay.slice(-3).join('\n') })) : null,
        explain('The replay runs each refused script context through the deployed issuer_registry (it fails) and through the same script without its small-order line (it succeeds): the small-order rule, and no other, refused them.'))
        : h('div', { class: 'row' }, actBtn('Try the small-order Registers', 'small_order', {}, { kind: 'primary', disabled: !stepDone('deploy') ? 'Deploy the scripts first.' : null, runningWhen: () => jobIs(['small_order']) })),
      source({ code: 'demo/lib/adversary.py register-entry' }, ', ', { code: 'cardano-cli conway transaction build' }, ', ', { code: 'demo/lib/small_order_replay.py' }, '.'));
    return h('div', {}, head, h('div', { class: 'grid-2' }, sybilCard, doubleCard, forgeryCard, smallCard));
  }

  // ================================================================== render
  const RENDER = { overview: renderOverview, issuer: renderIssuer, voter: renderVoter, relayer: renderRelayer, governance: renderGovernance, results: renderResults, attacks: renderAttacks };
  function renderScreen(force) {
    const main = $('#main');
    if (!S.state) return;
    const rj = runningJob();
    const sig = S.stateSig + '|' + (rj ? rj.id + ':' + rj.current + (S.route.screen === 'voter' ? ':' + jobLines().length : '') : '') + '|' + JSON.stringify(S.route);
    if (!force && sig === S.lastRenderSig) return;
    S.lastRenderSig = sig;
    let node;
    try { node = RENDER[S.route.screen](); } catch (e) {
      node = card({ title: 'This screen could not be drawn' }, notice('bad', String(e && e.message || e), 'The state from the server did not have the expected shape; the console has the details of the last action.'));
      console.error(e); // eslint-disable-line no-console
    }
    const y = window.scrollY;
    main.replaceChildren(node);
    window.scrollTo(0, y);
    const anchor = S.route.anchor;
    if (anchor && S.shot) {
      // screenshot mode: a scrolled page captures blank in headless Chrome, so report where the anchor is
      const target = document.getElementById(anchor);
      if (target) document.documentElement.setAttribute('data-anchor-top', String(Math.round(target.getBoundingClientRect().top + window.scrollY)));
    } else if (anchor && S.scrolled !== S.route.screen + '/' + anchor) {
      const target = document.getElementById(anchor);
      if (target) { target.scrollIntoView({ block: 'start' }); window.scrollBy(0, -140); S.scrolled = S.route.screen + '/' + anchor; }
    }
  }

  // ================================================================== console
  function renderConsole() {
    const box = $('#console');
    box.classList.toggle('open', S.consoleOpen);
    $('#console-toggle').setAttribute('aria-expanded', S.consoleOpen ? 'true' : 'false');
    const sum = $('#console-summary');
    const j = runningJob();
    const last = S.status && S.status.last_job;
    const show = j || last;
    if (show) {
      const st = show.status;
      sum.replaceChildren(st === 'running' ? h('span', { class: 'spin', style: { color: '#7db6ff' } }) : h('span', { text: st === 'ok' ? '✓' : st === 'failed' ? '✗' : '•', style: { color: st === 'ok' ? '#6fd36f' : st === 'failed' ? '#ff8f8f' : '#c3cbd8' } }),
        h('span', { text: show.title + (st === 'running' ? (show.current ? ': ' + show.current : '') : st === 'failed' ? ': failed' : st === 'ok' ? ': done' : ': ' + st) }));
    }
    if (!S.consoleOpen) return;
    const list = $('#console-jobs');
    list.replaceChildren(...S.jobs.map((x) => h('button', { type: 'button', class: (S.consoleSel || (S.jobs[0] && S.jobs[0].id)) === x.id ? 'sel' : '', onclick: () => { S.consoleSel = x.id; S.log = { id: null, lines: [], data: null, sig: '' }; pollLog(true); } },
      h('span', { class: 'jt', text: x.title }), h('span', { class: 'js ' + x.status, text: x.status + (x.started ? ', ' + new Date(x.started * 1000).toISOString().slice(11, 19) + ' UTC' : '') }))));
    drawLog();
  }
  function drawLog() {
    const el = $('#console-log');
    const d = S.log.data;
    if (!d) { el.replaceChildren(h('div', { class: 'ln note', text: 'No action selected.' })); return; }
    const sig = d.id + ':' + S.log.lines.length + ':' + d.status + ':' + (d.steps_detail || []).map((s) => s.outcome).join(',');
    if (sig === S.log.sig) return;
    S.log.sig = sig;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
    const frag = document.createDocumentFragment();
    frag.appendChild(h('div', { class: 'jobhead' }, h('span', { text: d.title }), d.status === 'running' ? badge('run', 'running') : d.status === 'ok' ? badge('good', 'done') : badge('bad', d.status)));
    if (d.error) frag.appendChild(h('div', { class: 'joberr', text: d.error }));
    const steps = d.steps_detail || [];
    const line = (l) => h('div', { class: 'ln ' + l.t, text: l.x });
    const header = (s) => {
      const st = h('div', { class: 'step' });
      const oc = s.outcome === 'ok' ? 'outcome-ok' : s.outcome === 'refused' ? 'outcome-refused' : s.outcome === 'running' ? '' : 'outcome-failed';
      const ocText = s.outcome === 'ok' ? '  ✓' : s.outcome === 'refused' ? '  refused, as expected' : s.outcome === 'tolerated' ? '  failed (tolerated, see below)' : s.outcome === 'running' ? '' : '  ✗ ' + s.outcome;
      st.appendChild(h('div', { class: 'cmd' }, h('span', { class: 'label', text: '# ' + s.label }), h('span', { class: oc, text: ocText }), h('button', { class: 'console-copy', type: 'button', onclick: () => copyText(s.cmd) }, 'copy')));
      st.appendChild(h('div', { class: 'cmd' }, h('span', { class: 'prompt', text: '$ ' }), s.cmd));
      return st;
    };
    if (S.log.lines.some((l) => l.t === 'step')) {
      // chronological: each command where it ran, narration in between
      let cur = null;
      for (const l of S.log.lines) {
        if (l.t === 'step') { cur = steps[l.s] ? header(steps[l.s]) : null; if (cur) frag.appendChild(cur); continue; }
        const target = cur && l.s === Number(cur.dataset.i || l.s) && l.t !== 'note' ? cur : frag;
        target.appendChild(line(l));
      }
    } else {
      const byStep = new Map();
      for (const l of S.log.lines) { const k = l.s; if (!byStep.has(k)) byStep.set(k, []); byStep.get(k).push(l); }
      (byStep.get(-1) || []).forEach((l) => frag.appendChild(line(l)));
      steps.forEach((s, i) => { const st = header(s); (byStep.get(i) || []).forEach((l) => st.appendChild(line(l))); frag.appendChild(st); });
    }
    el.replaceChildren(frag);
    if (atBottom || d.status === 'running') el.scrollTop = el.scrollHeight;
  }
  async function pollLog(reset) {
    const id = S.consoleSel || (runningJob() && runningJob().id) || (S.status && S.status.last_job && S.status.last_job.id);
    if (!id) return;
    if (reset || S.log.id !== id) S.log = { id, lines: [], data: null, sig: '' };
    try {
      const d = await getJSON('/api/job?id=' + encodeURIComponent(id) + '&since=' + S.log.lines.length);
      if (S.log.id !== id) return;
      S.log.lines = S.log.lines.concat(d.lines || []);
      S.log.data = d;
    } catch (e) { /* the next poll retries */ }
    if (S.consoleOpen) drawLog();
  }

  // ================================================================== polling
  async function getJSON(url) {
    const r = await fetch(url, { cache: 'no-store', headers: { Accept: 'application/json' } });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json();
  }
  function kick() { if (S.timer) clearTimeout(S.timer); S.timer = setTimeout(loop, 30); }
  async function pollRun(id) {
    if (S.run.id !== id) S.run = { id, lines: [] };
    try {
      const d = await getJSON('/api/job?id=' + encodeURIComponent(id) + '&since=' + S.run.lines.length);
      if (S.run.id === id) S.run.lines = S.run.lines.concat(d.lines || []);
    } catch (e) { /* the next poll retries */ }
  }
  async function loop() {
    S.timer = null;
    try {
      const st = await getJSON('/api/status');
      S.offline = false;
      const wasRunning = runningJob();
      S.status = st;
      if (st.version !== S.stateVersion || !S.state) {
        const state = await getJSON('/api/state');
        S.stateVersion = st.version;
        S.state = state;
        const copy = Object.assign({}, state);
        delete copy.version;
        S.stateSig = JSON.stringify(copy);
      }
      const rj = runningJob();
      if (rj) await pollRun(rj.id);
      if (S.consoleOpen || (rj && !S.consoleSel)) await pollLog(false);
      if (Date.now() - S.jobsAt > (rj ? 4000 : 9000) || (wasRunning && !rj)) {
        S.jobs = (await getJSON('/api/jobs')).jobs || [];
        S.jobsAt = Date.now();
      }
      renderHeader();
      renderScreen(false);
      renderConsole();
      notifyFinished(st.last_job);
    } catch (e) {
      S.offline = true;
      renderHeader();
    }
    S.polls += 1;
    if (S.shot && S.state && S.polls >= 3) { clearInterval(S.ticker); tickLive(); return; } // screenshot mode: go idle
    if (!S.timer) S.timer = setTimeout(loop, S.shot ? 300 : runningJob() ? 800 : 2000);
  }
  function notifyFinished(last) {
    if (!last || last.status === 'running' || S.notified.has(last.id) || !S.mine.has(last.id)) return;
    S.notified.add(last.id);
    if (last.status === 'failed') {
      toast(last.title + ' failed', last.error || 'See the console for the full output.', [{ label: 'Show the output', fn: () => { S.consoleSel = last.id; S.consoleOpen = true; pollLog(true).then(renderConsole); } }]);
    } else if (last.status === 'ok' && last.message) {
      toast(last.title, last.message, null, 'ok');
    }
  }

  // ================================================================== start
  function start() {
    initTheme();
    $('#console-toggle').addEventListener('click', () => { S.consoleOpen = !S.consoleOpen; if (S.consoleOpen) pollLog(false); renderConsole(); });
    window.addEventListener('hashchange', parseRoute);
    parseRoute();
    renderHeader();
    renderConsole();
    S.ticker = setInterval(tickLive, 1000);
    loop();
  }
  start();
})();
