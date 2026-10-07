/* One person, one vote: the live demo UI (plain JavaScript, no dependencies).
   The server runs the real commands; this page asks it to, polls its state and shows the values
   pop and cardano-cli printed. Everything is inserted with textContent: no HTML from data. */
'use strict';
(function () {
  const $ = (sel, root) => (root || document).querySelector(sel);
  const PEOPLE = ['alice', 'bob', 'carol', 'dave', 'erin', 'frank', 'mallory'];
  const DISPLAY = { alice: 'Alice', bob: 'Bob', carol: 'Carol', dave: 'Dave', erin: 'Erin', frank: 'Frank', mallory: 'Mallory' };
  // the screens in demo order (the sidebar numbers them); #/setup and #/overview both open the first
  const SCREENS = ['overview', 'issuer', 'voter', 'relayer', 'governance', 'results', 'attacks'];
  const ALIASES = { setup: 'overview' };

  const S = {
    status: null, state: null, stateSig: '', route: { screen: 'overview', arg: null },
    log: { id: null, lines: [], data: null, sig: '' }, run: { id: null, lines: [] }, consoleSel: null, consoleOpen: false,
    jobs: [], jobsAt: 0, mine: new Set(), notified: new Set(), answers: {}, changeAnswers: {},
    pinnedTheme: null, timer: null, scrolled: null, offline: false, open: {}, animated: new Set(), lastVoter: 'alice',
    shot: new URLSearchParams(location.search).get('shot') === '1', polls: 0, ticker: null,
  };

  // ------------------------------------------------------------------ DOM helpers
  function h(tag, attrs) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const k of Object.keys(attrs)) {
        const v = attrs[k];
        if (v === null || v === undefined || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k === 'style' && typeof v === 'object') {
          for (const sk of Object.keys(v)) { if (sk.startsWith('--')) el.style.setProperty(sk, String(v[sk])); else el.style[sk] = v[sk]; }
        }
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
  const NS = 'http://www.w3.org/2000/svg';
  // 24-unit icons, drawn with strokes; "solid" parts are filled, "knock" strokes take the surface colour
  const ICONS = {
    check: [['path', { d: 'M5 12.5l4.5 4.5L19 7.5' }]],
    cross: [['path', { d: 'M7 7l10 10M17 7 7 17' }]],
    ok: [['circle', { cx: 12, cy: 12, r: 10, class: 'solid' }], ['path', { d: 'M7.6 12.4l3 3 5.8-6.2', class: 'knock' }]],
    no: [['circle', { cx: 12, cy: 12, r: 10, class: 'solid' }], ['path', { d: 'M8.8 8.8l6.4 6.4M15.2 8.8l-6.4 6.4', class: 'knock' }]],
    warn: [['path', { d: 'M12 4.2 2.9 19.6h18.2z' }], ['path', { d: 'M12 10.2v4M12 16.9v.2' }]],
    info: [['circle', { cx: 12, cy: 12, r: 9 }], ['path', { d: 'M12 11v5.2M12 7.8v.2' }]],
    wait: [['circle', { cx: 12, cy: 12, r: 8.5 }]],
    dash: [['path', { d: 'M7 12h10' }]],
    copy: [['rect', { x: 9, y: 9, width: 11, height: 11, rx: 2.2 }], ['path', { d: 'M15 9V6.2A2.2 2.2 0 0 0 12.8 4H6.2A2.2 2.2 0 0 0 4 6.2v6.6A2.2 2.2 0 0 0 6.2 15H9' }]],
    lock: [['rect', { x: 5, y: 10.5, width: 14, height: 10, rx: 2.2 }], ['path', { d: 'M8 10.5V8a4 4 0 0 1 8 0v2.5' }]],
    eyeoff: [['path', { d: 'M3 3l18 18M10.6 5.1A9.8 9.8 0 0 1 12 5c5 0 8.5 4.2 9.5 7-.4 1.1-1.2 2.5-2.4 3.8M6.3 6.6C4.4 7.9 3.1 9.8 2.5 12c1 2.8 4.5 7 9.5 7 1.6 0 3.1-.4 4.4-1.1M9.9 9.9a3 3 0 0 0 4.2 4.2' }]],
    chevron: [['path', { d: 'M6 9l6 6 6-6' }]],
    external: [['path', { d: 'M14 4.5h5.5V10M19.5 4.5 11 13M17.5 13.5v5a1.5 1.5 0 0 1-1.5 1.5H6a1.5 1.5 0 0 1-1.5-1.5v-10A1.5 1.5 0 0 1 6 7h5' }]],
    card: [['rect', { x: 3, y: 5, width: 18, height: 14, rx: 2.5 }], ['circle', { cx: 8.5, cy: 10.5, r: 2 }], ['path', { d: 'M5.8 15.5c.6-1.3 1.6-2 2.7-2s2.1.7 2.7 2M14 10h4M14 13.5h4' }]],
    person: [['circle', { cx: 12, cy: 8, r: 3.5 }], ['path', { d: 'M5 19.5c1.2-3.5 3.8-5.5 7-5.5s5.8 2 7 5.5' }]],
    personSolid: [['circle', { cx: 12, cy: 8.4, r: 4.5, class: 'solid' }], ['path', { d: 'M2.6 26c0-6 4.2-10.2 9.4-10.2s9.4 4.2 9.4 10.2z', class: 'solid' }]],
    plane: [['path', { d: 'M20.5 3.5 3.5 10.6l7 2.9 2.9 7z M10.5 13.5 20.5 3.5' }]],
    whale: [['path', { d: 'M3.2 12.6c0-2.9 3-5 7.3-5 3.9 0 6.6 1.8 7.4 4.4l2.9-2.5c.4-.3 1 0 .9.5l-.6 3.1.6 3.1c.1.5-.5.8-.9.5l-2.9-2.5c-.8 2.7-3.5 4.6-7.4 4.6-4.3 0-7.3-2.2-7.3-5.2 M3.4 13.6c2.6 1.3 7.2 1.5 10.8-.2 M9.6 5.2c0-1.1-.5-1.9-1.3-2.4M9.6 5.2c0-1.1.5-1.9 1.3-2.4' }], ['circle', { cx: 7, cy: 11, r: 0.95, class: 'solid' }]],
    fish: [['path', { d: 'M3 12c2.2-3.2 5.4-4.8 8.8-4.8 2.9 0 5.2 1.4 6.7 3.9L21.3 8.6v6.8l-2.8-2.5c-1.5 2.5-3.8 3.9-6.7 3.9-3.4 0-6.6-1.6-8.8-4.8z M12.6 8.8c.6 1 .9 2 .9 3.2s-.3 2.2-.9 3.2' }], ['circle', { cx: 7.4, cy: 11.2, r: 0.95, class: 'solid' }]],
    key: [['circle', { cx: 8, cy: 12, r: 3.6 }], ['path', { d: 'M11.6 12H20.5M17.4 12v3M20.5 12v2.4' }]],
    stack: [['path', { d: 'M12 3.5 3.5 8 12 12.5 20.5 8z M3.5 12 12 16.5 20.5 12 M3.5 16 12 20.5 20.5 16' }]],
  };
  function icon(name, cls) {
    const s = document.createElementNS(NS, 'svg');
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('aria-hidden', 'true');
    s.setAttribute('class', 'i' + (cls ? ' ' + cls : ''));
    for (const [tag, at] of ICONS[name] || []) {
      const e = document.createElementNS(NS, tag);
      for (const k of Object.keys(at)) e.setAttribute(k, String(at[k]));
      s.appendChild(e);
    }
    return s;
  }
  const PERSON_GLYPH = { issuer: 'card', relayer: 'plane', whale: 'whale', minnow: 'fish', sybil: 'key', squatter: 'card' };
  function avatar(kind, size) {
    const sz = size ? ' av-' + size : '';
    if (DISPLAY[kind]) return h('span', { class: 'av av-' + kind + sz, 'aria-hidden': 'true' }, DISPLAY[kind][0]);
    const cls = kind === 'whale' || kind === 'minnow' ? 'av-drep' : kind === 'sybil' ? 'av-mallory' : 'av-org';
    return h('span', { class: 'av ' + cls + sz, 'aria-hidden': 'true' }, icon(PERSON_GLYPH[kind] || 'person'));
  }

  // ------------------------------------------------------------------ formatting
  const NF = new Intl.NumberFormat('en-US');
  const NF1 = new Intl.NumberFormat('en-US', { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  function fmtInt(n) { return n === null || n === undefined || n === '' || isNaN(Number(n)) ? '—' : NF.format(Number(n)); }
  function fmtAda(lovelace) {
    if (lovelace === null || lovelace === undefined) return '—';
    const n = BigInt(Math.round(Number(lovelace)));
    const whole = n / 1000000n, frac = n % 1000000n;
    return NF.format(Number(whole)) + '.' + String(frac).padStart(6, '0') + ' ADA';
  }
  function fmtAda1(lovelace) { return lovelace === null || lovelace === undefined ? '—' : NF1.format(Number(lovelace) / 1e6) + ' ADA'; }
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
  function isoTime(iso) { return iso ? String(iso).replace(/^\d{4}-\d{2}-\d{2}T/, '').replace(/Z$/, '') + ' UTC' : '—'; }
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
  function plural(n, one, many) { return fmtInt(n) + ' ' + (Number(n) === 1 ? one : many); }

  // ------------------------------------------------------------------ components
  function copyBtn(value) {
    const b = h('button', { class: 'copy', type: 'button', title: 'Copy the full value', 'aria-label': 'Copy the full value' }, icon('copy'));
    b.addEventListener('click', (ev) => {
      ev.preventDefault();
      copyText(String(value)).then(() => {
        b.classList.add('done');
        b.replaceChildren(icon('check'));
        setTimeout(() => { b.classList.remove('done'); b.replaceChildren(icon('copy')); }, 1400);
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
    if (!value) return h('span', { class: 'ink2' }, '—');
    const text = o.full ? String(value) : short(value, o.head, o.tail);
    return h('span', { class: 'hash', title: String(value) }, h('span', { text }), copyBtn(value));
  }
  const STATUS_ICON = { good: 'ok', bad: 'no', warn: 'warn', info: 'info', wait: 'wait' };
  function status(kind, text) {
    return h('span', { class: 'status ' + kind }, kind === 'run' ? h('span', { class: 'spin' }) : icon(STATUS_ICON[kind] || 'info'), text);
  }
  function notice(kind, title, text, extra) {
    return h('div', { class: 'notice ' + kind, role: kind === 'bad' ? 'alert' : null }, icon(STATUS_ICON[kind] || 'info'),
      h('div', {}, title ? h('p', { class: 'title', text: title }) : null, text ? h('p', { class: 'msg', text }) : null, extra || null));
  }
  function source() {
    const p = h('p', { class: 'source' }, 'Source: ');
    for (const part of arguments) add(p, typeof part === 'string' ? part : h('code', { text: part.code }));
    return p;
  }
  function kv(rows) {
    const dl = h('dl', { class: 'kv' });
    for (const r of rows) {
      if (!r) continue;
      dl.appendChild(h('dt', { text: r[0] }));
      dl.appendChild(h('dd', {}, r[1], r[2] ? h('span', { class: 'note', text: r[2] }) : null));
    }
    return dl;
  }
  function fact(k, v, e) { return h('div', { class: 'fact' }, h('div', { class: 'k', text: k }), h('div', { class: 'v' }, v), e ? h('div', { class: 'e', text: e }) : null); }
  function card(o, ...kids) {
    o = o || {};
    const c = h('section', { class: 'card' + (o.cls ? ' ' + o.cls : ''), id: o.id || null });
    if (o.title || o.right || o.icon) {
      c.appendChild(h('div', { class: 'card-head' }, o.icon || null,
        h('div', { class: 'titles' }, o.title ? h('h2', { text: o.title }) : null, o.sub ? h('div', { class: 'sub', text: o.sub }) : null),
        h('span', { class: 'spacer' }), o.right || null));
    }
    add(c, kids);
    return c;
  }
  // "Technical details": closed by default; the open state survives re-renders
  function tech(key, kids, label) {
    const d = h('details', { class: 'tech', id: 'tech-' + key },
      h('summary', { 'data-k': 'tech:' + key }, icon('chevron'), label || 'Technical details'),
      h('div', { class: 'tech-body' }, kids));
    if (S.open['t:' + key]) d.open = true;
    d.addEventListener('toggle', () => { S.open['t:' + key] = d.open; });
    return d;
  }
  // a small (i) toggle beside a heading; returns the button and the paragraph it shows
  function info(key, label, text) {
    const open = !!S.open['i:' + key];
    const body = h('p', { class: 'info-body', id: 'info-' + key, hidden: !open, text });
    const btn = h('button', { type: 'button', class: 'info-btn', 'aria-expanded': open ? 'true' : 'false', 'aria-controls': 'info-' + key, 'aria-label': label, title: label, 'data-k': 'info:' + key }, icon('info'));
    btn.addEventListener('click', () => {
      const o = !S.open['i:' + key];
      S.open['i:' + key] = o;
      body.hidden = !o;
      btn.setAttribute('aria-expanded', o ? 'true' : 'false');
    });
    return { btn, body };
  }
  function screenHead(o) {
    return h('header', { class: 'screen-head' },
      h('div', { class: 'titles' },
        h('div', { class: 'title-row' }, o.avatar || null, h('h1', { class: o.titleCls || null, text: o.titleNode ? null : o.title }, o.titleNode || null)),
        o.lede ? h('p', { class: 'lede', text: o.lede }) : null, o.below || null),
      o.actions && o.actions.filter(Boolean).length ? h('div', { class: 'head-actions' }, o.actions) : null);
  }
  function empty(strong, text, action) {
    return h('div', { class: 'empty' }, h('p', {}, h('strong', { text: strong + ' ' }), text || ''), action ? h('span', { class: 'spacer' }) : null, action || null);
  }
  function meter(frac, label) {
    return h('span', { class: 'meter' }, h('span', { class: 'track' }, h('span', { class: 'fill', style: { width: Math.min(100, frac * 100).toFixed(1) + '%', display: 'block' } })), h('span', { class: 'lbl', text: label }));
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
    const cls = 'btn' + (o.kind ? ' ' + o.kind : '') + (o.size ? ' ' + o.size : '');
    const b = h('button', { class: cls, type: 'button', 'data-k': 'act:' + action + ':' + label }, running ? h('span', { class: 'spin' }) : null, running ? (o.runningLabel || label) : label);
    const reason = o.disabled || (isBusy() ? 'Another action is running.' : null);
    if (reason) { b.disabled = true; b.title = reason; } else if (o.title) b.title = o.title;
    b.addEventListener('click', () => {
      if (o.confirm && !window.confirm(o.confirm)) return;
      act(action, typeof params === 'function' ? params() : (params || {}));
    });
    return b;
  }
  // the first screen was called Overview; the server's messages still say so
  function serverText(t) { return String(t || '').replace(/\bOverview\b/g, 'Setup'); }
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
      toast('Close to UTC midnight', serverText(j.error), [
        { label: 'Wait for the next UTC day', fn: () => act('wait_midnight', {}) },
        { label: 'Go ahead anyway', fn: () => act(action, params, true) },
      ], 'warn');
      return null;
    }
    toast(j.code === 'busy' ? 'Busy' : 'Not possible yet', serverText(j.error) || ('HTTP ' + r.status));
    return null;
  }
  async function cancelWait() {
    try {
      const r = await fetch('/api/cancel', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Pop-UI': '1' }, body: '{}' });
      const j = await r.json();
      if (!r.ok) toast('Not possible', serverText(j.error) || ('HTTP ' + r.status));
    } catch (e) { toast('The demo server did not answer', String(e)); }
    kick();
  }
  function toast(title, text, actions, kind) {
    const box = $('#toasts');
    const t = h('div', { class: 'toast' + (kind ? ' ' + kind : ''), role: 'status' },
      icon(kind === 'ok' ? 'ok' : kind === 'warn' ? 'warn' : 'no'), h('div', { class: 't-title', text: title }), text ? h('div', { class: 't-text', text }) : null);
    const row = h('div', { class: 't-actions' });
    (actions || []).forEach((a, i) => row.appendChild(h('button', { class: 'btn sm' + (i === 0 ? ' primary' : ''), type: 'button', onclick: () => { t.remove(); a.fn(); } }, a.label)));
    row.appendChild(h('button', { class: 'btn sm ghost', type: 'button', onclick: () => t.remove() }, 'Dismiss'));
    t.appendChild(row);
    box.appendChild(t);
    setTimeout(() => t.remove(), actions && actions.length ? 45000 : kind === 'ok' ? 7000 : 15000);
  }

  // ------------------------------------------------------------------ theme
  function initTheme() {
    const q = new URLSearchParams(location.search);
    const t = q.get('theme');
    let theme = 'light'; // light by default; the toggle remembers a choice, ?theme= pins one
    if (t === 'light' || t === 'dark') { S.pinnedTheme = t; theme = t; } else {
      try { const saved = localStorage.getItem('pop-ui-theme'); if (saved === 'light' || saved === 'dark') theme = saved; } catch (e) { /* ignore */ }
    }
    document.documentElement.setAttribute('data-theme', theme);
    if (q.get('console') === 'open') S.consoleOpen = true;
    $('#theme-toggle').addEventListener('click', () => {
      const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      if (!S.pinnedTheme) { try { localStorage.setItem('pop-ui-theme', next); } catch (e) { /* ignore */ } }
    });
  }

  // ------------------------------------------------------------------ routing
  function parseRoute() {
    const parts = (location.hash || '').replace(/^#\/?/, '').split('/').filter(Boolean);
    const first = ALIASES[parts[0]] || parts[0];
    const screen = SCREENS.indexOf(first) >= 0 ? first : 'overview';
    S.route = { screen, arg: parts[1] || null, anchor: parts[2] || (screen !== 'voter' ? parts[1] : null) || null };
    if (screen === 'results' && S.route.anchor === 'audit') S.open['t:results'] = true; // the audit lives in the details
    if (screen === 'voter' && PEOPLE.indexOf(S.route.arg) >= 0) S.lastVoter = S.route.arg;
    S.scrolled = null;
    renderSide();
    renderScreen(true);
  }

  // ------------------------------------------------------------------ the sidebar: steps, the running action, the devnet
  function tipAgeMs() { return S.status && S.status.tip_at ? Date.now() - S.status.tip_at * 1000 : 0; }
  function epochLeftMs() {
    const st = S.status;
    if (!st || !st.tip || st.tip.slots_to_epoch_end === undefined) return null;
    const slotMs = st.slot_length_ms || 1000;
    return st.tip.slots_to_epoch_end * slotMs - tipAgeMs();
  }
  function msToMidnight() { return 86400000 - (Date.now() % 86400000); }
  function jobStepText(j) {
    if (!j) return '';
    const el = j.current_start ? (Date.now() / 1000 - j.current_start) : (Date.now() / 1000 - j.started);
    return (j.current ? j.current : 'working') + ', ' + Math.max(0, el).toFixed(0) + ' s';
  }
  function setText(el, t) { if (el && el.textContent !== t) el.textContent = t; }

  // per screen: is its part of the scenario done? The first screen not done is the next one.
  function progress() {
    const st = S.state;
    if (!st) return {};
    const cl = st.checklist || [];
    const group = (g) => cl.filter((x) => x.group === g);
    const all = (arr) => arr.length > 0 && arr.every((x) => x.done);
    const pk = st.packages || [];
    const votes = all(group('vote'));
    return {
      overview: all(group('prepare')),
      issuer: stepDone('issuer') && stepDone('credentials'),
      voter: votes,
      relayer: votes && pk.length > 0 && pk.every((p) => !p.round || !!p.round.submit),
      governance: stepDone('survey') && stepDone('drep_votes'),
      results: !!st.results,
      attacks: all(group('attack')),
    };
  }
  function renderSide() {
    const pr = progress();
    const next = S.state ? SCREENS.find((k) => !pr[k]) : null;
    document.querySelectorAll('#nav .nav-item').forEach((a, i) => {
      const k = a.getAttribute('data-screen');
      const on = k === S.route.screen;
      const done = !!pr[k];
      a.classList.toggle('done', done);
      a.classList.toggle('next', !done && k === next);
      if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
      if (k === 'voter') a.setAttribute('href', '#/voter/' + S.lastVoter);
      const mark = a.querySelector('.nav-mark');
      const want = done ? 'done' : String(i + 1);
      if (mark.getAttribute('data-v') !== want) { mark.setAttribute('data-v', want); mark.replaceChildren(done ? icon('check') : String(i + 1)); }
      setText(a.querySelector('.nav-state'), done ? ', done' : k === next ? ', next' : '');
    });
    // the running action
    const box = $('#side-job');
    const j = runningJob();
    if (!j) { if (!box.hidden) { box.hidden = true; box.replaceChildren(); } box.removeAttribute('data-id'); }
    else {
      const sig = j.id + ':' + (j.cancellable ? 1 : 0) + ':' + j.title;
      if (box.getAttribute('data-id') !== sig) {
        box.setAttribute('data-id', sig);
        box.replaceChildren(...[h('span', { class: 'spin' }), h('div', { class: 'job-title', text: j.title }),
          h('div', { class: 'job-step', 'data-live': 'job-step' }, jobStepText(j)),
          j.cancellable ? h('button', { type: 'button', class: 'btn sm', onclick: cancelWait }, 'Stop waiting') : null].filter(Boolean));
      }
      box.hidden = false;
    }
    setText($('#commands-count'), String(S.jobs.length));
    // the devnet
    const st = S.status;
    const dot = $('#devnet-dot');
    if (!st || S.offline) {
      dot.className = 'dot warn';
      setText($('#devnet-text'), st ? 'Server not reachable' : 'Connecting…');
      $('#devnet-epoch').removeAttribute('data-live');
      setText($('#devnet-epoch'), st ? 'Is python3 demo/ui/server.py running?' : '');
    } else {
      dot.className = 'dot ' + st.devnet;
      setText($('#devnet-text'), { running: 'Devnet running', stopped: 'Devnet stopped', starting: 'Devnet starting', unknown: 'Checking the devnet' }[st.devnet] || st.devnet);
      const tip = st.tip;
      $('#devnet').title = tip ? 'Block ' + fmtInt(tip.block) + ', slot ' + fmtInt(tip.slot) + ', UTC day ' + tip.utc_day : '';
      const ep = $('#devnet-epoch');
      if (tip) { ep.setAttribute('data-live', 'epoch-line'); ep.setAttribute('data-epoch', String(tip.epoch)); }
      else { ep.removeAttribute('data-live'); setText(ep, st.devnet === 'stopped' ? 'Start it with Prepare scenario' : 'Waiting for the node'); }
    }
    tickLive();
  }

  // ------------------------------------------------------------------ live bits (every second)
  function tickLive() {
    document.querySelectorAll('[data-live]').forEach((el) => {
      const k = el.getAttribute('data-live');
      if (k === 'day-left') {
        const left = msToMidnight();
        el.textContent = 'UTC day ends in ' + fmtLeft(left);
        el.classList.toggle('warn', left < 20 * 60000);
      } else if (k === 'epoch-line') el.textContent = 'Epoch ' + el.getAttribute('data-epoch') + ', ends in ' + fmtClock(epochLeftMs());
      else if (k === 'epoch-left') el.textContent = fmtClock(epochLeftMs());
      else if (k === 'job-step') el.textContent = jobStepText(runningJob());
      else if (k === 'last-line') {
        const lines = jobLines().filter((l) => l.t !== 'meta');
        const t = lines.length ? lines[lines.length - 1].x : '';
        if (el.textContent !== t) { el.textContent = t; el.title = t; }
      } else if (k === 'elapsed') {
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
  function jobLines() { const j = runningJob(); return j && S.run.id === j.id ? S.run.lines : []; }
  function personOf(kh) { const n = legend(kh); const k = n && n.toLowerCase(); return DISPLAY[k] ? k : null; }
  function whoCell(kh) {
    const n = legend(kh);
    if (!n) return h('span', { class: 'ink2' }, '—');
    const k = n.toLowerCase();
    return h('span', { class: 'person' }, DISPLAY[k] ? avatar(k, 'xs') : k === 'sybil' ? avatar('sybil', 'xs') : null, n);
  }

  // ================================================================== SETUP (route #/setup or #/overview)
  function renderOverview() {
    const st = S.state;
    const order = st.step_order || [];
    const nDone = order.filter(stepDone).length;
    const j = runningJob();
    const prepareBtn = actBtn('Prepare scenario', 'prepare', {}, {
      kind: 'primary', size: 'lg', runningWhen: () => jobIs(['prepare']), runningLabel: 'Preparing…',
      confirm: st.steps && st.steps.devnet ? 'Prepare the scenario from scratch? This stops the devnet, deletes demo/ui/state and starts a fresh chain.' : null,
    });
    const progressEl = h('span', { class: 'setup-progress' },
      h('span', { class: 'bar-track', 'aria-hidden': 'true' }, h('span', { style: { width: (order.length ? 100 * nDone / order.length : 0) + '%' } })),
      nDone + ' of ' + order.length + ' preparation steps done');
    let live = null;
    if (j && (j.kind === 'prepare' || j.kind === 'step')) {
      live = h('div', { class: 'live-line', 'aria-live': 'polite' }, h('span', { class: 'spin' }),
        h('span', { class: 'what', 'data-live': 'job-step' }, jobStepText(j)),
        h('span', { class: 'code-line', text: '$ ' + (j.current_cmd || '…') }),
        h('span', { class: 'code-line', 'data-live': 'last-line' }));
    }
    const head = screenHead({
      title: 'Set up the demo',
      lede: 'Prepare a fresh local devnet with one issuer, seven people and two DReps, then follow the numbered steps.',
      below: h('div', {}, h('div', { class: 'setup-actions', style: { marginTop: '24px' } }, prepareBtn,
        actBtn('Stop the devnet', 'stop', {}, {}),
        actBtn('Reset scenario', 'reset', {}, { kind: 'ghost danger', confirm: 'Reset the scenario? This stops the devnet and deletes demo/ui/state.' }),
        h('span', { class: 'spacer' }), progressEl), live),
    });
    const tpl = document.getElementById('diagram-template');
    const diagram = h('section', { class: 'block', id: 'flow' },
      h('div', { class: 'section-title' }, h('h2', { text: 'How a vote flows' })),
      h('p', { class: 'ink2', style: { margin: '-4px 0 16px', maxWidth: '78ch' }, text: 'Persons answer with a zero-knowledge proof of personhood, which pop_attest verifies on chain; the tally counts one answer per person beside the stake-weighted DRep vote.' }),
      h('div', { class: 'card diagram-card' }, tpl.content.cloneNode(true)));
    return h('div', { class: 'screen' }, head, diagram,
      h('div', { class: 'block grid-2' }, stepsCard(st), checklistCard(st)),
      h('div', { class: 'block' }, deploymentDetails(st)));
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
        h('span', { class: 'mark' }, done ? icon('check') : running ? h('span', { class: 'spin', style: { width: '12px', height: '12px' } }) : String(i + 1)),
        h('span', { class: 'lbl', text: st.step_titles[k] }),
        done ? h('span', { class: 'sr-only', text: 'done' }) : running ? h('span', { class: 'sr-only', text: 'running' }) : actBtn('Run', 'step', { step: k }, { kind: 'sm', disabled: !prevDone ? 'Run the steps above first.' : null })));
    });
    return card({ title: 'Preparation', sub: 'Prepare scenario runs these eight steps; each can also run alone.' }, list);
  }

  function checklistCard(st) {
    const cl = st.checklist || [];
    const list = h('ul', { class: 'checklist' });
    const groups = [['vote', 'Votes', '#/voter/alice', 'Voter'], ['attack', 'Attacks', '#/attacks', 'Attacks'], ['tally', 'Tally', '#/results', 'Results']];
    for (const [g, title, href, screen] of groups) {
      list.appendChild(h('li', { class: 'grp' }, h('span', { text: title }), h('a', { href, text: 'Open ' + screen })));
      cl.filter((x) => x.group === g).forEach((x) => list.appendChild(h('li', { class: x.done ? 'done' : '' },
        h('span', { class: 'mark' }, x.done ? icon('check') : ''), h('span', { class: 'lbl', text: x.label }), x.done ? h('span', { class: 'sr-only', text: 'done' }) : null)));
    }
    return card({ title: 'The demo', sub: 'What the scenario shows once it is prepared.' }, list);
  }

  function deploymentDetails(st) {
    const d = st.deployment;
    if (!d) return tech('deploy', [h('p', { class: 'ink2', text: 'Not built yet: step 3 builds the scripts with pop onchain build and deploys them with pop deploy.' })], 'Technical details: the deployment');
    const c = d.chain || {};
    return tech('deploy', [
      h('div', { class: 'facts' },
        fact('issuer_registry script', hashEl(d.issuer_registry.hash, { head: 10, tail: 8 }), 'Policy id of the registry NFTs; ' + fmtInt(d.issuer_registry.size) + ' bytes.'),
        fact('pop_attest verifier', hashEl(d.pop_attest.hash, { head: 10, tail: 8 }), 'The template applied to the registry and the verifying key; ' + fmtInt(d.pop_attest.size) + ' bytes.'),
        fact('circuit_id', hashEl(d.circuit_id, { head: 10, tail: 8 }), 'BLAKE2b-256 of the Groth16 verifying key; surveys name it in key 9.'),
        fact('pop_attest template', hashEl(d.pop_attest.template_hash, { head: 10, tail: 8 }), 'Before parameter application.'),
        fact('Registry address', hashEl(d.issuer_registry.address, { head: 14, tail: 8 }), 'Holds one UTxO per issuer entry.'),
        fact('pop_attest reward account', hashEl(d.pop_attest.reward_address, { head: 14, tail: 8 }), 'Each vote withdraws its balance, which runs the script.'),
        fact('Reference scripts', h('span', { class: 'row', style: { gap: '4px' } }, hashEl(c.pop_attest_ref, { head: 8, tail: 4 }), hashEl(c.issuer_registry_ref, { head: 8, tail: 4 })), c.reference_tx ? 'Published by pop deploy at an address nobody can spend from.' : 'Not deployed yet.'),
        fact('Chain', h('span', { text: c.system_start ? 'system start ' + c.system_start : 'not deployed' }), c.deployed_at ? 'Deployed at ' + c.deployed_at + '.' : null),
        fact('Compiled with', h('span', { text: d.aiken_version || '—' }), d.sources ? d.sources.files + ' source files, BLAKE2b-256 ' + short(d.sources.blake2b_256, 8, 4) : null)),
      source('the UI’s own deployment file, ', { code: d.file }, ', written by pop onchain build and completed by pop deploy.'),
    ], 'Technical details: the deployment');
  }

  // ================================================================== ISSUER
  function renderIssuer() {
    const st = S.state, iss = st.issuer || {};
    const reg = iss.registry, e = iss.entry;
    const head = screenHead({
      avatar: avatar('issuer', 'lg'), title: 'Mock National ID Authority',
      lede: 'It checks each applicant’s national id once, signs personhood credentials and registers its key on chain.',
      actions: stepDone('credentials') ? [] : [actBtn('Issue the missing credentials', 'step', { step: 'credentials' }, { kind: 'primary', disabled: !stepDone('issuer') ? 'Register the issuer first (Setup, step 4).' : null })],
    });

    let entry;
    if (!reg) {
      entry = card({ title: 'Registry entry' }, empty('Not registered yet.', 'Step 4 registers the issuer’s key in issuer_registry.',
        actBtn('Register the issuer', 'step', { step: 'issuer' }, { kind: stepDone('credentials') ? '' : 'primary', disabled: !stepDone('deploy') ? 'Deploy the scripts first (Setup, step 3).' : null })));
    } else {
      const pt = (x, y) => h('span', { class: 'row', style: { gap: '4px' } }, h('span', {}, 'x ', hashEl(x, { head: 12, tail: 8 })), h('span', {}, 'y ', hashEl(y, { head: 12, tail: 8 })));
      const checks = [
        ['Its key ipk is on the curve and not of small order.', 'issuer_registry checked it at registration (SPEC v1.2 §6.1).'],
        ['Its PRF base H(ipk) is the only one for this key.', 'Checked against a hint at registration, so no other base can be listed.'],
        ['The entry is authorized by the issuer’s signature.', 'pop issuer register verified it after reading the entry back.'],
      ];
      entry = card({ title: 'Registry entry', sub: 'Read back from the chain: one NFT and an inline datum.', right: status('good', 'Registered and authorized') },
        h('ul', { class: 'signlist' }, checks.map((c) => h('li', {}, h('span', { class: 'ic ok' }, icon('check')), h('div', {}, h('div', { class: 'what', text: c[0] }), h('div', { class: 'detail', text: c[1] }))))),
        tech('registry', [
          kv([
            ['Entry NFT', h('span', { class: 'row', style: { gap: '4px' } }, hashEl(reg.registry_policy, { head: 8, tail: 4 }), '.', hashEl(reg.asset_name, { head: 10, tail: 6 })), 'Policy id = the issuer_registry script hash; asset name = BLAKE2b-256 of a domain tag and the spent seed UTxO’s reference, so there is only one.'],
            ['Issuer key ipk', e ? pt(e.ipk_x, e.ipk_y) : hashEl(iss.info && iss.info.ipk_x), 'A Jubjub point.'],
            ['H(ipk)', e ? pt(e.prf_base_x, e.prf_base_y) : '—', 'The PRF base for pseudonyms and nullifiers.'],
            ['Admin', hashEl(e ? e.admin : reg.admin), 'Key hash that signed the registration; it alone can update or close the entry.'],
            ['Authorization', e ? hashEl(e.info, { head: 16, tail: 8 }) : '—', 'The issuer’s Schnorr signature on the entry and the admin, in the datum’s info field. The script does not read it; pop survey create lists only authorized entries.'],
            ['Revocation root', h('span', { class: 'mono', text: e ? e.revocation_root : '—' }), 'Reserved: revocation is designed (SPEC §4) but not in the v1 circuit.'],
            ['Registration', hashEl(reg.register_tx), 'Seed ' + short(reg.seed, 10, 4) + '; registered ' + (reg.registered_at || '') + '.'],
            ['Registry UTxO', hashEl(e ? e.utxo : reg.utxo, { head: 10, tail: 6 }), e ? fmtAda(e.lovelace) + ' locked with the NFT.' : null],
          ]),
          source('the datum from ', { code: 'cardano-cli conway query utxo --address <registry address> --output-json' }, ' (the query pop issuer register makes to read the entry back); the NFT, seed and transaction from pop’s ', { code: 'issuers/mock-nid/registry.json' }, '.'),
        ]));
    }

    const people = st.people || {};
    const rows = PEOPLE.map((n) => people[n]).filter(Boolean);
    const pending = rows.filter((p) => !p.credential);
    const pav = (iss.pav && iss.pav.records) || {};
    const pavRows = Object.keys(pav).sort();
    const requests = pending.map((p) => {
      const is = p.issuance;
      const refused = is && is.refused;
      return h('div', { class: 'request' },
        h('div', { class: 'who-line' }, avatar(p.name, 'sm'), h('span', { class: 'name', text: p.display }), h('span', { class: 'ink2 small', text: 'asks under national id ' + p.nid }),
          h('span', { class: 'spacer' }), refused ? status('bad', 'Refused') : p.request ? status('wait', 'Pending') : status('info', 'Not requested')),
        refused ? notice('bad', 'pop issuer issue refused it', refused) : null,
        p.name === 'mallory' ? h('p', { class: 'small ink2', text: 'She asked under Alice’s national id with a new key K.' }) : null,
        h('div', {}, actBtn(refused ? 'Try again' : 'Issue credential', 'issue', { person: p.name }, { kind: 'sm', runningWhen: () => jobIs(['issue'], p.name), disabled: !stepDone('issuer') ? 'Register the issuer first.' : null })));
    });
    const pavCard = card({ title: 'Applicant check', sub: 'The mock PAV oracle admits one PRF key per national id.' },
      h('p', { class: 'ink2', text: pavRows.length ? plural(pavRows.length, 'national id', 'national ids') + ' admitted, each with one certified key; the same P_U again is a renewal, another P_U for a known id is refused.' : 'No applicant admitted yet.' }),
      requests.length ? h('div', { class: 'requests' }, requests) : null,
      pavRows.length ? tech('pav', [h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, h('th', { text: 'National id' }), h('th', { class: 'num', text: 'Revocation id' }), h('th', { text: 'P_U = [K]·H(ipk)' }))),
        h('tbody', {}, pavRows.map((id) => h('tr', {}, h('td', { text: id }), h('td', { class: 'num', text: String(pav[id].revocation_id) }), h('td', {}, hashEl(pav[id].prf_point, { head: 10, tail: 4 }))))))),
      h('p', { class: 'small ink2', text: 'The holder sends P_U = [K]·H(ipk) with proofs of knowledge of K and of the holder key. A second credential would mean a second nullifier, so this is the issuer’s Sybil-resistance duty.' }),
      source('pop’s ', { code: 'issuers/mock-nid/pav.json' }, '.')]) : null);

    const issued = rows.filter((p) => p.credential);
    const tipDay = S.status && S.status.tip && S.status.tip.utc_day !== undefined ? S.status.tip.utc_day : Math.floor(Date.now() / 86400000);
    const credTable = card({ title: 'Credentials issued', sub: 'Issuance is off-chain; nothing about the holders is published.' },
      issued.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, ['Holder', 'National id', 'Adult since', 'Expiry', 'Eligible today'].map((t) => h('th', { text: t })))),
        h('tbody', {}, issued.map((p) => {
          const a = p.credential.attributes || {};
          const is = p.issuance || {};
          const elig = is.eligible_today === 'true';
          const why = a.adult_since > tipDay ? 'No, under 18' : a.expiry < tipDay ? 'No, expired' : 'No';
          return h('tr', {}, h('td', {}, h('span', { class: 'person' }, avatar(p.name, 'sm'), p.display)), h('td', { text: (p.request && p.request.identifier) || p.nid }),
            h('td', { text: popDay(is.adult_since) || dayToDate(a.adult_since) }), h('td', { text: popDay(is.expiry) || dayToDate(a.expiry) }),
            h('td', {}, is.eligible_today ? (elig ? status('good', 'Yes') : status('bad', why)) : '—'));
        })))) : h('p', { class: 'ink2', text: 'No credential yet.' }),
      issued.length ? tech('creds', [h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, [['Holder'], ['Revocation id', 'num'], ['Adult since (day)', 'num'], ['Expiry (day)', 'num'], ['Admission']].map((t) => h('th', { class: t[1] || null, text: t[0] })))),
        h('tbody', {}, issued.map((p) => {
          const a = p.credential.attributes || {};
          return h('tr', {}, h('td', { class: 'who', text: p.display }), h('td', { class: 'num', text: String(a.revocation_id) }), h('td', { class: 'num', text: String(a.adult_since) }),
            h('td', { class: 'num', text: String(a.expiry) }), h('td', { text: (p.issuance && p.issuance.admission) || '—' }));
        })))),
      source({ code: 'pop issuer issue' }, ' and ', { code: 'pop holder accept' }, ' output; the attributes from each holder’s credential file.')]) : null);

    return h('div', { class: 'screen' }, head, h('div', { class: 'grid-2 stretch' }, entry, pavCard), credTable);
  }

  // ================================================================== VOTER
  function renderVoter() {
    const st = S.state;
    const name = PEOPLE.indexOf(S.route.arg) >= 0 ? S.route.arg : 'alice';
    const p = st.people[name];
    const rounds = p.rounds || [];
    const latest = rounds.length ? rounds[rounds.length - 1] : null;
    const picker = h('nav', { class: 'picker', 'aria-label': 'People' }, PEOPLE.map((n) => {
      const q = st.people[n];
      const voted = (q.rounds || []).some((r) => r.submit && r.submit.tx_id);
      const refused = (q.rounds || []).some((r) => r.refusal) || (q.issuance && q.issuance.refused);
      const sub = voted ? ['good', 'voted', 'check'] : refused ? ['bad', 'refused', 'cross'] : n === 'frank' ? ['', 'under 18'] : n === 'mallory' ? ['', 'no credential'] : ['', ''];
      return h('a', { class: 'pick' + (n === name ? ' active' : ''), href: '#/voter/' + n, 'aria-current': n === name ? 'page' : null },
        avatar(n, 'lg'), h('span', { class: 'pname', text: DISPLAY[n] }),
        h('span', { class: 'pstate ' + sub[0] }, sub[2] ? icon(sub[2]) : null, sub[1]));
    }));
    const head = screenHead({
      title: name === 'mallory' ? 'Mallory has no credential' : p.display + ' answers the survey',
      lede: name === 'mallory' ? (p.issuance && p.issuance.refused ? 'The issuer refused her request, so she has nothing to prove personhood with.' : 'Without a credential she has nothing to prove personhood with.')
        : 'The credential stays on this device; only a proof, a fresh key kh and the answer leave it, through a relayer.',
    });
    if (name === 'mallory') return h('div', { class: 'screen' }, head, picker, mallory(p));
    const left = h('div', { class: 'stack' }, credentialCard(p), latest && latest.prepare && latest.prepare.ok && latest.kind !== 'change' ? chainSees(latest, name) : null);
    const submitted = rounds.some((r) => r.submit && r.submit.tx_id);
    const inFlight = latest && latest.prepare && latest.prepare.ok && !(latest.submit && latest.submit.tx_id);
    // the vote under way (or done) comes first; the question, or the change of answer, follows
    const right = h('div', { class: 'stack' }, inFlight || (submitted && latest && latest.submit) ? [flowCard(p, latest), inFlight ? null : questionCard(p, latest)] : [questionCard(p, latest), flowCard(p, latest)]);
    const older = rounds.slice(0, -1).reverse();
    return h('div', { class: 'screen' }, head, picker, h('div', { class: 'grid-voter' }, left, h('div', { class: 'stack' }, right, older.length ? historyCard(p, older) : null)));
  }

  function mallory(p) {
    const is = p.issuance;
    return h('div', { class: 'grid-voter' },
      card({ title: 'No credential', icon: avatar('issuer', 'sm') },
        is && is.refused ? notice('bad', 'The issuer refused Mallory’s request', is.refused) : notice('info', 'Not requested yet', 'Step 5 on Setup (or the Issuer screen) sends Mallory’s request.'),
        h('p', { class: 'ink2', style: { marginTop: '16px' }, text: 'She asked for a credential under national id ' + p.nid + ', which Alice already holds, with a fresh PRF key K. A second credential would give her a second nullifier, that is a second vote; the oracle admits each national id once.' }),
        tech('mallory', [source({ code: 'pop issuer issue mock-nid --request …/holders/mallory/requests/mock-nid.json' }, ' (expected to fail).')])),
      card({ title: 'What this means for voting' },
        h('p', { class: 'ink2', text: 'Without a credential Mallory cannot produce an attestation: pop vote prepare needs one, and pop_attest verifies a Groth16 proof of a credential signed under a registered issuer key. A plain Keyholder answer, like the Sybil’s, is not counted by the personhood rule.' }),
        h('p', { style: { marginTop: '16px' } }, h('a', { href: '#/attacks', text: 'See the Sybil attack' }))));
  }

  function credentialCard(p) {
    const c = p.credential;
    if (!c) {
      return card({ title: 'No credential yet', icon: avatar(p.name, 'sm') },
        empty('Not issued yet.', 'Step 5 on Setup (or the Issuer screen) issues ' + p.display + '’s credential.',
          actBtn('Issue credential', 'issue', { person: p.name }, { kind: 'primary', disabled: !stepDone('issuer') ? 'Register the issuer first.' : null, runningWhen: () => jobIs(['issue'], p.name) })));
    }
    const a = c.attributes || {};
    const tip = S.status && S.status.tip;
    const today = tip && tip.utc_day !== undefined ? tip.utc_day : Math.floor(Date.now() / 86400000);
    const adult = a.adult_since <= today, valid = today <= a.expiry;
    const flag = (t) => h('span', { class: 'attr-flag' }, icon('cross'), t);
    const why = info('checked-' + p.name, 'How the proof checks them',
      'The proof opens these four attributes inside the circuit and checks them: the holder key signs the statement, the pseudonym equals PRF_K(ipk) = x([K]·H(ipk)), and adult_since ≤ today ≤ expiry. None of their values is disclosed; the chain learns only that the checks hold.');
    const attr = (k, v, f) => h('div', { class: 'attr' }, h('span', { class: 'attr-k', text: k }), h('span', { class: 'attr-v' }, v), f || h('span'));
    const unused = (k, v) => h('div', {}, h('div', { class: 'k', text: k }), h('div', { class: 'v', text: v }));
    return h('section', { class: 'idcard', 'aria-label': p.display + '’s credential' },
      h('div', { class: 'idcard-top' }, avatar('issuer', 'sm'),
        h('div', {}, h('div', { class: 'idcard-org', text: 'Mock National ID Authority' }), h('div', { class: 'idcard-doc', text: 'Personhood credential' })),
        h('span', { class: 'idcard-schema', text: c.schema_id || 'PHCADA01' })),
      h('div', { class: 'idcard-who' }, avatar(p.name, 'xl'),
        h('div', {}, h('div', { class: 'idcard-name', text: p.display }), h('div', { class: 'idcard-meta', text: 'National id ' + ((p.request && p.request.identifier) || p.nid) }))),
      h('div', { class: 'idcard-group' },
        h('div', { class: 'group-title' }, icon('lock'), 'Checked in the proof, never revealed', why.btn), why.body,
        h('div', { class: 'attrs' },
          attr('Adult since', dayToDate(a.adult_since), adult ? null : flag('after today')),
          attr('Expiry', dayToDate(a.expiry), valid ? null : flag('expired')),
          attr('Holder key', hashEl(a.pk, { head: 8, tail: 6 })),
          attr('Pseudonym k_U', hashEl(a.pseudonym, { head: 8, tail: 6 })))),
      h('div', { class: 'idcard-group' },
        h('div', { class: 'group-title' }, icon('eyeoff'), 'Not used by the proof'),
        h('div', { class: 'unused' }, unused('Name', a.name), unused('Date of birth', a.date_of_birth), unused('Citizenship', String(a.citizenship)), unused('Revocation id', a.revocation_id + ', reserved'))),
      h('div', { class: 'idcard-foot' }, status('good', 'Issuer signature verified'), h('span', { text: 'by pop holder accept' })));
  }

  function chainSees(r, name) {
    const pk = r.prepare || {};
    const iss = (S.state.issuer && S.state.issuer.entry) || {};
    const sc = S.state.scenario || {};
    const inputs = ['Issuer key x', 'Statement', 'Nullifier', 'H(ipk)', 'H(ctx)', 'Today'];
    return card({ title: 'What the chain sees', sub: 'From the proof, the chain learns only its public inputs.' },
      h('div', { class: 'sees' }, inputs.map((t) => h('span', { class: 'pill', text: t }))),
      tech('sees-' + name + r.id, [kv([
        ['Issuer key x', hashEl(iss.ipk_x, { head: 10, tail: 6 }), 'Which registry entry vouches: the same for every holder of this issuer.'],
        ['Statement', h('span', {}, 'digest of the survey ', hashEl(sc.survey, { head: 8, tail: 4 }), ' and kh ', hashEl(pk.kh, { head: 8, tail: 4 })), 'Binds the proof to this survey and this voting key.'],
        ['Nullifier', hashEl(pk.nullifier, { head: 10, tail: 8 }), 'x([K]·H(ctx)): the same for every key attested with this credential in this survey, and unlinkable across surveys (under DDH).'],
        ['H(ipk), H(ctx)', h('span', { text: 'from the registry datum, and derived on chain from the survey reference' })],
        ['Today', h('span', { text: 'day ' + pk.today + ' (' + pk.today_date + ')' }), 'The validity interval of the vote transaction must lie inside this UTC day.'],
      ]), h('p', { class: 'source', text: 'The proof’s public inputs, SPEC §5.2.' })]));
  }

  function questionCard(p, latest) {
    const sv = S.state.governance && S.state.governance.survey;
    const opts = S.state.options || [];
    const submitted = (p.rounds || []).filter((r) => r.submit && r.submit.tx_id);
    const onChain = submitted.length ? submitted[submitted.length - 1] : null;
    const inFlight = latest && latest.prepare && latest.prepare.ok && !(latest.submit && latest.submit.tx_id);
    const name = p.name;
    if (!scenarioReady()) {
      return card({ title: 'The survey' }, empty('Not ready yet.', 'Prepare the scenario on Setup first: the survey, the issuer and the credentials must exist.', h('a', { class: 'btn', href: '#/setup' }, 'Go to Setup')));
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
      const input = h('input', { type: 'radio', name: 'answer-' + name, value: o, checked: sel, disabled: locked, 'data-k': 'opt:' + name + ':' + o });
      input.addEventListener('change', () => { store[name] = o; renderScreen(true); });
      return h('label', { class: 'option' + (sel ? ' selected' : '') + (locked ? ' disabled' : '') }, input, h('span', { class: 'radio', 'aria-hidden': 'true' }), o);
    }));
    const question = (sv && sv.questions && sv.questions[0] && sv.questions[0].prompt) || 'Should Cardano fund a personhood pilot?';
    const near = msToMidnight() < 20 * 60000;
    let actions;
    if (inFlight) actions = h('p', { class: 'ink2', text: 'Your answer “' + latest.answer + '” is on its way; follow the steps below.' });
    else if (mode === 'vote') {
      actions = h('div', { class: 'vote-actions' },
        actBtn('Generate proof', 'vote_prepare', () => ({ person: name, answer: store[name] }), { kind: 'primary', size: 'lg', runningWhen: () => jobIs(['vote_prepare', 'vote_all'], name), runningLabel: 'Proving…' }),
        name !== 'frank' ? actBtn('Run all four steps', 'vote_all', () => ({ person: name, answer: store[name] }), { kind: 'ghost', title: 'Prove, build, co-sign and submit in one go (as run-demo.sh does).' }) : null);
    } else {
      const same = store[name] === onChain.answer ? 'Choose a different answer first.' : null;
      actions = h('div', { class: 'vote-actions' },
        actBtn('Change my answer', 'vote_change', () => ({ person: name, answer: store[name] }), { kind: 'primary', disabled: same, runningWhen: () => jobIs(['vote_change', 'change_all'], name) }),
        actBtn('Change in one go', 'change_all', () => ({ person: name, answer: store[name] }), { kind: 'ghost', disabled: same }));
    }
    if (mode === 'change') {
      return card({ title: 'Change your answer', sub: 'Now on chain: “' + onChain.answer + '”. A new response by the same key kh needs no new proof; CIP-179 counts a key’s latest response.' },
        h('div', { class: 'question', text: question }), group, actions);
    }
    return card({ title: 'The survey', sub: 'Open until the end of epoch ' + ((S.state.scenario || {}).end_epoch || '—') + '.' },
      h('div', { class: 'question', text: question }),
      group,
      near && !inFlight ? h('div', { style: { marginBottom: '16px' } }, notice('warn', 'Less than 20 minutes left in the UTC day', 'An attestation is valid only within its UTC day. run-demo.sh waits for the next day here; the server asks before proving.')) : null,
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
    const lim = (S.state.limits && S.state.limits.steps) || 10000000000;
    const items = [];
    const det = []; // one "Technical details" for the whole vote, a section per step
    const section = (title, ...kids) => det.push(h('div', { class: 'det' }, h('h3', { text: title }), kids));
    const me = h('span', { class: 'step-who' }, avatar(name, 'xs'), 'on this device');
    const relayer = (t) => h('span', { class: 'step-who' }, avatar('relayer', 'xs'), t);
    // 1. the proof
    let st1 = 'current', body1 = null;
    if (r && r.refusal) {
      st1 = 'refused';
      body1 = [notice('bad', 'pop vote prepare refused before proving', r.refusal.message),
        h('p', { class: 'ink2', text: p.display + ' turns 18 on ' + (p.credential ? dayToDate(p.credential.attributes.adult_since) : '—') + '. The circuit checks adult_since ≤ today, so no proof can exist.' })];
      section('The refusal', h('p', { class: 'small ink2', text: 'pop vote prepare refused' + (r.refusal.secs !== undefined && r.refusal.secs !== null ? ' after ' + secs(r.refusal.secs) : '') + ', before loading the 72 MB proving key.' }));
    } else if (pk.ok === false) {
      st1 = 'refused';
      body1 = notice('bad', 'The command failed', pk.error);
    } else if (pk.ok && change) {
      st1 = 'done';
      body1 = h('p', { class: 'step-sum', text: 'The same key kh as before: it is already bound to the nullifier, so no proof is needed.' });
      section('The new response', kv([['kh', hashEl(pk.kh, { head: 10, tail: 8 })], ['Package', h('span', { class: 'mono', text: pk.package_name }), 'A new response only: ' + pk.metadata_bytes + ' bytes of label-17 metadata, no attestation.']]));
    } else if (pk.ok) {
      st1 = 'done';
      body1 = h('div', { class: 'stats' },
        h('div', { class: 'stat' }, h('div', { class: 'k', text: 'Proof' }), h('div', { class: 'v' }, fmtInt(pk.proof_bytes), h('small', { text: ' bytes' }))),
        h('div', { class: 'stat' }, h('div', { class: 'k', text: 'Proving time' }), h('div', { class: 'v' }, pk.prove_s !== null && pk.prove_s !== undefined ? Number(pk.prove_s).toFixed(1) : '—', h('small', { text: ' s' }))),
        h('div', { class: 'stat' }, h('div', { class: 'k', text: 'Valid on' }), h('div', { class: 'v' }, pk.today_date || '—', h('small', { text: ' UTC' }))));
      section('The proof', kv([
        ['Fresh key kh', hashEl(pk.kh, { head: 10, tail: 8 }), 'A payment key made for this survey only; it signs the vote transaction.'],
        ['Nullifier', hashEl(pk.nullifier, { head: 10, tail: 8 }), 'One per credential and survey: a second key attested with the same credential gets the same nullifier.'],
        ['Package', h('span', { class: 'mono', text: pk.package_name }), 'What the relayer receives. The file name says nothing about who made it.'],
        ['Proof', h('span', { text: fmtInt(pk.proof_bytes) + ' bytes' }), 'Groth16 A, B, C on BLS12-381.'],
        ['Times', h('span', { text: secs(pk.prove_s) + ' to prove, ' + secs(pk.key_load_s) + ' to load the 72 MB proving key' })],
        ['Redeemer', h('span', { text: fmtInt(pk.redeemer_bytes) + ' bytes' }), 'The attestation; H(ctx) hint counter ' + pk.h2c_counter + '.'],
        ['Today', h('span', { text: 'day ' + pk.today + ' (' + pk.today_date + ')' })],
      ]), source({ code: 'pop vote prepare' }, ' output and the package file it wrote.'));
    } else if (proving) body1 = provingLive(change);
    items.push(stepItem(1, change ? 'New answer, same key' : 'Prove personhood', me, st1, body1));
    // 2. the relayer builds
    let st2 = 'pending', body2 = null;
    const u = (b && b.attest_units) || {};
    if (b) {
      st2 = 'done';
      body2 = [h('p', { class: 'step-sum' }, 'Fee ', h('strong', { text: fmtAda(b.fee) }), ', paid by the relayer.'),
        u.steps ? h('div', { class: 'row', style: { gap: '12px' } }, h('span', { class: 'ink2 small', text: 'pop_attest CPU' }), meter(u.steps / lim, fmtPct(u.steps / lim) + ' of the limit')) : null];
      section('The transaction', kv([
        ['Transaction id', hashEl(b.tx_id, { head: 10, tail: 8 })],
        ['Fee', h('span', { text: fmtInt(b.fee) + ' lovelace' })],
        u.steps ? ['pop_attest', h('span', { text: fmtInt(u.steps) + ' CPU steps, ' + fmtInt(u.memory) + ' memory units' }), fmtPct(u.steps / lim) + ' of the per-transaction CPU limit; evaluated by cardano-cli with the ledger’s evaluator while building.'] : null,
        ['Size', h('span', { text: fmtInt(b.body_bytes) + ' bytes before signatures' }), 'The fee covers the two witnesses still to come.'],
      ]), source({ code: 'pop relay build' }, ' and ', { code: 'cardano-cli debug transaction view' }, ' of the body it wrote.'));
    } else if (pk.ok) {
      st2 = 'current';
      body2 = jobIs(['relay_build', 'vote_all', 'change_all', 'double_vote'], name)
        ? h('div', { class: 'phases' }, phase('on', 'The relayer verifies the proof against the registry datum, then cardano-cli builds the transaction and evaluates pop_attest'))
        : [h('p', { class: 'ink2', text: 'The relayer checks the package and verifies the proof before paying for it, then builds the transaction.' }),
          h('div', {}, actBtn('Send to relayer', 'relay_build', { person: name }, { kind: 'primary' }))];
    }
    items.push(stepItem(2, 'The relayer builds the transaction', relayer('relayer'), st2, body2));
    // 3. co-sign
    let st3 = 'pending', body3 = null;
    if (b && !c) {
      st3 = 'current';
      body3 = [signList(r, false),
        h('p', { class: 'small ink2', text: 'pop vote cosign checks each item against your package and refuses to sign anything else.' }),
        h('div', {}, actBtn('Co-sign as kh', 'vote_cosign', { person: name }, { kind: 'primary', runningWhen: () => jobIs(['vote_cosign'], name), runningLabel: 'Checking and signing…' }))];
    } else if (c) {
      st3 = 'done';
      body3 = h('p', { class: 'step-sum', text: 'pop vote cosign checked the body against the package and signed it with kh.' });
      section('What the co-signature checked', signList(r, true), source({ code: 'pop vote cosign' }, ' checked all of the above, then witnessed the body with kh.'));
    }
    items.push(stepItem(3, 'Check and co-sign', me.cloneNode(true), st3, body3));
    // 4. on chain
    let st4 = 'pending', body4 = null;
    if (s) {
      st4 = 'done';
      body4 = notice('good', 'Included in block ' + fmtInt(s.block) + ' (slot ' + fmtInt(s.slot) + ')', 'The node ran pop_attest again on submission and accepted the transaction' + (s.confirm_s !== null && s.confirm_s !== undefined ? '; confirmed after ' + secs(s.confirm_s) : '') + '.');
      section('On chain', kv([['Transaction id', hashEl(s.tx_id, { head: 12, tail: 8 })], ['Signed size', h('span', { text: fmtInt(s.signed_bytes) + ' bytes' })]]),
        source({ code: 'pop relay submit' }, ', which waits until the node and Yaci Store have the transaction.'));
    } else if (c) {
      st4 = 'current';
      body4 = jobIs(['relay_submit', 'vote_all', 'change_all', 'double_vote'], name)
        ? h('div', { class: 'phases' }, phase('on', 'The relayer adds its witness, submits, and waits for the block'))
        : [h('p', { class: 'ink2', text: 'Your signature went back to the relayer, who adds its own and submits.' }),
          h('div', {}, actBtn('Relayer: submit', 'relay_submit', { person: name }, { kind: 'primary' }))];
    }
    items.push(stepItem(4, 'On chain', relayer('relayer submits'), st4, body4));
    const title = !r || r.refusal || pk.ok === false ? 'The vote, step by step'
      : r.kind === 'attested-new-key' ? 'A second key, voting “' + r.answer + '”'
        : change ? 'Changing the answer to “' + r.answer + '”' : 'Voting “' + r.answer + '”';
    return card({ title }, h('ol', { class: 'steps' }, items), det.length ? tech('vote-' + name + '-' + r.id, det) : null);
  }

  function stepItem(n, title, who, state, body) {
    const mark = state === 'done' ? icon('check') : state === 'refused' ? icon('cross') : String(n);
    return h('li', { class: 'step ' + state, id: 'flow-' + n },
      h('span', { class: 'step-mark', 'aria-hidden': 'true' }, mark),
      h('div', {}, h('div', { class: 'step-head' }, h('h3', { text: title }), who,
        state === 'done' ? h('span', { class: 'sr-only', text: 'done' }) : state === 'refused' ? status('bad', 'Refused') : null),
      body ? h('div', { class: 'step-body' }, body) : null));
  }
  function phase(state, text, extra) {
    return h('div', { class: 'phase ' + state }, h('span', { class: 'pm' }, state === 'ok' ? icon('check') : state === 'on' ? h('span', { class: 'spin' }) : h('span', { class: 'dot-wait' })), h('span', {}, text), extra || h('span'));
  }
  function provingLive(change) {
    const lines = jobLines().map((l) => l.x);
    const has = (re) => lines.find((x) => re.test(x));
    const key = has(/^voting key kh = /);
    const loaded = has(/proving key loaded in ([0-9.]+)s/);
    const proved = has(/attestation proved in ([0-9.]+)s/);
    const j = runningJob();
    const t0 = j && j.current_start ? j.current_start : null;
    if (change) return h('div', { class: 'phases' }, phase('on', 'Writing the new response package'));
    const lm = loaded ? /loaded in ([0-9.]+)s/.exec(loaded) : null, pm = proved ? /proved in ([0-9.]+)s/.exec(proved) : null;
    return h('div', { class: 'phases', 'aria-live': 'polite' },
      phase(key ? 'ok' : 'on', 'Check the survey’s key 9, the issuer entry and the credential; make the fresh key kh'),
      phase(loaded ? 'ok' : key ? 'on' : 'wait', 'Load the 72 MB proving key', lm ? h('span', { class: 't', text: lm[1] + ' s' }) : null),
      phase(proved ? 'ok' : loaded ? 'on' : 'wait', 'Prove: Groth16 over BLS12-381, 256,611 constraints', pm ? h('span', { class: 't', text: pm[1] + ' s' }) : null),
      phase(proved ? 'on' : 'wait', 'Verify it against the on-chain registry datum and write the package'),
      t0 ? h('div', { class: 'small ink2 tnum' }, 'Elapsed ', h('span', { 'data-live': 'elapsed', 'data-t0': String(t0) }, ((Date.now() / 1000 - t0)).toFixed(1) + ' s')) : null);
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
    const items = [['The transaction', null, 'The co-signature covers exactly this body.', hashEl(b.tx_id, { head: 8, tail: 6 })]];
    if (r.kind !== 'change') {
      items.push(['Your attestation, as the redeemer of pop_attest’s withdrawal', null,
        'Withdraws ' + (w ? fmtAda(w.lovelace) : '—') + ' (the account’s whole balance) from ' + short(w && w.address, 14, 6) + '; pop_attest ran on it for ' + (u.steps ? fmtPct(u.steps / lim) : '—') + ' of the CPU limit.']);
    }
    items.push(['kh among the required signers', null, 'Mechanism A of CIP-179: the response’s credential [0, kh] proves itself by this signature.', h('span', { class: 'row', style: { gap: '6px' } }, hashEl(pk.kh, { head: 8, tail: 6 }), mine ? h('span', { class: 'ink2 small', style: { fontWeight: 500 }, text: 'your key' }) : null)]);
    items.push(['Your Keyholder response, in label 17', null, 'Answer “' + (opt !== null ? optionLabel(opt) : r.answer) + '”: role ' + (l17.role !== undefined ? l17.role : '4') + ' (Keyholder), credential [0, kh], question 0, option ' + (opt !== null ? opt : '?') + ', CIP-179 spec version ' + (l17.spec_version || 5) + '; ' + pk.metadata_bytes + ' bytes.']);
    const window = b.posix ? utcTime(b.posix[0]) + ' to ' + utcTime(b.posix[1]) : null;
    items.push(['The validity interval', null, 'Slots ' + fmtInt(lo === null || lo === undefined ? 0 : lo) + ' to ' + fmtInt(up) + ' (upper bound exclusive' + (window ? '; ' + window : '') + ')' + (pk.today_date ? ', inside the UTC day ' + pk.today_date : '') + '. It expires ' + (b.ttl !== null && b.ttl !== undefined ? fmtInt(b.ttl) + ' slots' : 'shortly') + ' after the relayer’s tip, so it cannot be replayed after a newer answer.']);
    items.push(['The fee, paid by the relayer', null, fmtAda(b.fee) + '. Your own wallet never appears on chain.']);
    return h('ul', { class: 'signlist' }, items.map((it) => h('li', {},
      h('span', { class: 'ic' + (checked ? ' ok' : '') }, icon(checked ? 'check' : 'wait')),
      h('div', {}, h('div', { class: 'what' }, it[0], it[3] || null), it[2] ? h('div', { class: 'detail', text: it[2] }) : null))));
  }

  function historyCard(p, older) {
    const label = (r) => r.kind === 'change' ? 'Answer change' : r.kind === 'attested-new-key' ? 'Second key' : r.refusal ? 'Refused' : 'Attested vote';
    return card({ title: 'Earlier', sub: p.display + '’s earlier packages and transactions, newest first.' },
      h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, [['Kind'], ['Answer'], ['Block', 'num']].map((t) => h('th', { class: t[1] || null, text: t[0] })))),
        h('tbody', {}, older.map((r) => h('tr', {}, h('td', { text: label(r) }), h('td', { text: r.answer }), h('td', { class: 'num', text: r.submit ? fmtInt(r.submit.block) : '—' })))))),
      tech('history-' + p.name, [h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, ['Kind', 'kh', 'Nullifier', 'Transaction'].map((t) => h('th', { text: t })))),
        h('tbody', {}, older.map((r) => h('tr', {}, h('td', { text: label(r) }), h('td', {}, hashEl((r.prepare || {}).kh)), h('td', {}, hashEl((r.prepare || {}).nullifier)),
          h('td', {}, hashEl((r.submit || {}).tx_id || (r.build || {}).tx_id)))))))]));
  }

  // ================================================================== RELAYER
  function renderRelayer() {
    const st = S.state;
    const rw = st.relayer_wallet && st.relayer_wallet.wallet;
    const head = screenHead({
      avatar: avatar('relayer', 'lg'), title: 'Relayer',
      lede: 'It builds and pays for vote transactions, so a voter’s own wallet never appears on chain.',
      actions: [actBtn('Refresh wallet', 'relayer_show', {}, { disabled: !stepDone('survey') ? 'The relayer wallet is created in step 7.' : null }),
        actBtn('Fund +100 ADA', 'relayer_fund', {}, { disabled: !stepDone('survey') ? 'The relayer wallet is created in step 7.' : null, title: 'Another UTxO: pop relay build reserves the inputs of builds not yet submitted.' })],
    });
    const utxoInfo = info('utxos', 'Why several UTxOs', 'A build reserves its inputs until it is submitted or expires, so several UTxOs let votes overlap.');
    const wallet = card({ title: 'Wallet' },
      rw ? h('div', {}, h('div', { class: 'facts' },
        fact('Balance', h('span', { text: fmtAda(rw.lovelace) })),
        fact('UTxOs', h('span', { class: 'row', style: { gap: '4px' } }, String(rw.utxos), utxoInfo.btn)),
        fact('Checked', h('span', { text: isoTime(st.relayer_wallet.at) }))), utxoInfo.body) : empty('Not created yet.', 'Step 7 creates and funds the relayer’s wallet.'),
      rw ? tech('wallet', [kv([['Address', hashEl(rw.address, { head: 14, tail: 8 })], ['Payment key hash', hashEl(rw.payment_key_hash)]]), source({ code: 'pop wallet show relayer' }, ' at ' + st.relayer_wallet.at + '.')]) : null);

    const pkgs = st.packages || [];
    const waiting = pkgs.filter((pk) => { const rd = pk.round || {}; return rd.person && !rd.submit; });
    const pkgStatus = (rd) => rd.submit ? status('good', 'On chain') : rd.cosign ? status('warn', 'Co-signed') : rd.build ? status('wait', 'Built, awaiting co-signature') : status('info', 'Received');
    const waitCard = waiting.length ? card({ title: 'Waiting at the relayer', sub: 'Packages not yet on chain.' },
      h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, ['Package', 'From', 'Status', ''].map((t) => h('th', { text: t })))),
        h('tbody', {}, waiting.map((pk) => {
          const rd = pk.round || {};
          const canBuild = rd.person && !rd.build;
          const canSubmit = rd.person && rd.cosign && !rd.submit;
          return h('tr', {}, h('td', { class: 'mono', text: pk.file }), h('td', {}, rd.person ? h('span', { class: 'person' }, avatar(rd.person, 'xs'), DISPLAY[rd.person]) : '—'), h('td', {}, pkgStatus(rd)),
            h('td', { class: 'num' }, canBuild ? actBtn('Build', 'relay_build', { package: pk.file }, { kind: 'sm' }) : canSubmit ? actBtn('Submit', 'relay_submit', { package: pk.file }, { kind: 'sm' }) : null));
        }))))) : null;

    const txs = [];
    PEOPLE.forEach((n) => (st.people[n].rounds || []).forEach((r) => { if (r.build) txs.push({ n, r }); }));
    txs.sort((a, b) => String(a.r.build.at).localeCompare(String(b.r.build.at)));
    txs.reverse();
    const lim = (st.limits && st.limits.steps) || 10000000000;
    const txStatus = (r) => r.submit ? status('good', 'Block ' + fmtInt(r.submit.block)) : r.cosign ? status('warn', 'Co-signed, not submitted') : status('wait', 'Awaiting co-signature');
    const txTable = card({ title: 'Transactions', sub: 'Every vote transaction this relayer built, with the fee it pays.' },
      txs.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, [['Transaction'], ['Kind'], ['Fee (ADA)', 'num'], ['Share of the CPU limit'], ['Status']].map((t) => h('th', { class: t[1] || null, text: t[0] })))),
        h('tbody', {}, txs.map(({ r }) => {
          const b = r.build, u = b.attest_units || {};
          return h('tr', {}, h('td', {}, hashEl(b.tx_id)), h('td', { class: 'nowrap', text: r.kind === 'change' ? 'answer change' : 'attested vote' }),
            h('td', { class: 'num', text: fmtAda(b.fee).replace(' ADA', '') }),
            h('td', { class: 'nowrap' }, u.steps ? meter(u.steps / lim, fmtPct(u.steps / lim)) : h('span', { class: 'ink2', text: 'no script' })), h('td', { class: 'nowrap' }, txStatus(r)));
        })))) : empty('No transaction yet.', 'A voter sends a package with Send to relayer.', h('a', { class: 'btn', href: '#/voter/alice' }, 'Go to Voter')),
      txs.length ? tech('txs', [h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, [['Transaction'], ['Fee (lovelace)', 'num'], ['Size (bytes)', 'num'], ['CPU steps', 'num'], ['Memory', 'num']].map((t) => h('th', { class: t[1] || null, text: t[0] })))),
        h('tbody', {}, txs.map(({ r }) => {
          const b = r.build, u = b.attest_units || {};
          return h('tr', {}, h('td', {}, hashEl(b.tx_id)), h('td', { class: 'num', text: fmtInt(b.fee) }), h('td', { class: 'num', text: fmtInt(r.submit ? r.submit.signed_bytes : b.body_bytes) }),
            h('td', { class: 'num', text: u.steps ? fmtInt(u.steps) : '—' }), h('td', { class: 'num', text: u.memory ? fmtInt(u.memory) : '—' }));
        })))),
      source({ code: 'cardano-cli debug transaction view' }, ' of the bodies pop relay build wrote; the size is the signed transaction once submitted; the limit is maxTxExecutionUnits from the protocol parameters pop fetched' + (st.limits && st.limits.steps ? ' (' + fmtInt(st.limits.steps) + ' steps, ' + fmtInt(st.limits.memory) + ' memory)' : '') + '.'),
      pkgs.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, ['Package received', 'Kind', 'kh', 'Nullifier', 'Day', 'Status'].map((t) => h('th', { text: t })))),
        h('tbody', {}, pkgs.map((pk) => h('tr', {}, h('td', { class: 'mono', text: pk.file }), h('td', { text: pk.attested ? 'attested vote' : 'answer change' }),
          h('td', {}, hashEl(pk.kh)), h('td', {}, pk.nullifier ? hashEl(pk.nullifier) : h('span', { class: 'ink2', text: 'none (no proof)' })),
          h('td', { class: 'num', text: String(pk.today) }), h('td', {}, pkgStatus(pk.round || {}))))))) : null,
      h('p', { class: 'source', text: 'Packages are files under demo/ui/state/packages; their names are random.' })]) : null);

    const can = [['check', 'It sees', 'kh, the nullifier, the answer and the proof: nothing that names the person.'],
      ['check', 'It pays', 'The fee, and the collateral that a failing script would forfeit.'],
      ['cross', 'It cannot change a vote', 'pop vote cosign refuses a body that carries anything but the voter’s own response and attestation.'],
      ['cross', 'It cannot replay an older answer', 'Every relayed transaction expires within 600 slots, and the voter makes no new answer while one is pending.']];
    const sees = card({ title: 'What a relayer can and cannot do' },
      h('ul', { class: 'signlist grid2' }, can.map((x) => h('li', {}, h('span', { class: 'ic' + (x[0] === 'check' ? ' ok' : ' no') }, icon(x[0])), h('div', {}, h('div', { class: 'what', text: x[1] }), h('div', { class: 'detail', text: x[2] }))))));
    return h('div', { class: 'screen' }, head, waitCard, txTable, h('div', { class: 'grid-relayer' }, wallet, sees));
  }

  // ================================================================== GOVERNANCE
  function renderGovernance() {
    const st = S.state, g = st.governance || {};
    const sv = g.survey;
    const head = screenHead({
      title: 'The survey, the Info action and the DReps',
      lede: 'DReps vote on the Info action, weighted by stake; persons answer the linked survey, one counted response each.',
      actions: [actBtn('Query the DRep stake distribution', 'query_stake', {}, { disabled: !stepDone('dreps') ? 'Register the DReps first (step 6).' : null })],
    });
    let survey;
    if (!sv) survey = card({ title: 'Survey' }, empty('Not created yet.', 'Step 7 creates the survey and the Info action.'));
    else {
      const ph = sv.personhood_policy || {};
      const q = (sv.questions || [])[0] || {};
      const sref = String(sv.survey_ref || '').split('#');
      const issuers = ph.issuers || [];
      const mism = (ph.deployment_mismatches || []).length;
      survey = card({ title: 'Survey', right: (sv.problems || []).length ? status('bad', 'Problems') : status('good', 'Valid CIP-179 v5') },
        h('div', { class: 'question', text: sv.title }),
        h('p', { class: 'ink2', style: { marginTop: '8px' }, text: cap(q.type || 'single-choice') + ': ' + (q.options || []).join(', ') + '. Answered by ' + (sv.eligible_roles || []).join(' and ') + 's; open until the end of epoch ' + sv.end_epoch + '.' }),
        ph.script_hash ? h('div', { style: { marginTop: '24px' } },
          h('h3', { text: 'Key 9: the personhood policy' }),
          h('p', { class: 'small ink2', style: { marginTop: '2px' }, text: 'The only addition to CIP-179’s wire format; a tool that ignores it shows raw Keyholder counts.' }),
          h('ul', { class: 'signlist', style: { marginTop: '12px' } },
            issuers.map((i) => h('li', {}, h('span', { class: 'ic' + (i.on_chain && i.authorized ? ' ok' : ' no') }, icon(i.on_chain && i.authorized ? 'check' : 'cross')),
              h('div', {}, h('div', { class: 'what', text: 'Accepts ' + (i.issuer === 'mock-nid' ? 'the Mock National ID Authority' : i.issuer) }),
                h('div', { class: 'detail', text: (i.on_chain ? 'Its registry entry is on chain' : 'Its registry entry is missing') + (i.authorized ? ' and authorized.' : ', not authorized.') })))),
            h('li', {}, h('span', { class: 'ic' + (mism ? ' no' : ' ok') }, icon(mism ? 'cross' : 'check')),
              h('div', {}, h('div', { class: 'what', text: 'Verified by pop_attest' }), h('div', { class: 'detail', text: mism ? 'The policy differs from this deployment.' : 'The verifier, circuit_id and registry policy match this deployment.' }))),
            h('li', {}, h('span', { class: 'ic' }, icon('person')),
              h('div', {}, h('div', { class: 'what', text: 'Sybil model ' + ph.sybil_model }), h('div', { class: 'detail', text: '0: the accepted issuers jointly certify at most one PRF key per person.' })))))
          : null,
        tech('survey', [kv([
          ['Survey', h('span', {}, hashEl(sref[0], { head: 12, tail: 6 }), ' #' + (sref[1] || '0')), 'The survey reference that every response names.'],
          ['Owner', h('span', { class: 'mono', text: short(sv.owner, 14, 6) }), 'Its key signed the definition transaction.'],
          ['End epoch', h('span', { text: String(sv.end_epoch) }), 'The Info action’s expiry epoch, as CIP-179 requires for a linked survey.'],
          ph.script_hash ? ['Verifier', hashEl(ph.script_hash, { head: 12, tail: 8 }), 'The pop_attest script hash that every counted attestation must run.'] : null,
          ph.script_hash ? ['circuit_id', hashEl(ph.circuit_id, { head: 12, tail: 8 }), 'The Groth16 verifying key that verifier embeds.'] : null,
          ...issuers.map((i) => ['Issuer entry', hashEl(i.issuer_ref, { head: 10, tail: 8 }), 'Registry entry ' + (i.issuer || '') + ', named by policy id and NFT.']),
        ]), source({ code: 'pop survey show' }, ' (the label-17 bytes from Yaci Store, decoded by pop), which also checks each entry on chain and compares the policy with this deployment.')]));
    }
    const a = g.action, an = g.anchor;
    const action = card({ title: 'Info action' },
      a ? h('div', {},
        an && an.body ? h('div', { class: 'question', text: an.body.title }) : null,
        h('p', { class: 'ink2', style: { marginTop: '8px' }, text: 'A governance action the ledger never enacts: it only gathers votes.' }),
        h('div', { class: 'facts', style: { marginTop: '16px' } }, fact('Proposed in', h('span', { text: 'Epoch ' + a.proposed_in })), fact('Expires after', h('span', { text: 'Epoch ' + a.expires_after }), 'govActionLifetime 6 epochs, as on mainnet.')),
        an && an.body && an.body.cip179 ? h('ul', { class: 'signlist', style: { marginTop: '16px' } }, h('li', {}, h('span', { class: 'ic ok' }, icon('check')),
          h('div', {}, h('div', { class: 'what', text: 'Links the survey' }), h('div', { class: 'detail', text: 'Its anchor names the survey in body.cip179 (CIP-179 “Governance Action Linkage”), so DReps and persons answer the same question.' })))) : null)
        : empty('Not proposed yet.', 'Step 7 creates the survey and the Info action.'),
      a ? tech('action', [kv([
        ['Action', hashEl(a.action_id, { head: 12, tail: 6 })],
        ['Anchor', hashEl(a.anchor_url, { head: 22, tail: 10 }), 'CIP-108 JSON-LD, served on 127.0.0.1 while cardano-cli built the proposal.'],
        ['Anchor hash', hashEl(a.anchor_hash, { head: 12, tail: 6 }), 'BLAKE2b-256 of the document, checked by cardano-cli and by the tally.'],
        an && an.body && an.body.cip179 ? ['Survey link', h('span', {}, 'body.cip179 = ', h('code', { text: an.body.cip179.kind }), ', ', hashEl(an.body.cip179.surveyTxId, { head: 10, tail: 6 }), ' #' + an.body.cip179.surveyIndex)] : null,
        an && an.body ? ['Abstract', h('span', { class: 'ink2', text: an.body.abstract })] : null,
      ]), source({ code: 'pop gov info-action' }, ' and its records ', { code: 'gov/<action>.json' }, ', ', { code: an ? an.file.split('/').slice(-2).join('/') : 'anchors/' }, '.')]) : null);
    const stake = g.stake;
    const dreps = (g.dreps || []).map((d) => {
      const sk = stake && stake.dreps && stake.dreps[d.wallet];
      const res = st.results && st.results.stake && (st.results.stake.dreps || []).find((x) => d.drep && x.hash === d.drep.drep_key_hash);
      const power = res ? res.power : sk ? sk.node : null;
      return card({ title: d.display, icon: avatar(d.wallet, 'lg'), right: d.vote ? h('span', { class: 'pill', text: 'Voted ' + cap(d.vote.vote) }) : status('wait', 'No vote yet') },
        h('div', { class: 'facts' },
          fact('Stake (voting power)', power !== null && power !== undefined ? h('span', { text: fmtAda1(power) }) : h('span', { class: 'ink2', style: { fontWeight: 500 }, text: stake ? 'not in the distribution yet' : 'not queried yet' }),
            power !== null && power !== undefined ? 'From the node’s DRep stake distribution' + (stake && stake.epoch !== null ? ', epoch ' + stake.epoch : '') + '.' : 'A new delegation counts from the next epoch boundary.'),
          fact('Survey answer', h('span', { text: d.vote ? d.vote.answer : '—' }), d.vote ? 'As a DRep, in the same transaction as the ledger vote.' : null)),
        tech('drep-' + d.wallet, [kv([
          ['DRep id', d.drep ? hashEl(d.drep.drep_id, { head: 12, tail: 6 }) : h('span', { class: 'ink2', text: 'not registered' })],
          ['Ledger vote', d.vote ? h('span', {}, cap(d.vote.vote) + ' ', hashEl(d.vote.tx_id)) : h('span', { class: 'ink2', text: '—' })],
          ['Stake, exact', power !== null && power !== undefined ? h('span', { text: fmtAda(power) }) : h('span', { class: 'ink2', text: '—' })],
        ]), st.results && st.results.stake ? source('the tally’s ', { code: 'ledger.json' }, ': the node’s DRep stake distribution (' + (st.results.stake.power_source || '') + '), and pop drep vote for the votes and answers.')
          : stake ? source({ code: 'cardano-cli conway query drep-stake-distribution --all-dreps' }, ' (the query pop tally makes) at ' + stake.at + '.') : source({ code: 'pop drep register' }, ' and ', { code: 'pop drep vote' }, '.')]));
    });
    return h('div', { class: 'screen' }, head, h('div', { class: 'grid-2 stretch' }, survey, action),
      h('section', { class: 'block' }, h('div', { class: 'section-title' }, h('h2', { text: 'DReps' }), h('span', { class: 'sub', text: 'Each delegated its own stake to itself and voted on the Info action.' })),
        dreps.length ? h('div', { class: 'grid-2' }, dreps) : empty('No DReps yet.', 'Step 6 registers them.')));
  }

  // ================================================================== RESULTS: people vs stake
  function winner(rows) {
    const y = (rows.find((r) => r.label === 'Yes') || {}).value || 0;
    const n = (rows.find((r) => r.label === 'No') || {}).value || 0;
    return y > n ? 'Yes' : n > y ? 'No' : null;
  }
  function personToken(major, i) {
    const s = icon('personSolid');
    s.setAttribute('class', '');
    return h('span', { class: 'token' + (major ? '' : ' minor'), style: { '--i': i } }, s);
  }
  function keyToken(major, i) {
    return h('span', { class: 'ktoken' + (major ? '' : ' minor'), style: { '--i': i } }, icon('key', ''));
  }
  function renderResults() {
    const st = S.state, R = st.results;
    const reportBtn = R ? h('a', { class: 'btn', href: '/report/' + R.tag + '/report.html', target: '_blank', rel: 'noopener' }, 'Open the full report', icon('external')) : null;
    const tallyBtn = actBtn('Run the tally', 'tally', {}, { kind: R ? 'ghost' : '', disabled: !stepDone('survey') ? 'Create the survey first.' : null, runningWhen: () => jobIs(['tally']) });
    const waitBtn = actBtn('Wait for the stake snapshot, then tally', 'wait_and_tally', {}, { kind: 'primary', disabled: !stepDone('dreps') || !stepDone('survey') ? 'Prepare the scenario first.' : null, runningWhen: () => jobIs(['wait_and_tally', 'wait_snapshot']), runningLabel: 'Waiting for the snapshot…' });
    const snap = snapshotCard(st, R ? waitBtn : null);
    if (!R) {
      const anyVote = PEOPLE.some((n) => (st.people[n].rounds || []).some((r) => r.submit && r.submit.tx_id));
      return h('div', { class: 'screen' }, screenHead({ title: 'Results', lede: 'The tally counts one answer per person and shows the stake-weighted DRep vote beside it, never merged with it.', actions: [tallyBtn, waitBtn] }),
        snap ? h('div', { class: 'block' }, snap) : null,
        !anyVote ? empty('No votes yet.', 'Pick a person and vote.', h('a', { class: 'btn', href: '#/voter/alice' }, 'Go to Voter'))
          : snap ? null : empty('Votes are in.', 'Wait for the stake snapshot, then tally.'));
    }
    const t = (R.stake && R.stake.totals) || {};
    const lv = (k) => (t[k] && t[k].lovelace) || 0;
    const tot = lv('yes') + lv('no') + lv('abstain');
    const stakeRows = ['Yes', 'No', 'Abstain'].filter((k) => k !== 'Abstain' || lv('abstain')).map((k) => ({ label: k, value: lv(k.toLowerCase()) }));
    const pRows = (R.personhood.options || []).map((o) => ({ label: o.label, value: o.count }));
    const kRows = (R.keyholder.options || []).map((o) => ({ label: o.label, value: o.count }));
    const sw = R.stake ? winner(stakeRows) : null, pw = winner(pRows), kw = winner(kRows);
    const lines = sw && pw ? (sw !== pw ? ['The stake says ' + sw + '.', 'The people say ' + pw + '.'] : ['The stake and the people', 'both say ' + sw + '.'])
      : pw ? ['The people say ' + pw + '.', R.stake ? 'The stake is tied.' : ''] : sw ? ['The stake says ' + sw + '.', 'The people are tied.'] : ['Both signals are tied.', ''];
    const headline = h('span', {}, h('span', { class: 'line', text: lines[0] }), lines[1] ? ' ' : null, lines[1] ? h('span', { class: 'line', text: lines[1] }) : null);
    const landing = !S.shot && !S.animated.has(R.tag) && !runningJob();
    if (landing) S.animated.add(R.tag);

    // the people: one token per person, grouped by answer; the majority solid, the others outlined
    let ti = 0;
    const answers = pRows.filter((r) => r.value > 0).map((r) => {
      const major = !pw || r.label === pw;
      const n = Math.min(r.value, 40);
      const toks = [];
      for (let i = 0; i < n; i++) toks.push(personToken(major, ti++));
      return h('div', { class: 'answer' + (major ? '' : ' minor') }, h('div', { class: 'tokens', 'aria-hidden': 'true' }, toks),
        h('div', { class: 'answer-text' }, h('b', { text: fmtInt(r.value) }), (r.value === 1 ? 'says ' : 'say ') + r.label));
    });
    const people = h('section', { class: 'side people', 'aria-label': 'One person, one vote' },
      h('div', { class: 'side-head' }, h('span', { class: 'side-key', 'aria-hidden': 'true' }), h('h2', { text: 'People' })),
      h('p', { class: 'side-sub', text: 'One person, one vote: at most one counted answer per person.' }),
      h('div', { class: 'answers' }, answers.length ? answers : h('p', { class: 'ink2', text: 'No counted answer.' })),
      h('p', { class: 'side-foot-line', text: plural(R.personhood.persons, 'person', 'persons') + ', one counted answer each.' }));

    // the stake: one bar in ADA, a segment per answer, the DReps below
    let stakeSide;
    if (R.stake) {
      const segs = stakeRows.filter((r) => r.value > 0);
      const dreps = (R.stake.dreps || []).slice().sort((x, y) => (y.power || 0) - (x.power || 0));
      stakeSide = h('section', { class: 'side stake', 'aria-label': 'Stake-weighted DRep vote' },
        h('div', { class: 'side-head' }, h('span', { class: 'side-key', 'aria-hidden': 'true' }), h('h2', { text: 'Stake' })),
        h('p', { class: 'side-sub', text: 'The DReps’ ledger votes on the Info action, weighted by stake.' }),
        h('div', { class: 'stakebar' },
          h('div', { class: 'stakebar-track', role: 'img', 'aria-label': segs.map((r) => r.label + ' ' + fmtAda1(r.value)).join(', ') },
            segs.map((r) => h('span', { class: 'seg' + (!sw || r.label === sw ? ' major' : ''), style: { flex: r.value + ' 1 0px' }, title: r.label + ': ' + fmtAda(r.value) }))),
          h('div', { class: 'stakebar-scale' }, segs.map((r) => h('span', {}, h('b', { text: r.label }), ' ' + (tot ? fmtPct(r.value / tot) : ''))))),
        h('div', { class: 'dreps-legend' }, dreps.map((d) => {
          const nm = (legend(d.hash) || '').replace(/^DRep /, '') || short(d.hash, 6, 4);
          const k = nm.toLowerCase();
          return h('div', { class: 'drep-row' }, avatar(k === 'whale' || k === 'minnow' ? k : 'drep'),
            h('span', {}, h('span', { class: 'name', text: nm }), h('span', { class: 'ink2', text: ' votes ' + cap(d.vote || '—') })), h('span', { class: 'ada', text: fmtAda1(d.power) }));
        })),
        h('p', { class: 'side-foot-line', text: tot && sw ? fmtPct(lv(sw.toLowerCase()) / tot) + ' of the stake that voted says ' + sw + '.' : 'The stake that voted is split evenly.' }));
    } else {
      stakeSide = h('section', { class: 'side stake' }, h('div', { class: 'side-head' }, h('span', { class: 'side-key' }), h('h2', { text: 'Stake' })),
        h('p', { class: 'side-sub', text: 'No Info action is attached to this survey, so there is no stake-weighted vote.' }));
    }

    // the quieter third: keys, as CIP-179 counts them without the personhood rule
    let ki = 0;
    const kGroups = kRows.filter((r) => r.value > 0).map((r) => {
      const toks = [];
      for (let i = 0; i < Math.min(r.value, 24); i++) toks.push(keyToken(!kw || r.label === kw, ki++));
      return h('div', { class: 'keygroup' }, h('div', { class: 'ktokens', 'aria-hidden': 'true' }, toks), h('span', { class: 't' }, h('b', { text: fmtInt(r.value) }), ' ' + r.label));
    });
    const keysRow = h('section', { class: 'keys-row', 'aria-label': 'Without the personhood rule' },
      h('div', {}, h('h3', { text: 'Counting keys instead of people' }),
        h('p', { class: 'sub', text: 'CIP-179 without the personhood rule: ' + plural(R.keyholder.counted, 'key', 'keys') + ', what a tool that ignores key 9 would show.' })),
      h('div', { class: 'keys' }, kGroups));

    const stage = h('div', { class: 'block' + (landing ? ' landing' : '') }, h('div', { class: 'stage' }, people, stakeSide), keysRow);
    const stakeNote = R.stake ? (R.stake.complete ? 'complete' : 'incomplete: a voting DRep is missing from the distribution') + (R.stake.sources_agree ? ', Yaci Store agrees' : ', Yaci Store differs') : 'no attached Info action';
    const reproduced = R.offline && /reproduced/.test(R.offline);
    const head = screenHead({
      titleNode: headline, titleCls: 'verdict',
      below: h('div', { class: 'verdict-sub' },
        h('span', { text: cap(R.status || '') + ' result, tallied at ' + isoTime(R.at) + ' in epoch ' + R.current_epoch + '; the survey is open until the end of epoch ' + R.end_epoch + '.' }),
        reproduced ? status('good', 'Reproduced offline, byte for byte') : null),
      actions: [tallyBtn, reportBtn],
    });
    const labels = ['Yes', 'No', 'Abstain'];
    const counts = h('div', { class: 'table-wrap' }, h('table', { class: 'table counts' },
      h('thead', {}, h('tr', {}, [['Answer'], ['Persons', 'num'], ['Keys, without the rule', 'num'], ['Stake', 'num'], ['Share of the stake', 'num']].map((x) => h('th', { class: x[1] || null, text: x[0] })))),
      h('tbody', {}, labels.map((l) => {
        const pr = pRows.find((r) => r.label === l), kr = kRows.find((r) => r.label === l), sv = lv(l.toLowerCase());
        return h('tr', {}, h('td', { class: 'who', text: l }), h('td', { class: 'num', text: pr ? fmtInt(pr.value) : '—' }), h('td', { class: 'num', text: kr ? fmtInt(kr.value) : '—' }),
          h('td', { class: 'num', text: R.stake ? fmtAda(sv) : '—' }), h('td', { class: 'num', text: R.stake && tot ? fmtPct(sv / tot) : '—' }));
      }))));
    const details = tech('results', [
      counts,
      kv([
        ['Personhood rule', h('span', { text: cap(R.personhood.status || '—') }), fmtInt(R.personhood.accepted) + ' of ' + fmtInt(R.personhood.seen) + ' attestations accepted; ' + plural(R.personhood.counted, 'counted response', 'counted responses') + ' from ' + plural(R.personhood.persons, 'person', 'persons') + '.'],
        ['Stake source', h('span', { text: R.stake ? R.stake.power_source : '—' }), cap(stakeNote) + '.'],
      ]),
      auditTable(R), responsesTable(R),
      source({ code: 'pop tally --survey …' }, ': ', { code: R.dir + '/report.json' }, ' (CIP-179 and personhood) and ', { code: 'ledger.json' }, ' (the stake-weighted votes). ', { code: 'pop tally --offline' }, ' recomputed the report from the saved inputs.'),
    ], 'Technical details: the audit');
    return h('div', { class: 'screen' }, head, stage, snap ? h('div', { class: 'block' }, snap) : null, h('div', { class: 'block', id: 'audit' }, details));
  }
  function snapshotCard(st, waitBtn) {
    const sk = st.governance && st.governance.stake;
    const R = st.results;
    if (R && R.stake && R.stake.complete) return null;
    if (!stepDone('dreps')) return null;
    const running = jobIs(['wait_snapshot', 'wait_and_tally']);
    const ready = sk && sk.ready;
    const j = runningJob();
    return card({ title: ready ? 'The stake snapshot includes both DReps' : 'Waiting for the epoch boundary', right: ready ? status('good', 'Ready') : running ? status('run', 'Waiting') : status('wait', 'Not yet') },
      ready ? h('p', { class: 'ink2', text: 'Both delegations are in the node’s DRep stake distribution, and Yaci Store agrees. The tally can weigh the DRep votes.' })
        : h('div', {},
          h('p', { class: 'ink2', text: 'A new delegation counts for DRep voting power only from the next epoch boundary, when the ledger takes the stake distribution.' }),
          h('div', { class: 'row', style: { marginTop: '16px', gap: '16px', alignItems: 'baseline' } },
            h('span', { class: 'countdown', 'data-live': 'epoch-left' }, fmtClock(epochLeftMs())),
            h('span', { class: 'ink2', text: 'until epoch ' + (S.status && S.status.tip ? S.status.tip.epoch + 1 : '…') + ' begins (5-minute epochs); Yaci Store follows a few seconds later.' })),
          running && j && j.cancellable ? h('div', { style: { marginTop: '16px' } }, h('button', { type: 'button', class: 'btn', onclick: cancelWait }, 'Stop waiting'))
            : waitBtn ? h('div', { style: { marginTop: '16px' } }, waitBtn) : null),
      sk ? tech('snapshot', [kv([['Whale', h('span', { text: sk.dreps.whale.node ? fmtAda(sk.dreps.whale.node) : 'not in the distribution' })], ['Minnow', h('span', { text: sk.dreps.minnow.node ? fmtAda(sk.dreps.minnow.node) : 'not in the distribution' })]]),
        source({ code: 'cardano-cli conway query drep-stake-distribution --all-dreps' }, ' and Yaci Store, at ' + sk.at + ' (epoch ' + sk.epoch + ').')]) : null);
  }
  function auditTable(R) {
    const statusOf = (a) => a.status === 'binding' ? status('good', 'Binding: its key counts')
      : a.status === 'superseded' ? status('warn', 'Superseded by ' + short(a.by_tx, 6, 4))
        : status('bad', 'Ignored: ' + (a.reason || a.status));
    const groups = {};
    (R.audit || []).forEach((a) => { groups[a.nullifier] = (groups[a.nullifier] || 0) + 1; });
    return h('div', {}, h('h3', { text: 'Attestation audit' }),
      h('p', { class: 'small ink2', style: { margin: '2px 0 8px' }, text: 'Every attestation pop_attest verified for this survey. The latest per nullifier binds its key; the earlier ones are superseded. The person column is this UI’s legend; the tally knows only keys and nullifiers.' }),
      h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, [['Transaction'], ['Key kh'], ['Person (legend)'], ['Nullifier'], ['Day', 'num'], ['Status']].map((t) => h('th', { class: t[1] || null, text: t[0] })))),
        h('tbody', {}, (R.audit || []).map((a) => h('tr', {}, h('td', {}, hashEl(a.tx)), h('td', {}, hashEl(a.voter_kh)), h('td', {}, whoCell(a.voter_kh)),
          h('td', {}, h('span', { class: 'row', style: { gap: '6px', flexWrap: 'nowrap' } }, hashEl(a.nullifier), groups[a.nullifier] > 1 ? h('span', { class: 'ink2 small nowrap', text: 'shared' }) : null)),
          h('td', { class: 'num', text: String(a.today) }), h('td', {}, statusOf(a))))))));
  }
  function responsesTable(R) {
    const v = (x) => x === 'counted' ? status('good', 'Counted') : x === 'not_attested' ? status('bad', 'Not attested') : x === 'attestation_superseded' ? status('warn', 'Attestation superseded') : x ? status('info', x.replace(/_/g, ' ')) : h('span', { class: 'ink2', text: '—' });
    const c = (e) => e.cip179_counted ? status('good', 'Counted') : status('warn', e.cip179_reason && e.cip179_reason.code === 'superseded' ? 'Superseded by a newer answer' : 'Excluded');
    const rows = R.responses || [];
    const excludedPerson = rows.filter((e) => e.verdict && e.verdict !== 'counted').length;
    return h('div', {}, h('h3', { text: 'Keyholder responses' }),
      h('p', { class: 'small ink2', style: { margin: '2px 0 8px' }, text: 'Each label-17 response by a key: what CIP-179 v5 counts, and what the personhood rule then keeps.' }),
      h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, ['Transaction', 'Key kh', 'Who (legend)', 'CIP-179 v5', 'Personhood rule'].map((t) => h('th', { text: t })))),
        h('tbody', {}, rows.map((e) => h('tr', {}, h('td', {}, hashEl(e.tx)), h('td', {}, hashEl(e.kh)), h('td', {}, whoCell(e.kh)), h('td', {}, c(e)), h('td', {}, e.cip179_counted ? v(e.verdict) : h('span', { class: 'ink2', text: 'not reached' }))))))),
      h('p', { class: 'small ink2', style: { marginTop: '8px' }, text: 'Excluded by the personhood rule: ' + plural(excludedPerson, 'response', 'responses') + ' (a key without an attestation, or a key whose attestation a later one with the same nullifier superseded). Excluded already by CIP-179: ' + ((R.excluded || []).length) + ' (an older answer of a key that answered again).' }));
  }

  // ================================================================== ATTACKS
  function renderAttacks() {
    const st = S.state, A = st.attacks || {};
    const head = screenHead({
      title: 'What the protocol refuses',
      lede: 'Each attempt runs for real on the devnet; the cards show what was refused or not counted, and why.',
    });
    const ready = scenarioReady();
    const bobFirst = (st.people.bob.rounds || []).some((r) => r.kind === 'attested' && r.submit);
    const bobSecond = (st.people.bob.rounds || []).filter((r) => r.kind === 'attested-new-key');
    const carol = (st.people.carol.rounds || []).some((r) => r.kind.indexOf('attested') === 0 && r.prepare && r.prepare.ok);
    const sy = A.sybil, fo = A.forgery, so = A.small_order;
    const R = st.results;
    const verdictOf = (kh) => { const e = R && (R.responses || []).find((x) => x.kh === kh); return e ? e.verdict : null; };
    const auditOf = (kh) => { const a = R && (R.audit || []).find((x) => x.voter_kh === kh); return a ? a.status : null; };
    const last2 = bobSecond.length ? bobSecond[bobSecond.length - 1] : null;
    // one primary action: the first attack not tried yet
    const todo = [!sy && 'sybil', !(last2 && last2.prepare && last2.prepare.ok) && 'double', !fo && 'forgery', !so && 'small'].filter(Boolean);
    const kindOf = (k) => todo[0] === k ? 'primary' : '';
    const attackCard = (o, ...kids) => h('section', { class: 'card attack-card' },
      h('div', { class: 'attack-head' }, o.avatar, h('div', { class: 'titles', style: { flex: 1, minWidth: 0 } }, h('h2', { text: o.title }), h('p', { class: 'attack-tries', text: o.tries }))),
      h('div', { class: 'attack-outcome' }, kids));

    const syV = sy ? verdictOf(sy.kh) : null;
    const sybilCard = attackCard({ avatar: avatar('sybil', 'lg'), title: 'A Sybil without personhood', tries: 'A wallet answers Yes as a plain CIP-179 Keyholder, without any attestation: a valid response that costs only a fee and can be repeated with any number of keys.' },
      sy ? [syV === 'not_attested' ? status('good', 'Excluded by the personhood rule') : syV ? status('bad', 'Personhood verdict: ' + syV) : status('info', 'On chain; run the tally to see the verdict'),
        h('div', { class: 'facts' }, fact('On chain', h('span', { text: 'block ' + fmtInt(sy.block) })), fact('Fee', h('span', { text: fmtAda(sy.fee) }))),
        h('p', { class: 'small ink2', text: syV === 'not_attested' ? 'CIP-179 v5 counts it; the personhood rule does not, because no attestation binds its key to a nullifier.' : 'The personhood rule should exclude it, since no attestation binds its key to a nullifier.' }),
        tech('sybil', [kv([['Key', hashEl(sy.kh)], ['Transaction', hashEl(sy.tx_id)], ['Answer', h('span', { text: sy.answer })]]),
          source({ code: 'demo/lib/adversary.py plain-response' }, ', then ', { code: 'cardano-cli conway transaction build / sign / submit' }, '.')])]
        : [actBtn('Send the Sybil response', 'sybil', { answer: 'Yes' }, { kind: kindOf('sybil'), disabled: !ready ? 'Prepare the scenario first.' : null, runningWhen: () => jobIs(['sybil']) })]);

    const first = (st.people.bob.rounds || []).find((r) => r.kind === 'attested' && r.prepare && r.prepare.ok);
    const a1 = first && first.prepare ? auditOf(first.prepare.kh) : null, a2 = last2 && last2.prepare ? auditOf(last2.prepare.kh) : null;
    const sameNull = first && last2 && last2.prepare && first.prepare.nullifier === last2.prepare.nullifier;
    const doubleCard = attackCard({ avatar: avatar('bob', 'lg'), title: 'A double vote', tries: 'Bob makes a second fresh key and a second attestation for the same survey, answering Yes after his No. Both proofs are valid.' },
      last2 && last2.prepare && last2.prepare.ok ? [
        !(last2 && last2.submit) ? status('info', 'Second key attested; not on chain yet') : a1 === 'superseded' && a2 === 'binding' ? status('good', 'Counted once') : a1 || a2 ? status('bad', 'Audit: ' + a1 + ', ' + a2) : status('info', 'On chain; run the tally to see the audit'),
        h('div', { class: 'facts' }, fact('Nullifiers', sameNull ? status('good', 'Identical') : status('bad', 'Different')), fact('Second vote', h('span', { text: last2.submit ? 'block ' + fmtInt(last2.submit.block) : 'not on chain yet' }))),
        h('p', { class: 'small ink2', text: 'The nullifier depends only on Bob’s PRF key and the survey, so both keys share it. The tally binds the latest attestation per nullifier' + (a1 === 'superseded' && a2 === 'binding' ? ': the second key binds and the first is superseded.' : ', so only the second key should count.') }),
        tech('double', [kv([['First key', hashEl(first && first.prepare.kh)], ['Second key', hashEl(last2.prepare.kh)], ['Nullifier', hashEl(last2.prepare.nullifier)], ['Second vote', last2.submit ? hashEl(last2.submit.tx_id) : h('span', { class: 'ink2', text: '—' })]]),
          source({ code: 'pop vote prepare bob … --new-key' }, ', then relay build, co-sign and submit.')])]
        : [actBtn('Bob votes Yes with a second key', 'double_vote', { answer: 'Yes' }, { kind: kindOf('double'), disabled: !bobFirst ? 'Bob must vote with his first key first (Voter screen).' : null, runningWhen: () => jobIs(['double_vote']) })]);

    const forgeryCard = attackCard({ avatar: avatar('carol', 'lg'), title: 'Forged attestations', tries: 'Reusing Carol’s package: (a) relay her attestation with another required signer, so her key does not sign; (b) relay it with its nullifier plus q, the same value modulo q, to get a second nullifier from one credential.' },
      fo ? [status('good', 'Both refused at build'),
        h('ul', { class: 'signlist' }, ['wrong_signer', 'tampered_nullifier'].map((k) => {
          const x = fo.results[k];
          return h('li', {}, h('span', { class: 'ic ' + (x.refused ? 'ok' : 'no') }, icon(x.refused ? 'check' : 'cross')),
            h('div', {}, h('div', { class: 'what', text: (k === 'wrong_signer' ? '(a) Carol’s key does not sign' : '(b) Nullifier plus q') + (x.refused ? ': refused' : ': not refused') }), h('div', { class: 'detail', text: 'Rule: ' + x.rule })));
        })),
        tech('forgery', [h('p', { class: 'small ink2', text: 'cardano-cli conway transaction build runs the ledger’s Plutus evaluator before anything is submitted: pop_attest fails, no transaction is built, and no collateral is spent.' }),
          ...['wrong_signer', 'tampered_nullifier'].map((k) => h('div', {}, h('div', { class: 'small', style: { fontWeight: 600 }, text: k === 'wrong_signer' ? '(a) the evaluator’s message' : '(b) the evaluator’s message' }), h('pre', { class: 'pre', text: fo.results[k].reason }))),
          source({ code: 'pop relay build' }, ' of Carol’s package, its arguments changed, ', { code: 'demo/lib/adversary.py tamper-redeemer' }, ', ', { code: 'cardano-cli conway transaction build' }, '.')])]
        : [actBtn('Try both forgeries', 'forgery', {}, { kind: kindOf('forgery'), disabled: !carol ? 'Carol must generate her proof first (Voter screen).' : null, runningWhen: () => jobIs(['forgery']) })]);

    const smallCard = attackCard({ avatar: avatar('squatter', 'lg'), title: 'Issuer keys of small order', tries: 'A squatter registers the issuer keys (0, 1), the identity, and (0, q − 1), of order 2: under either key anyone could sign credentials and attest any number of nullifiers. A key of prime order, built the same way, is the control.' },
      so ? [status('good', 'Both refused by issuer_registry'),
        h('div', { class: 'table-wrap' }, h('table', { class: 'table' }, h('thead', {}, h('tr', {}, ['Key', 'Rules that fail', 'cardano-cli build'].map((t) => h('th', { text: t })))),
          h('tbody', {}, [['identity', '(0, 1), the identity'], ['order2', '(0, q − 1), order 2'], ['prime', 'control, prime order']].map((k) => {
            const x = so.keys[k[0]] || {};
            const fails = (x.rules || []).filter((r) => /^FAILS/.test(r)).map((r) => r.replace(/^FAILS\s+/, ''));
            return h('tr', {}, h('td', { text: k[1] }), h('td', { text: fails.length ? fails.join(', ') : 'none' }), h('td', {}, x.accepted ? status('info', 'Accepted, not submitted') : status('good', 'Refused')));
          })))),
        tech('small', [h('p', { class: 'small ink2', text: 'The replay runs each refused script context through the deployed issuer_registry (it fails) and through the same script without its small-order line (it succeeds): the small-order rule, and no other, refused them.' }),
          so.replay && so.replay.length ? h('pre', { class: 'pre', text: so.replay.slice(-3).join('\n') }) : null,
          source({ code: 'demo/lib/adversary.py register-entry' }, ', ', { code: 'cardano-cli conway transaction build' }, ', ', { code: 'demo/lib/small_order_replay.py' }, '.')])]
        : [actBtn('Try the small-order Registers', 'small_order', {}, { kind: kindOf('small'), disabled: !stepDone('deploy') ? 'Deploy the scripts first.' : null, runningWhen: () => jobIs(['small_order']) })]);
    return h('div', { class: 'screen' }, head, h('div', { class: 'grid-2 stretch' }, sybilCard, doubleCard, forgeryCard, smallCard));
  }

  // ================================================================== render
  const RENDER = { overview: renderOverview, issuer: renderIssuer, voter: renderVoter, relayer: renderRelayer, governance: renderGovernance, results: renderResults, attacks: renderAttacks };
  function renderScreen(force) {
    const main = $('#main');
    if (!S.state) return;
    const rj = runningJob();
    const sig = S.stateSig + '|' + (rj ? rj.id + ':' + rj.current + ':' + (rj.cancellable ? 1 : 0) + (S.route.screen === 'voter' ? ':' + jobLines().length : '') : '') + '|' + JSON.stringify(S.route);
    if (!force && sig === S.lastRenderSig) return;
    S.lastRenderSig = sig;
    let node;
    try { node = RENDER[S.route.screen](); } catch (e) {
      node = h('div', { class: 'screen' }, card({ title: 'This screen could not be drawn' }, notice('bad', String(e && e.message || e), 'The state from the server did not have the expected shape; the commands drawer has the details of the last action.')));
      console.error(e); // eslint-disable-line no-console
    }
    const active = document.activeElement;
    const fk = active && main.contains(active) ? active.getAttribute('data-k') : null;
    const y = window.scrollY;
    main.replaceChildren(node);
    window.scrollTo(0, y);
    if (fk) {
      const el = main.querySelector('[data-k="' + (window.CSS && CSS.escape ? CSS.escape(fk) : fk) + '"]');
      if (el && !el.disabled) el.focus({ preventScroll: true });
    }
    const anchor = S.route.anchor;
    if (anchor && S.shot) {
      // screenshot mode: a scrolled page captures blank in headless Chrome, so report where the anchor is
      const target = document.getElementById(anchor);
      if (target) document.documentElement.setAttribute('data-anchor-top', String(Math.round(target.getBoundingClientRect().top + window.scrollY)));
    } else if (anchor && S.scrolled !== S.route.screen + '/' + anchor) {
      const target = document.getElementById(anchor);
      if (target) { target.scrollIntoView({ block: 'start' }); window.scrollBy(0, -24); S.scrolled = S.route.screen + '/' + anchor; }
    }
  }

  // ================================================================== the commands drawer
  function setDrawer(open, focus) {
    S.consoleOpen = open;
    if (open) pollLog(false);
    renderConsole();
    if (focus) (open ? $('#drawer-close') : $('#commands-btn')).focus();
  }
  function renderConsole() {
    const box = $('#drawer');
    box.classList.toggle('open', S.consoleOpen);
    box.setAttribute('aria-hidden', S.consoleOpen ? 'false' : 'true');
    $('#commands-btn').setAttribute('aria-expanded', S.consoleOpen ? 'true' : 'false');
    setText($('#commands-count'), String(S.jobs.length));
    setText($('#drawer-count'), plural(S.jobs.length, 'action', 'actions'));
    if (!S.consoleOpen) return;
    const list = $('#console-jobs');
    const sel = S.consoleSel || (S.jobs[0] && S.jobs[0].id);
    const lsig = sel + '|' + S.jobs.map((x) => x.id + ':' + x.status).join(',');
    if (list.getAttribute('data-sig') !== lsig) list.setAttribute('data-sig', lsig); else { drawLog(); return; }
    list.replaceChildren(...(S.jobs.length ? S.jobs.map((x) => h('button', { type: 'button', class: sel === x.id ? 'sel' : '', 'aria-current': sel === x.id ? 'true' : null, onclick: () => { S.consoleSel = x.id; S.log = { id: null, lines: [], data: null, sig: '' }; pollLog(true); renderConsole(); } },
      h('span', { class: 'jic ' + x.status }, x.status === 'running' ? h('span', { class: 'spin', style: { width: '12px', height: '12px' } }) : icon(x.status === 'ok' ? 'check' : x.status === 'failed' || x.status === 'interrupted' ? 'cross' : 'dash')),
      h('span', { class: 'jt', text: x.title }), h('span', { class: 'js', text: (x.status === 'ok' ? 'done' : x.status) + (x.started ? ', ' + new Date(x.started * 1000).toISOString().slice(11, 19) + ' UTC' : '') }))) : [h('p', { class: 'console-empty', style: { padding: '8px' }, text: 'No action yet. Every button runs real commands; they appear here.' })]));
    drawLog();
  }
  function drawLog() {
    const el = $('#console-log');
    const d = S.log.data;
    if (!d) { el.replaceChildren(h('p', { class: 'console-empty', text: S.jobs.length ? 'Pick an action to see its commands and output.' : 'No action yet.' })); S.log.sig = ''; return; }
    const sig = d.id + ':' + S.log.lines.length + ':' + d.status + ':' + (d.steps_detail || []).map((s) => s.outcome).join(',');
    if (sig === S.log.sig) return;
    S.log.sig = sig;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
    const frag = document.createDocumentFragment();
    frag.appendChild(h('div', { class: 'jobhead' }, h('span', { text: d.title }), d.status === 'running' ? status('run', 'Running') : d.status === 'ok' ? status('good', 'Done') : status('bad', cap(d.status))));
    if (d.error) frag.appendChild(h('div', { class: 'joberr', text: d.error }));
    const steps = d.steps_detail || [];
    const line = (l) => h('div', { class: 'ln ' + l.t, text: l.x });
    const header = (s) => {
      const st = h('div', { class: 'stepblock' });
      const oc = s.outcome === 'ok' ? 'oc-ok' : s.outcome === 'refused' ? 'oc-refused' : s.outcome === 'running' ? '' : 'oc-failed';
      const ocText = s.outcome === 'ok' ? '  ✓' : s.outcome === 'refused' ? '  refused, as expected' : s.outcome === 'tolerated' ? '  failed (tolerated, see below)' : s.outcome === 'running' ? '' : '  ✗ ' + s.outcome;
      st.appendChild(h('div', { class: 'cmd' }, h('span', { class: 'label', text: '# ' + s.label }), h('span', { class: oc, text: ocText }), h('button', { class: 'console-copy', type: 'button', onclick: () => copyText(s.cmd) }, 'Copy')));
      st.appendChild(h('div', { class: 'cmd' }, h('span', { class: 'prompt', text: '$ ' }), s.cmd));
      return st;
    };
    if (S.log.lines.some((l) => l.t === 'step')) {
      // chronological: each command where it ran, narration in between
      let cur = null;
      for (const l of S.log.lines) {
        if (l.t === 'step') { cur = steps[l.s] ? header(steps[l.s]) : null; if (cur) frag.appendChild(cur); continue; }
        const target = cur && l.t !== 'note' ? cur : frag;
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
      if (Date.now() - S.jobsAt > (rj ? 4000 : 9000) || (wasRunning && !rj) || !S.jobsAt) {
        S.jobs = (await getJSON('/api/jobs')).jobs || [];
        S.jobsAt = Date.now();
      }
      renderSide();
      renderScreen(false);
      renderConsole();
      notifyFinished(st.last_job);
    } catch (e) {
      S.offline = true;
      renderSide();
    }
    S.polls += 1;
    if (S.shot && S.state && S.polls >= 3) { // screenshot mode: go idle, then say the page is ready
      clearInterval(S.ticker);
      tickLive();
      const done = () => document.documentElement.setAttribute('data-ready', '1');
      if (document.fonts && document.fonts.ready) document.fonts.ready.then(done); else done();
      return;
    }
    if (!S.timer) S.timer = setTimeout(loop, S.shot ? 300 : runningJob() ? 800 : 2000);
  }
  function notifyFinished(last) {
    if (!last || last.status === 'running' || S.notified.has(last.id) || !S.mine.has(last.id)) return;
    S.notified.add(last.id);
    if (last.status === 'failed') {
      toast(last.title + ' failed', last.error || 'The commands drawer has the full output.', [{ label: 'Show the output', fn: () => { S.consoleSel = last.id; pollLog(true).then(() => setDrawer(true, true)); } }]);
    } else if (last.status === 'ok' && last.message) {
      toast(last.title, last.message, null, 'ok');
    }
  }

  // ================================================================== start
  function start() {
    if (S.shot) document.documentElement.classList.add('shot');
    initTheme();
    $('#commands-btn').addEventListener('click', () => setDrawer(!S.consoleOpen, false));
    $('#drawer-close').addEventListener('click', () => setDrawer(false, true));
    document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape' && S.consoleOpen) setDrawer(false, true); });
    window.addEventListener('hashchange', parseRoute);
    parseRoute();
    renderSide();
    renderConsole();
    S.ticker = setInterval(tickLive, 1000);
    loop();
  }
  start();
})();
