'use strict';
/* Advisor page, part 3: the live review view (phases, exchanges, the learned board) and the
 * phase renderer that History reuses to replay a saved review.
 * Everything here comes from the service: titles, why and takeaways are its own templates, but
 * request/reply carry repeater text and `remote` carries names from the mesh, Mesh Lens or
 * CoreScope. All of it is bounded and goes in through h() as text; remote text is always its
 * own span, never part of a title (C9/C11). */

const PHASE_INFO = {
  login: ['Log in', 'role, firmware, clock'],
  identify: ['Identify', 'owner info, telemetry'],
  neighbours: ['Neighbours', 'its table, plus context'],
  settings: ['Settings', 'admin only'],
  counters: ['Watch the counters', 'samples across the window'],
  history: ['Outside history', 'CoreScope only, 7 days'],
  cleanup: ['Remove Advisor’s access and confirm', 'remove, check, disconnect'],
};
const PHASE_IDS = Object.keys(PHASE_INFO);
const PH_STATES = ['todo', 'running', 'done', 'skipped'];
const EV_STATES = ['sent', 'answered', 'no_answer', 'retrying', 'skipped', 'failed', 'note'];
const TOPIC_LABEL = { radio: 'Radio', traffic: 'Traffic', links: 'Links', settings: 'Settings', path_ids: 'Path IDs', power_clock: 'Power & clock' };
const TOPIC_IDS = Object.keys(TOPIC_LABEL);
const SOURCE_IDS = ['repeater', 'meshlens', 'corescope', 'advisor'];
const SOURCE_LABEL = { repeater: 'Repeater', meshlens: 'Mesh Lens', corescope: 'CoreScope', advisor: 'Advisor' };
const MESH_BUDGET = 45;
/* A CoreScope instance is shown only as a plain A-label host name (C1, C8). */
const A_LABEL = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const instanceOf = (v) => (typeof v === 'string' && A_LABEL.test(v) ? v : '');
const SOURCE_STATE_WORDS = {
  not_installed: 'not installed', stale: 'data is old', invalid: 'setting not valid',
  unreachable: 'didn’t answer', not_found: 'doesn’t know this repeater',
};

// ---------------------------------------------------------------- cleaning (all defensive)
const intOrNull = (v, max) => (Number.isInteger(v) && v >= 0 && v <= max ? v : null);
function cleanEvents(list) {
  const out = [];
  for (const e of (Array.isArray(list) ? list : []).slice(-400)) {
    if (!isObj(e) || !Number.isInteger(e.seq) || !PHASE_INFO[e.phase]) continue;
    out.push({
      seq: e.seq, t: toEpoch(e.t), phase: e.phase,
      source: SOURCE_IDS.includes(e.source) ? e.source : 'advisor',
      state: EV_STATES.includes(e.state) ? e.state : 'note',
      title: str(e.title, 80) || 'Step',
      why: str(e.why, 120),
      request: meshText(e.request, 200),
      reply: meshText(e.reply, 160),
      ms: intOrNull(e.ms, 3600000),
      takeaway: str(e.takeaway, 160),
      instance: instanceOf(e.instance),
      remote: meshText(e.remote, 160),
    });
  }
  return out.sort((a, b) => a.seq - b.seq);
}
/* Phases as the service reports them; if it didn't, worked out from the events. */
function cleanPhases(obj, events, live) {
  const out = {}, has = isObj(obj);
  const last = events.length ? events[events.length - 1].phase : null;
  for (const id of PHASE_IDS) {
    const p = has && isObj(obj[id]) ? obj[id] : {};
    let state = PH_STATES.includes(p.state) ? p.state : null;
    if (!state) {
      const mine = events.some((e) => e.phase === id);
      state = live && id === last ? 'running' : mine ? 'done' : 'todo';
    }
    out[id] = { state, result: str(p.result, 120), reason: str(p.reason, 160) };
  }
  return out;
}
function cleanLearned(obj) {
  const out = {};
  for (const t of TOPIC_IDS) {
    const list = isObj(obj) && Array.isArray(obj[t]) ? obj[t] : [];
    out[t] = list.filter(isObj).slice(0, 12).map((i) => ({
      text: str(i.text, 160),
      sources: cleanSources(i.sources),
      provisional: i.provisional === true,
      remote: meshText(i.remote, 160),
    })).filter((i) => i.text);
  }
  return out;
}
const cleanSources = (v) => [...new Set((Array.isArray(v) ? v : []).filter((s) => SOURCE_IDS.includes(s)))];
/* review.sources / report sources: {meshlens: SourceStatus, corescope: SourceStatus}. */
function cleanSourceStatus(obj) {
  const out = {};
  for (const s of ['meshlens', 'corescope']) {
    const v = isObj(obj) && isObj(obj[s]) ? obj[s] : null;
    if (v) out[s] = { state: str(v.state, 20), detail: str(v.detail, 80), updated_at: toEpoch(v.updated_at), instance: instanceOf(v.instance) };
  }
  return out;
}
/* The CoreScope host for chips: from the source status, else from any CoreScope event. */
const corescopeHost = (sources, events) => (sources.corescope && sources.corescope.instance)
  || ((events || []).find((e) => e.source === 'corescope' && e.instance) || {}).instance || '';

// ---------------------------------------------------------------- small pieces
/* A source chip. CoreScope always carries its instance (C8). */
function sourceChip(src, instance, extra) {
  const label = SOURCE_LABEL[src] || 'Advisor';
  const text = label + (src === 'corescope' && instance ? ' · ' + instance : '') + (extra ? ' · ' + extra : '');
  return h('span', { class: 'src src-' + (SOURCE_IDS.includes(src) ? src : 'advisor'), title: 'Source: ' + text, text });
}
const remoteSpan = (text, cls) => (text ? h('span', { class: 'remote ' + (cls || ''), title: 'As reported by the mesh or an outside source' }, '“', h('span', { text }), '”') : null);
function fmtMs(ms) {
  if (ms == null) return '';
  return ms < 10000 ? (ms / 1000).toFixed(1) + ' s' : Math.round(ms / 1000) + ' s';
}
const mmss = (s) => Math.floor(s / 60) + ':' + String(Math.floor(s % 60)).padStart(2, '0');
const shortKey = (pk) => (hex64(pk) ? pk.slice(0, 6) + '…' + pk.slice(-4) : '');

const EV_ICON = {
  answered: ['✓', 'ok', 'Done'], sent: ['●', 'wait', 'Waiting'], retrying: ['↻', 'wait', 'Retrying'],
  no_answer: ['!', 'warn', 'No answer'], failed: ['✕', 'bad', 'Failed'], skipped: ['–', 'skip', 'Skipped'], note: ['•', 'skip', 'Note'],
};
const PH_ICON = { done: ['✓', 'ok', 'Done'], running: ['●', 'wait', 'In progress'], todo: ['○', 'todo', 'Not started'], skipped: ['–', 'skip', 'Skipped'] };
const icon = ([glyph, cls, label]) => [h('span', { class: 'st-icon st-' + cls, 'aria-hidden': 'true', text: glyph }), h('span', { class: 'sr-only', text: label + ': ' })];

/* The right-hand time: "0.7 s" once answered, "waiting 3 s…" (ticking) while live. */
function evTime(e, live) {
  if (e.state === 'sent') {
    if (live && e.t) return h('span', { class: 'ev-t live', 'data-since': String(e.t), text: waitingText(e.t) });
    return h('span', { class: 'ev-t', text: 'no reply recorded' });
  }
  /* A finished attempt that is being retried: the retry is its own row below. */
  if (e.state === 'retrying') return h('span', { class: 'ev-t warn', text: 'retrying' + (e.ms != null ? ' · ' + fmtMs(e.ms) : '') });
  if (e.state === 'no_answer') return h('span', { class: 'ev-t warn', text: 'no answer' + (e.ms != null ? ' · ' + fmtMs(e.ms) : '') });
  if (e.state === 'failed') return h('span', { class: 'ev-t bad', text: 'failed' + (e.ms != null ? ' · ' + fmtMs(e.ms) : '') });
  if (e.state === 'skipped') return h('span', { class: 'ev-t', text: 'skipped' });
  return e.ms != null ? h('span', { class: 'ev-t', text: fmtMs(e.ms) }) : null;
}
const waitingText = (t) => 'waiting ' + Math.max(0, Math.round(repeaterNow() - t)) + ' s…';

function eventRow(e, live, csHost) {
  const code = e.request || e.reply
    ? h('code', { class: 'ev-code' }, e.request ? h('span', { text: e.request }) : null,
      e.request && e.reply ? h('span', { class: 'arrow', text: ' → ' }) : null, e.reply ? h('span', { class: 'ev-reply', text: e.reply }) : null)
    : null;
  /* "Not needed" is a neutral skip (the call budget was already met), not a failure. */
  const neutral = e.state === 'skipped' && /^not needed\b/i.test(e.reply);
  return h('li', { class: 'ev ev-' + e.state + (neutral ? ' ev-neutral' : '') },
    icon(EV_ICON[e.state] || EV_ICON.note),
    h('div', { class: 'ev-main' },
      h('p', { class: 'ev-title' }, h('span', { text: e.title }), remoteSpan(e.remote),
        e.source !== 'repeater' ? sourceChip(e.source, e.instance || (e.source === 'corescope' ? csHost : '')) : null),
      e.why ? h('p', { class: 'ev-why', text: e.why }) : null,
      code,
      e.takeaway ? h('p', { class: 'ev-take', text: e.takeaway }) : null),
    evTime(e, live));
}

/* One phase. Done phases fold to their result (a <details> the reader can open); the running
 * one is open; todo and skipped are a single line. `open` overrides the default. */
function phaseBlock(id, n, ph, events, live, csHost, open, onToggle) {
  const [label, what] = PHASE_INFO[id];
  const head = (tag) => h(tag, { class: 'ph-head' },
    h('span', { class: 'ph-name' }, icon(PH_ICON[ph.state]), h('span', { text: n + '. ' + label })),
    h('span', { class: 'ph-side' + (ph.state === 'skipped' || ph.state === 'todo' ? ' muted' : '') }, phaseSide(ph, events, what, live)));
  if (ph.state === 'todo' || ph.state === 'skipped' || !events.length) {
    return h('div', { class: 'phase ph-' + ph.state }, head('div'));
  }
  const d = h('details', { class: 'phase ph-' + ph.state, open: open },
    head('summary'),
    h('ol', { class: 'evs' }, events.map((e) => eventRow(e, live, csHost))));
  if (onToggle) d.addEventListener('toggle', () => onToggle(d.open));
  return d;
}
function phaseSide(ph, events, what, live) {
  if (ph.state === 'skipped') return ph.reason || 'Skipped';
  if (ph.state === 'todo') return live ? what : 'Not run';
  const n = events.filter((e) => e.state !== 'note').length;
  if (ph.result) return ph.result;
  if (ph.state === 'running') return n ? plural(n, 'step', 'steps') + ' so far' : 'starting';
  return plural(n, 'step', 'steps');
}

/* All seven phases, in order. Used once (History) or per phase with paint (live). */
function phaseList(evs, phases, live, csHost) {
  return h('ol', { class: 'phases' }, PHASE_IDS.map((id, i) => {
    const mine = evs.filter((e) => e.phase === id);
    return h('li', {}, phaseBlock(id, i + 1, phases[id], mine, live, csHost, phases[id].state === 'running'));
  }));
}

/* The learned board: one card per topic, sources as chips, provisional items marked. */
function topicCard(t, items, csHost) {
  const srcs = [...new Set(items.flatMap((i) => i.sources))];
  const prov = items.some((i) => i.provisional);
  return h('section', { class: 'topic' + (items.length ? '' : ' empty'), 'aria-label': TOPIC_LABEL[t] },
    h('div', { class: 'topic-head' }, h('h4', { class: 'topic-title', text: TOPIC_LABEL[t] }),
      srcs.map((s) => sourceChip(s, csHost)), !items.length ? h('span', { class: 'muted small', text: 'Nothing yet' }) : null,
      prov ? h('span', { class: 'prov', title: 'May change before the review ends', text: 'provisional' }) : null),
    items.length ? h('ul', { class: 'learned' }, items.map((i) => h('li', {}, h('span', { text: i.text }), remoteSpan(i.remote)))) : null);
}

// ---------------------------------------------------------------- the live view (Review tab)
/* LV keeps what must survive a poll: which phases the reader opened or closed, and what the
 * screen reader was last told. Reset for each review. */
const LV = { id: '', open: {}, said: 0, saidAt: 0, phase: '', els: null };

function liveSources(r) {
  const s = cleanSourceStatus(r.sources);
  const out = [['repeater', '', '']];
  for (const k of ['meshlens', 'corescope']) {
    if (!s[k] || !s[k].state || s[k].state === 'off') continue;
    out.push([k, k === 'corescope' ? s[k].instance : '', SOURCE_STATE_WORDS[s[k].state] || '']);
  }
  return out;
}

/* Build the live panel once per review; the parts are painted separately on every poll. */
function liveShell(r, name, onCancel) {
  const els = {
    head: h('div', { class: 'live-head' }),
    bar: h('progress', { max: 100, value: 0, 'aria-label': 'Review progress' }),
    pct: h('span', { class: 'prog-pct' }),
    phases: h('ol', { class: 'phases' }),
    phaseEls: {},
    board: h('div', { class: 'board' }),
    eta: h('p', { class: 'hint' }),
    say: h('p', { class: 'sr-only', 'aria-live': 'polite', 'aria-atomic': 'true' }),
  };
  for (const id of PHASE_IDS) { els.phaseEls[id] = h('li', {}); els.phases.append(els.phaseEls[id]); }
  LV.els = els;
  return h('section', { class: 'panel prog live', 'aria-labelledby': 'h-prog' },
    h('h2', { class: 'display panel-title', id: 'h-prog', tabindex: '-1' }, 'Reviewing ', h('span', { class: 'plain', text: name })),
    els.head,
    h('div', { class: 'prog-row' }, els.bar, els.pct),
    h('div', { class: 'live-grid' },
      h('section', { class: 'live-col', 'aria-labelledby': 'h-doing' },
        h('h3', { class: 'col-title', id: 'h-doing', text: 'What Advisor is doing' }), els.phases),
      h('section', { class: 'live-col', 'aria-labelledby': 'h-learned' },
        h('h3', { class: 'col-title', id: 'h-learned', text: 'What it has learned so far' }), els.board)),
    h('div', { class: 'actions' }, onCancel), els.eta,
    h('p', { class: 'hint', text: 'You can leave this page; the review carries on and the report waits here.' }),
    els.say);
}

function drawLive(r) {
  const els = LV.els;
  if (!els) return;
  if (LV.id !== r.review_id) { LV.id = r.review_id; LV.open = {}; LV.said = 0; LV.saidAt = 0; LV.phase = ''; }
  const evs = cleanEvents(r.events);
  const phases = cleanPhases(r.phases, evs, true);
  const srcs = cleanSourceStatus(r.sources);
  const cs = corescopeHost(srcs, evs);
  const role = ROLE_NAMES.includes(r.role) ? r.role : '';
  const sent = intOrNull(r.mesh_requests, 999);
  const win = intOrNull(r.window_s, 86400);
  const started = toEpoch(r.started_at);

  // Header: key, role, mesh budget, window timer, sources.
  paint(els.head, [r.pubkey, role, sent, win, started, liveSources(r), r.state], () => [
    h('code', { class: 'key key-short', title: hex64(r.pubkey) || null, text: shortKey(r.pubkey) || 'unknown key' }),
    role ? h('span', { class: 'chip-n', text: ROLE_LABEL[role] }) : null,
    sent != null ? h('span', { class: 'chip-n' + (sent >= MESH_BUDGET ? ' warn' : ''), text: sent + ' of ' + MESH_BUDGET + ' mesh messages' }) : null,
    win && started ? h('span', { class: 'chip-n', 'data-window-start': String(started), 'data-window-len': String(win), text: windowText(started, win) }) : null,
    h('span', { class: 'src-list', 'aria-label': 'Sources' }, liveSources(r).map(([s, inst, extra]) => sourceChip(s, inst, extra))),
  ]);
  const p = typeof r.progress === 'number' && isFinite(r.progress) ? Math.max(0, Math.min(1, r.progress)) : 0;
  els.bar.value = Math.round(p * 100);
  els.pct.textContent = Math.round(p * 100) + ' %';
  const eta = typeof r.eta_s === 'number' && isFinite(r.eta_s) && r.eta_s > 0 ? 'About ' + (r.eta_s < 90 ? Math.round(r.eta_s) + ' s' : Math.round(r.eta_s / 60) + ' min') + ' left' : '';
  els.eta.textContent = [r.state === 'preparing' ? 'Getting ready' : '', eta, started ? 'started ' + clockTime(started) : ''].filter(Boolean).join(' · ');

  // Phases: each painted on its own, so opening one isn't undone by the next poll.
  PHASE_IDS.forEach((id, i) => {
    const mine = evs.filter((e) => e.phase === id), ph = phases[id];
    const open = id in LV.open ? LV.open[id] : ph.state === 'running';
    const slot = els.phaseEls[id], focused = slot.contains(document.activeElement), before = slot._sig;
    paint(slot, [ph, mine, cs], () => phaseBlock(id, i + 1, ph, mine, true, cs, open, (o) => { LV.open[id] = o; }));
    if (focused && slot._sig !== before) { const f = slot.querySelector('summary'); if (f) f.focus({ preventScroll: true }); }
  });

  // Board.
  const learned = cleanLearned(r.learned);
  paint(els.board, [learned, cs], () => TOPIC_IDS.map((t) => topicCard(t, learned[t], cs)));

  announce(evs, phases);
}
function windowText(started, win) {
  const el = Math.max(0, repeaterNow() - started);
  return el >= win ? 'window ' + mmss(win) + ' done' : 'window ' + mmss(el) + ' / ' + mmss(win);
}

/* Screen readers hear the phase changes and, at most every 8 s, the latest finished step. */
function announce(evs, phases) {
  const els = LV.els;
  const running = PHASE_IDS.find((id) => phases[id].state === 'running') || '';
  if (running && running !== LV.phase) {
    LV.phase = running;
    els.say.textContent = 'Now: ' + PHASE_INFO[running][0] + '.';
    LV.saidAt = Date.now();
    return;
  }
  const done = evs.filter((e) => e.state !== 'sent');
  const last = done[done.length - 1];
  if (!last || last.seq <= LV.said || Date.now() - LV.saidAt < 8000) return;
  LV.said = last.seq; LV.saidAt = Date.now();
  els.say.textContent = last.title + (last.takeaway ? '. ' + last.takeaway : '') + '.';
}

/* Every second: the "waiting N s…" counters and the window timer. Text only, no motion. */
setInterval(() => {
  for (const el of document.querySelectorAll('[data-since]')) {
    const t = Number(el.dataset.since);
    if (isFinite(t)) el.textContent = waitingText(t);
  }
  for (const el of document.querySelectorAll('[data-window-start]')) {
    const s = Number(el.dataset.windowStart), w = Number(el.dataset.windowLen);
    if (isFinite(s) && isFinite(w)) el.textContent = windowText(s, w);
  }
}, 1000);

// ---------------------------------------------------------------- replay (History and the finished report)
/* `report.events` is the stored event log: {events, phases, learned}, or a bare list. */
function replayOf(v) {
  if (Array.isArray(v)) return { events: v, phases: null };
  if (isObj(v) && Array.isArray(v.events)) return { events: v.events, phases: v.phases };
  return null;
}
function replaySection(log, csHost) {
  const lg = replayOf(log);
  if (!lg) return null;
  const evs = cleanEvents(lg.events);
  if (!evs.length) return null;
  const phases = cleanPhases(lg.phases, evs, false);
  const cs = csHost || corescopeHost({}, evs);
  const ran = PHASE_IDS.filter((id) => phases[id].state === 'done').length;
  return h('details', { class: 'replay' },
    h('summary', {}, h('span', { text: 'How this review ran' }),
      h('span', { class: 'hint inline', text: ' · ' + plural(ran, 'phase', 'phases') + ', ' + plural(evs.filter((e) => e.state !== 'note').length, 'step', 'steps') })),
    h('div', { class: 'replay-body' }, phaseList(evs, phases, false, cs)));
}
