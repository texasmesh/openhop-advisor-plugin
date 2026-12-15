'use strict';
/* Starter page, part 2: state, cards and polling. Uses the helpers in api.js.
 * Four cards (then the About sections): Service (what runtime.json says), Try it (a _cmd round trip), Settings (config.json)
 * and Repeater (openHop's own API, to show a plugin page can call it too). */

const POLL_MS = 2000, FAST_MS = 500, STATS_MS = 10000, STALE_S = 20, CMD_WAIT_MS = 15000;

let rt = null, rtState = 'loading', rtError = '';   // runtime.json; state: loading | ok | empty | error
// Is the service alive? Judge by the BROWSER's clock: when did updated_at last change? Comparing
// updated_at with Date.now() would misfire whenever the repeater's clock is off.
let beatValue = null, beatSeenAt = 0, beatChanged = false;
let stats = null, statsError = '', statsAt = 0;       // GET /api/stats
let pinging = false, pingResult = null;               // {ok, text}
let cfgLoaded = false, cfgError = '', dirty = false;
const els = {};

const repeaterNow = () => (rt && typeof rt.updated_at === 'number' && beatSeenAt ? Math.round(rt.updated_at * 1000 + (Date.now() - beatSeenAt)) : Date.now());

/* One answer to "is the service up?": checking until the heartbeat has changed at least once
 * since this page opened (a stale file from a dead service never changes), then running. */
function serviceStatus() {
  if (rtState === 'loading') return { level: 'load', pill: 'Loading' };
  if (rtState === 'error') return { level: 'bad', pill: 'Offline', title: "Can't reach the repeater", msg: 'Check your connection and that you are signed in to openHop.', detail: rtError };
  if (rtState === 'empty') return { level: 'bad', pill: 'Offline', title: "The service isn't running", msg: "It hasn't reported anything yet. Enable this plugin on openHop's Plugins page, or restart it." };
  if (Date.now() - beatSeenAt > STALE_S * 1000) return { level: 'bad', pill: 'Offline', title: "The service isn't running", msg: "It hasn't reported in over " + STALE_S + ' seconds.' };
  if (!beatChanged) return { level: 'load', pill: 'Checking', title: 'Checking service…', msg: 'This takes a few seconds.' };
  return { level: 'ok', pill: 'Running' };
}
const running = () => serviceStatus().level === 'ok';

// ---------------------------------------------------------------- small view helpers
const panel = (title, lead, ...kids) => h('section', { class: 'panel', 'aria-labelledby': 'h-' + title.replace(/\W+/g, '') },
  h('h2', { class: 'display panel-title', id: 'h-' + title.replace(/\W+/g, ''), text: title }), lead && h('p', { class: 'panel-lead', text: lead }), kids);
const facts = (rows) => h('dl', { class: 'facts' }, rows.map(([k, v]) => [h('dt', { text: k }), h('dd', { text: v })]));
const note = (cls, title, msg, list) => h('div', { class: 'note ' + cls, role: cls === 'bad' ? 'alert' : null },
  title && h('strong', { text: title }), msg && h('p', { class: 'small', text: msg }),
  list && list.length && h('ul', null, list.map((t) => h('li', { text: t }))));
const rebuild = (el, ...kids) => el.replaceChildren(...kids.flat().filter(Boolean));
function uptime(s) {
  if (typeof s !== 'number' || !isFinite(s) || s < 0) return '';
  const d = Math.floor(s / 86400), hr = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  return d ? d + ' d ' + hr + ' h' : hr ? hr + ' h ' + m + ' min' : m + ' min';
}

// ---------------------------------------------------------------- Service card
function drawService() {
  const s = serviceStatus(), m = rt && isObj(rt.manager) ? rt.manager : {};
  const problems = rt && Array.isArray(rt.problems) ? rt.problems.map((p) => str(p)).filter(Boolean) : [];
  const body = [];
  if (s.level === 'bad' || s.level === 'load' && s.title) body.push(note(s.level === 'bad' ? 'bad' : '', s.title, s.msg, s.detail ? [s.detail] : null));
  if (s.level === 'ok') {
    body.push(facts([
      ['Greeting', str(rt.greeting, 80) || 'not reported'],
      ['Pings', typeof rt.pings === 'number' ? String(rt.pings) : '0'],
      ['Plugin manager', m.reachable === false ? 'unreachable' : str(m.state) || 'unknown'],
      ['Version', str(rt.version, 20) || 'unknown'],
    ]));
    if (m.reachable === false) body.push(note('warn', "Can't reach openHop's plugin manager", str(m.error, 300) || null));
    if (problems.length) body.push(note('warn', 'Problems reported by the service', null, problems));
  }
  rebuild(els.service, body.length ? body : h('p', { class: 'muted', text: 'Loading…' }));
}

// ---------------------------------------------------------------- Try it card: one _cmd round trip
/* sendCmd saves the command; the service runs it and writes the answer to
 * runtime.mailbox.results[id]. Poll for it, and give up politely after CMD_WAIT_MS. */
async function ping() {
  if (pinging || !running()) return;
  pinging = true; pingResult = null; drawTry();
  try {
    const id = await sendCmd('ping');
    const until = Date.now() + CMD_WAIT_MS;
    let r;
    while (!(r = rt && rt.mailbox && isObj(rt.mailbox.results) && rt.mailbox.results[id]) && Date.now() < until) { await sleep(FAST_MS); await refreshRuntime(); }
    if (!r) pingResult = { ok: false, text: "The service didn't answer in " + CMD_WAIT_MS / 1000 + ' seconds. Check that it is running, then try again.' };
    else if (r.ok) pingResult = { ok: true, text: 'Pong. The service says "' + str(r.result && r.result.greeting, 80) + '" (ping ' + str(r.result && r.result.pings) + ').' };
    else pingResult = { ok: false, text: 'The service refused the ping: ' + (str(r.error) || 'unknown error') };
  } catch (e) {
    pingResult = { ok: false, text: e.message };
  }
  pinging = false; drawTry();
}
function drawTry() {
  els.ping.disabled = pinging || !running();
  els.ping.textContent = pinging ? 'Pinging…' : 'Ping the service';
  els.pingHint.textContent = running() || pinging ? '' : 'Available once the service is running.';
  els.pingOut.className = 'result' + (pingResult && pingResult.ok ? ' ok' : pingResult ? ' bad' : '');
  els.pingOut.textContent = pingResult ? pingResult.text : '';
}

// ---------------------------------------------------------------- Settings card: config.json
/* Fill the form from the saved config, unless the user has already started typing. */
async function loadSettings() {
  try {
    const c = await fetchConfig(false);
    cfgLoaded = true; cfgError = '';
    if (!dirty) { els.greeting.value = str(c.greeting, 80); els.every.value = String(c.status_every_s ?? ''); }
  } catch (e) { cfgError = e.message; }
  drawSettingsError();
}
const drawSettingsError = () => { els.cfgErr.textContent = cfgError ? "Couldn't load the current settings: " + cfgError : ''; };
function fieldError(input, errEl, msg) {
  errEl.textContent = msg;
  if (msg) input.setAttribute('aria-invalid', 'true'); else input.removeAttribute('aria-invalid');
  return !msg;
}
async function saveSettings(ev) {
  ev.preventDefault();
  const greeting = els.greeting.value.trim(), n = Number(els.every.value);
  const okG = fieldError(els.greeting, els.gErr, greeting.length >= 1 && greeting.length <= 80 ? '' : 'Enter a greeting of 1 to 80 characters.');
  const okE = fieldError(els.every, els.eErr, els.every.value.trim() !== '' && Number.isInteger(n) && n >= 10 && n <= 3600 ? '' : 'Enter a whole number from 10 to 3600.');
  if (!okG || !okE) return;
  els.save.disabled = true; els.saveOut.className = 'result'; els.saveOut.textContent = 'Saving…';
  try {
    // Re-read first and change only our two keys: other settings and an unprocessed _cmd must survive.
    const c = await fetchConfig(true);
    c.greeting = greeting; c.status_every_s = n;
    await postConfig(c);
    dirty = false; els.saveOut.className = 'result ok'; els.saveOut.textContent = 'Saved. The service picks the new settings up on its own.';
  } catch (e) { els.saveOut.className = 'result bad'; els.saveOut.textContent = 'Not saved: ' + e.message; }
  els.save.disabled = false;
}

// ---------------------------------------------------------------- Repeater card: openHop's own API
/* Plugin pages are same-origin and signed in, so they can call openHop's API directly. The shape
 * of /api/stats varies between openHop versions, so show only the fields that are present. */
// Field names as openHop 1.1.5 returns them (repeater/engine.py get_stats and
// repeater/web/api_endpoints.py stats).
const num = (v) => (typeof v === 'number' ? v.toLocaleString() : '');
const STAT_FIELDS = [['Site name', 'site_name', str], ['Version', 'version', str], ['Uptime', 'uptime_seconds', uptime],
  ['Packets received', 'rx_count', num], ['Packets forwarded', 'forwarded_count', num]];
async function refreshStats() {
  statsAt = Date.now();
  try { const r = await api('GET', '/api/stats'); stats = isObj(r.stats) ? r.stats : isObj(r.data) ? r.data : r; statsError = ''; }
  catch (e) { statsError = e.message; }
}
function drawStats() {
  const rows = stats ? STAT_FIELDS.map(([label, key, fmt]) => [label, fmt(stats[key])]).filter(([, v]) => v) : [];
  rebuild(els.stats, statsError ? note('warn', "Couldn't read openHop's stats", statsError)
    : !stats ? h('p', { class: 'muted', text: 'Loading…' })
    : rows.length ? facts(rows) : h('p', { class: 'muted', text: 'openHop returned none of the fields this page shows.' }));
}

// ---------------------------------------------------------------- render and polling
let lastSig = '';
function render() {
  const s = serviceStatus();
  els.pill.textContent = s.pill; els.pill.className = 'pill ' + s.level;
  drawService(); drawTry(); drawStats();
}
async function refreshRuntime() {
  try {
    rt = await fetchRuntime(); rtState = Object.keys(rt).length ? 'ok' : 'empty'; rtError = '';
    if (rt.updated_at !== beatValue) { if (beatValue !== null) beatChanged = true; beatValue = rt.updated_at; beatSeenAt = Date.now(); }
  } catch (e) { rtState = 'error'; rtError = e.message; if (!rt) rt = {}; }
}
async function poll() {
  await refreshRuntime();
  if (Date.now() - statsAt > STATS_MS) await refreshStats();
  if (!cfgLoaded) await loadSettings();   // settings stay editable while the service is down
  // Redraw only when something visible changed. The service rewrites runtime.json every few
  // seconds with a new updated_at (its heartbeat); that alone must not rebuild the page.
  // Liveness still counts, through serviceStatus().level.
  const { updated_at: _beat, ...shown } = rt || {};
  const sig = JSON.stringify([shown, serviceStatus().level, rtState, rtError, stats, statsError, pinging]);
  if (sig !== lastSig) { lastSig = sig; render(); }
  setTimeout(poll, document.hidden ? 8000 : POLL_MS);
}

function boot() {
  els.pill = $('#pill');
  cmdCtx.now = repeaterNow;
  cmdCtx.isProcessed = (id) => !!(rt && isObj(rt.mailbox) && (isObj(rt.mailbox.results) && isObj(rt.mailbox.results[id]) || Array.isArray(rt.mailbox.processed) && rt.mailbox.processed.includes(id)));
  cmdCtx.refresh = refreshRuntime;
  els.service = h('div'); els.stats = h('div'); els.about = h('div', { class: 'about-root', id: 'about' });
  els.ping = h('button', { type: 'button', class: 'primary', on: { click: ping } });
  els.pingHint = h('p', { class: 'hint' }); els.pingOut = h('p', { role: 'status' });
  const mark = () => { dirty = true; };
  els.greeting = h('input', { type: 'text', id: 'f-greeting', maxlength: 80, autocomplete: 'off', 'aria-describedby': 'f-greeting-err', on: { input: mark } });
  els.every = h('input', { type: 'number', id: 'f-every', min: 10, max: 3600, step: 1, inputmode: 'numeric', 'aria-describedby': 'f-every-hint f-every-err', on: { input: mark } });
  els.gErr = h('p', { class: 'err', id: 'f-greeting-err' }); els.eErr = h('p', { class: 'err', id: 'f-every-err' });
  els.cfgErr = h('p', { class: 'err', role: 'alert' });
  els.save = h('button', { type: 'submit', class: 'primary', text: 'Save settings' });
  els.saveOut = h('p', { role: 'status' });
  const form = h('form', { novalidate: true, on: { submit: saveSettings } }, els.cfgErr,
    h('div', { class: 'field' }, h('label', { for: 'f-greeting', text: 'Greeting' }), els.greeting, els.gErr, h('p', { class: 'hint', text: '1 to 80 characters. The service includes it in every ping answer.' })),
    h('div', { class: 'field' }, h('label', { for: 'f-every', text: 'Status interval (seconds)' }), els.every, els.eErr, h('p', { class: 'hint', id: 'f-every-hint', text: 'How often the service asks the plugin manager for its state. 10 to 3600.' })),
    h('div', { class: 'actions' }, els.save), els.saveOut);
  $('#view').append(
    panel('Service', 'What the running service reports.', els.service),
    panel('Try it', 'Send the service a command and wait for its answer.', h('div', { class: 'actions' }, els.ping), els.pingHint, els.pingOut),
    panel('Settings', 'Saved to the plugin’s config; unrelated settings are left alone.', form),
    panel('Repeater', 'Read from openHop’s own API (GET /api/stats).', els.stats),
    els.about);
  renderAbout(els.about);
  render();
  poll();
}
boot();
