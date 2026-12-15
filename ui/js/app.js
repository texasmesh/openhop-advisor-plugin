'use strict';
/* Advisor page, part 9: tabs, the sign-in and ledger banners, polling and boot.
 * Load order (index.html): api.js, ui.js, about.js, live.js, report.js, companion.js, context.js,
 * review.js, history.js, app.js. */

const POLL_MS = 2000, IDENT_MS = 60000;
const els = {};
const TABS = ['review', 'history', 'settings', 'about'];

// ---------------------------------------------------------------- tabs (WAI-ARIA tabs pattern)
function showTab(id, focus) {
  if (id === 'companion') id = 'settings';   // the tab's name before 0.0.2
  if (!TABS.includes(id)) id = 'review';
  S.tab = id;
  for (const t of TABS) {
    const tab = $('#tab-' + t), pane = $('#pane-' + t), on = t === id;
    tab.setAttribute('aria-selected', String(on));
    tab.tabIndex = on ? 0 : -1;
    pane.hidden = !on;
  }
  if (focus) $('#tab-' + id).focus();
  if (location.hash !== '#' + id) history.replaceState(null, '', '#' + id);
  if (id === 'about') renderAbout(els.about);
  if (id === 'settings') loadIdentities().then(render);
  render();
}
function initTabs() {
  for (const t of TABS) $('#tab-' + t).addEventListener('click', () => showTab(t));
  $('#tabs').addEventListener('keydown', (ev) => {
    const i = TABS.indexOf(S.tab);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: TABS.length - 1 }[ev.key];
    if (next === undefined) return;
    ev.preventDefault();
    showTab(TABS[(next + TABS.length) % TABS.length], true);
  });
}

// ---------------------------------------------------------------- banners
function drawAuth() {
  paint(els.auth, [S.auth], () => (S.auth ? h('div', { class: 'banner bad', role: 'alert' },
    h('div', { class: 'banner-text' }, h('strong', { text: 'Your openHop sign-in has expired.' }),
      h('p', { class: 'small', text: 'Sign in to openHop again (in its own tab), then press Try again. Nothing here was lost.' })),
    h('div', { class: 'actions' }, h('a', { class: 'btn', href: '/', target: '_blank', rel: 'noopener noreferrer', text: 'Open openHop' }),
      actionButton('Try again', 'Checking…', async () => { await refreshRuntime(); await loadConfig(); await loadIdentities(); if (!RV.adverts) await loadAdverts(); render(); }, 'primary'))) : null));
}

/* A2: while Advisor may still be an admin anywhere, say so on every tab, with the fix. */
async function retryRevoke() {
  try {
    const r = await runCmd('revoke_retry', {}, 120000);
    const left = Array.isArray(r.pending) ? r.pending.length : ledgerPending().length;
    toast(left ? 'Still not confirmed on ' + plural(left, 'repeater', 'repeaters') + '. Try again later, or run the command yourself.' : 'Done: Advisor has no admin access left anywhere.', !!left);
  } catch (e) {
    if (!e.auth) toast('Retry failed: ' + e.message, true);
  }
  await refreshRuntime();
  render();
}
async function dismissLedger(e, name) {
  if (!(await confirmDialog({ title: 'Stop tracking ' + name + '?', confirm: 'I removed it myself', danger: true,
    body: ['Only do this after running the setperm command on ' + name + ' from your own admin login. Advisor stops retrying and won’t warn you about this repeater again.',
      'If Advisor’s access is still there, anyone who gets Advisor’s key can log in to ' + name + ' as admin without a password.'] }))) return;
  try {
    await runCmd('ledger_dismiss', { pubkey: e.pubkey }, 30000);
    toast('Stopped tracking ' + name + '.');
  } catch (err) {
    if (!err.auth) toast('Couldn’t update the list: ' + err.message, true);
  }
  await refreshRuntime();
  render();
}
const nameOf = (e) => meshText(e.name, 32) || e.pubkey.slice(0, 8);
const LEDGER_STATUS = {
  still_admin: 'Still listed as admin after the removal command. Run the command below on the repeater.',
  unconfirmed: 'The repeater didn’t answer the check. If it has a guest password, Advisor can’t confirm — remove it yourself.',
  key_changed: 'Advisor’s key changed since this review. Remove the OLD key below by hand.',
};
function ledgerStatus(e) {
  if (LEDGER_STATUS[e.status]) return LEDGER_STATUS[e.status];
  const next = toEpoch(e.next_try);
  return 'Not confirmed yet. ' + (next ? (next > repeaterNow() ? 'Next check in ' + inFuture(next) : 'Next check any moment now') : 'Next check soon')
    + ' (Retry now to check sooner).';
}
function ledgerItem(e) {
  const name = nameOf(e), ak = hex64(e.advisor_key);
  return h('li', { class: 'ledger-item' },
    h('p', { class: 'ledger-name' }, h('strong', { text: name }), ' ', key8(e.pubkey),
      toEpoch(e.since) ? h('span', { class: 'hint inline', text: ' since ' + when(e.since) }) : null),
    h('p', { class: 'small' }, ledgerStatus(e)),
    str(e.last_error, 200) ? h('p', { class: 'hint', text: 'Last attempt: ' + str(e.last_error, 200) }) : null,
    ak ? copyRow('setperm ' + ak + ' 0', 'setperm command for ' + name)
      : h('p', { class: 'hint', text: 'Advisor’s key from that time isn’t known; on the repeater, list its admins with your own app and remove any you don’t recognise.' }),
    actionButton('I removed it myself', 'Updating…', () => dismissLedger(e, name)));
}
function drawLedger() {
  const all = ledgerPending(), list = all.filter((e) => !ledgerChecking(e)), checking = all.filter(ledgerChecking);
  paint(els.ledger, [all, checking.map((e) => e.pubkey)], () => {
    if (!all.length) return null;
    const quiet = checking.map((e) => h('p', { class: 'muted small ledger-checking', role: 'status', text: 'Checking access on ' + nameOf(e) + '…' }));
    if (!list.length) return h('div', { class: 'ledger-quiet' }, quiet);
    return h('section', { class: 'banner warn', 'aria-labelledby': 'ledger-t' },
      h('div', { class: 'banner-text' },
        h('h2', { class: 'banner-title', id: 'ledger-t' }, h('span', { class: 'sev-icon', 'aria-hidden': 'true', text: '!' }),
          'Advisor may still have admin access on: ' + list.map(nameOf).join(', ')),
        h('p', { class: 'small', text: 'Advisor checks and removes its access after each review; ' + (list.length === 1 ? 'this one isn’t' : 'these aren’t') + ' confirmed yet. Until then, Rotate key and Remove are off on the Settings tab.' }),
        h('ul', { class: 'ledger-list' }, list.map(ledgerItem)), quiet),
      h('div', { class: 'actions' }, actionButton('Retry now', 'Retrying…', retryRevoke, 'primary')));
  });
}

// ---------------------------------------------------------------- render and polling
function render() {
  const s = serviceStatus();
  els.pill.textContent = s.pill; els.pill.className = 'pill ' + s.level;
  drawAuth();
  drawLedger();
  paint(els.service, [s.level, s.title, s.msg], () => (s.title && s.level === 'bad' ? note('bad', s.title, s.msg) : null));
  if (S.tab === 'review') drawReview();
  else if (S.tab === 'history') drawHistory();
  else if (S.tab === 'settings') { drawCompanion(); drawContext(); }
}
async function refreshRuntime() {
  try {
    S.rt = await fetchRuntime();
    S.rtState = Object.keys(S.rt).length ? 'ok' : 'empty'; S.rtError = '';
    if (S.rt.updated_at !== S.beatValue) { if (S.beatValue !== null) S.beatChanged = true; S.beatValue = S.rt.updated_at; S.beatSeenAt = Date.now(); }
  } catch (e) {
    if (!e.auth) { S.rtState = 'error'; S.rtError = e.message; }
    if (!S.rt) S.rt = {};
  }
}
let identAt = 0;
async function poll() {
  await refreshRuntime();
  if (!S.cfg) await loadConfig();
  if (Date.now() - identAt > IDENT_MS) { identAt = Date.now(); await loadIdentities(); }
  render();
  setTimeout(poll, document.hidden ? 8000 : POLL_MS);
}

function boot() {
  els.pill = $('#pill');
  els.auth = $('#auth');
  els.ledger = $('#ledger');
  els.service = $('#service');
  els.about = h('div', { class: 'about-root', id: 'about' });
  els.companion = h('div');
  els.context = h('div');
  cmdCtx.now = () => repeaterNow() * 1000;
  const results = () => (S.rt && isObj(S.rt.mailbox) && isObj(S.rt.mailbox.results) ? S.rt.mailbox.results : {});
  cmdCtx.isProcessed = (id) => isObj(results()[id]) || !!(S.rt && isObj(S.rt.mailbox) && Array.isArray(S.rt.mailbox.processed) && S.rt.mailbox.processed.includes(id));
  cmdCtx.result = (id) => results()[id] || null;
  cmdCtx.refresh = refreshRuntime;
  authCtx.onAuthNeeded = () => { if (!S.auth) { S.auth = true; clearPw(); render(); } };
  authCtx.onAuthOk = () => { if (S.auth) { S.auth = false; render(); } };

  initReview($('#pane-review'));
  initHistory($('#pane-history'));
  $('#pane-settings').append(els.companion, els.context);
  initContext(els.context);
  $('#pane-about').append(els.about);
  initTabs();
  showTab(location.hash.slice(1));
  loadAdverts();
  poll();
}
boot();
