'use strict';
/* Advisor page, part 2: shared state and view helpers (toasts, dialogs, keys, copy buttons,
 * times). Needs api.js. Everything from the service, openHop or the mesh goes in through h()
 * as text; nothing here parses HTML or builds a style or link from data. */

const API_IDENTITIES = '/api/identities';
const API_CREATE_ID = '/api/create_identity';
const API_DELETE_ID = '/api/delete_identity';
const API_STATS = '/api/stats';
const API_ADVERTS = '/api/adverts_by_contact_type?contact_type=Repeater&hours=168&limit=500';
const API_LOGIN = '/api/companion/login';
const HEX64 = /^[0-9a-f]{64}$/;
const ROLE_NAMES = ['guest', 'read_only', 'read_write', 'admin'];
const ROLE_LABEL = { guest: 'Guest', read_only: 'Read-only', read_write: 'Read-write', admin: 'Admin' };
const STALE_S = 20;

/* Everything the page knows. rt is runtime.json; cfg the saved config (without _cmd). */
const S = {
  rt: null, rtState: 'loading', rtError: '',            // rtState: loading | ok | empty | error
  beatValue: null, beatSeenAt: 0, beatChanged: false,   // liveness, judged by the browser's clock
  cfg: null, cfgError: '',
  auth: false,                                          // openHop answered 401
  ident: { list: null, error: '', started: null, busy: '' },
  tab: 'review',
};

/* Text that came over the mesh (names): bounded, and with control and bidi-override characters
 * removed, so a name can't reorder itself on screen to look like another. */
const meshText = (v, max) => str(v, (max || 32) * 2).replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, '').trim().slice(0, max || 32);

const rebuild = (el, ...kids) => el.replaceChildren(...kids.flat(3).filter((k) => k != null && k !== false && k !== ''));
/* Rebuild el only when what it shows changed, so a poll doesn't steal focus or reset a <details>. */
function paint(el, sig, fn) {
  const s = JSON.stringify(sig);
  if (el._sig === s) return;
  el._sig = s;
  rebuild(el, fn());
}
const panel = (id, title, lead, ...kids) => h('section', { class: 'panel', 'aria-labelledby': id },
  h('h2', { class: 'display panel-title', id, text: title }), lead ? h('p', { class: 'panel-lead', text: lead }) : null, kids);
const note = (cls, title, msg, ...kids) => h('div', { class: 'note ' + (cls || '') },
  title ? h('strong', { class: 'note-title', text: title }) : null, msg ? h('p', { class: 'small', text: msg }) : null, kids);
const facts = (rows) => h('dl', { class: 'facts' }, rows.filter((r) => r && r[1] != null && r[1] !== '')
  .map(([k, v]) => [h('dt', { text: k }), h('dd', {}, v)]));
const badge = (text, cls, title) => h('span', { class: 'badge ' + (cls || ''), title: title || null, text });

// ---------------------------------------------------------------- runtime accessors (all defensive)
const rtObj = (k) => (S.rt && isObj(S.rt[k]) ? S.rt[k] : {});
const hex64 = (v) => (typeof v === 'string' && HEX64.test(v) ? v : '');
const advisorKey = () => hex64(S.rt && S.rt.advisor_key);
function ledgerPending() {
  const p = rtObj('ledger').pending;
  return (Array.isArray(p) ? p : []).filter((e) => isObj(e) && hex64(e.pubkey)).slice(0, 50);
}
/* A pending entry for the repeater being prepared or reviewed right now is normal: the service
 * clears it once the review's own login shows no admin access. Show it quietly, don't count it. */
function ledgerChecking(e) {
  if (e.status && e.status !== 'pending') return false;
  const r = review();
  if (reviewActive() && r.pubkey === e.pubkey) return true;
  return !!(typeof RV !== 'undefined' && RV.flow && RV.sel && RV.sel.pubkey === e.pubkey);
}
const ledgerWarn = () => ledgerPending().filter((e) => !ledgerChecking(e));
/* pins: name -> pubkey, as remembered after each review. */
function pins() {
  const out = new Map();
  for (const [k, v] of Object.entries(isObj(S.rt && S.rt.pins) ? S.rt.pins : {})) {
    const name = str(k, 32), pk = hex64(v);
    if (name && pk) out.set(name, pk);
    if (out.size >= 500) break;
  }
  return out;
}
const review = () => rtObj('review');
const reviewActive = () => ['preparing', 'running'].includes(review().state);

/* The repeater's clock, estimated from runtime.json's heartbeat, so limits shown match the
 * service even when this browser's clock is off. Seconds. */
const repeaterNow = () => (S.rt && typeof S.rt.updated_at === 'number' && S.beatSeenAt
  ? S.rt.updated_at + (Date.now() - S.beatSeenAt) / 1000 : Date.now() / 1000);

function serviceStatus() {
  if (S.auth) return { level: 'bad', pill: 'Signed out' };
  if (S.rtState === 'loading') return { level: 'load', pill: 'Loading' };
  if (S.rtState === 'error') return { level: 'bad', pill: 'Offline', title: "Can't reach the repeater", msg: S.rtError };
  if (S.rtState === 'empty') return { level: 'bad', pill: 'Offline', title: "The Advisor service isn't running", msg: "Enable Advisor on openHop's Plugins page, or restart it." };
  if (Date.now() - S.beatSeenAt > STALE_S * 1000) return { level: 'bad', pill: 'Offline', title: "The Advisor service isn't running", msg: "It hasn't reported in over " + STALE_S + ' seconds. Restart it on openHop\'s Plugins page.' };
  if (!S.beatChanged) return { level: 'load', pill: 'Checking' };
  return { level: 'ok', pill: 'Running' };
}
const running = () => serviceStatus().level === 'ok';

// ---------------------------------------------------------------- formatting
/* Epoch seconds (or ms, or an ISO string, as openHop versions differ) to epoch seconds. */
function toEpoch(v) {
  if (typeof v === 'number' && isFinite(v) && v > 0) return v > 1e12 ? v / 1000 : v;
  if (typeof v === 'string' && v) { const t = Date.parse(v); return isFinite(t) ? t / 1000 : null; }
  return null;
}
function ago(sec) {
  const t = toEpoch(sec);
  if (t == null) return '';
  const d = Math.max(0, repeaterNow() - t);
  if (d < 60) return 'just now';
  if (d < 3600) return Math.round(d / 60) + ' min ago';
  if (d < 86400 * 2) return Math.round(d / 3600) + ' h ago';
  return Math.round(d / 86400) + ' days ago';
}
function inFuture(sec) {
  const d = Math.max(0, sec - repeaterNow());
  return d < 90 ? Math.max(1, Math.round(d)) + ' s' : Math.round(d / 60) + ' min';
}
function when(sec) {
  const t = toEpoch(sec);
  if (t == null) return '';
  return new Date(t * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}
function clockTime(sec) {
  const t = toEpoch(sec);
  return t == null ? '' : new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}
function duration(s) {
  if (typeof s !== 'number' || !isFinite(s) || s < 0) return '';
  const d = Math.floor(s / 86400), hr = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  return d ? d + ' d ' + hr + ' h' : hr ? hr + ' h ' + m + ' min' : m ? m + ' min' : Math.round(s) + ' s';
}
const windowLabel = (s) => ({ 60: '1 min', 300: '5 min', 1800: '30 min' })[s] || '';
const plural = (n, one, many) => n + ' ' + (n === 1 ? one : many);

/* A public key: all 64 hex shown, the first 8 (what people recognise) emphasised. */
function keyView(pk, extraCls) {
  pk = hex64(pk);
  if (!pk) return h('span', { class: 'muted', text: 'unknown key' });
  return h('code', { class: 'key ' + (extraCls || '') }, h('strong', { class: 'key8', text: pk.slice(0, 8) }), h('span', { class: 'key-rest', text: pk.slice(8) }));
}
function keyWithCopy(pk, what) {
  const k = keyView(pk);
  return h('div', { class: 'key-block' }, k, copyBtn(hex64(pk), k, what));
}
const key8 = (pk) => h('code', { class: 'key key-short' }, h('strong', { class: 'key8', text: hex64(pk).slice(0, 8) || '????????' }));

// ---------------------------------------------------------------- toasts
let toastTimer = 0;
/* The live region (#toast) is always in the page, so screen readers hear each new message. */
function toast(msg, bad) {
  const region = $('#toast');
  const close = () => { region.replaceChildren(); };
  rebuild(region, h('div', { class: 'toast' + (bad ? ' bad' : '') }, h('span', { text: str(msg, 400) }),
    h('button', { type: 'button', class: 'toast-x', 'aria-label': 'Dismiss message', text: '×', on: { click: close } })));
  clearTimeout(toastTimer);
  toastTimer = setTimeout(close, bad ? 9000 : 4500);
}

// ---------------------------------------------------------------- confirm dialog
/* A modal <dialog>: Escape and Cancel say no; focus starts on Cancel for anything dangerous and
 * returns to where it was. Resolves true only on the confirm button. */
function confirmDialog({ title, body, confirm, danger }) {
  return new Promise((resolve) => {
    const back = document.activeElement;
    const no = h('button', { type: 'button', text: 'Cancel' });
    const yes = h('button', { type: 'button', class: danger ? 'danger' : 'primary', text: confirm || 'Confirm' });
    const d = h('dialog', { class: 'dlg', 'aria-labelledby': 'dlg-title', 'aria-describedby': 'dlg-body' },
      h('h2', { class: 'dlg-title', id: 'dlg-title', text: title }),
      h('div', { class: 'dlg-body', id: 'dlg-body' }, (Array.isArray(body) ? body : [body]).map((b) => (typeof b === 'string' ? h('p', { text: b }) : b))),
      h('div', { class: 'actions dlg-actions' }, no, yes));
    let answer = false;
    no.addEventListener('click', () => d.close());
    yes.addEventListener('click', () => { answer = true; d.close(); });
    d.addEventListener('close', () => {
      d.remove();
      if (back && typeof back.focus === 'function' && document.contains(back)) back.focus();
      resolve(answer);
    });
    document.body.append(d);
    d.showModal();
    (danger ? no : yes).focus();
  });
}

// ---------------------------------------------------------------- copy
/* Clipboard API where the page is a secure context; otherwise select the text and try the old
 * copy command; if even that is refused the text stays selected for Ctrl+C. */
async function copyText(text, el) {
  try {
    if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(text); return true; }
  } catch (_) { /* fall through */ }
  try {
    const r = document.createRange();
    r.selectNodeContents(el);
    const sel = getSelection();
    sel.removeAllRanges(); sel.addRange(r);
    if (document.execCommand('copy')) return true;
  } catch (_) { /* leave it selected */ }
  return false;
}
function copyBtn(text, el, what) {
  const btn = h('button', { type: 'button', class: 'copy', 'aria-label': 'Copy ' + (what || 'command') + ': ' + text, text: 'Copy' });
  btn.addEventListener('click', async () => {
    const ok = await copyText(text, el);
    btn.textContent = ok ? 'Copied' : 'Selected';
    toast(ok ? 'Copied ' + (what || 'command') + '.' : 'Selected. Press Ctrl+C (or ⌘C) to copy it.');
    setTimeout(() => { btn.textContent = 'Copy'; }, 2000);
  });
  return btn;
}
function copyRow(cmd, what) {
  const code = h('code', { class: 'cmd', text: cmd });
  return h('div', { class: 'cmd-row' }, code, copyBtn(cmd, code, what || 'command'));
}

/* A button that shows a working state and can't be pressed twice while it runs. */
function actionButton(text, busyText, fn, cls) {
  const b = h('button', { type: 'button', class: cls || '', text });
  b.addEventListener('click', async () => {
    if (b.disabled) return;
    b.disabled = true; b.setAttribute('aria-busy', 'true'); b.textContent = busyText;
    try { await fn(); } finally { b.disabled = false; b.removeAttribute('aria-busy'); b.textContent = text; }
  });
  return b;
}
