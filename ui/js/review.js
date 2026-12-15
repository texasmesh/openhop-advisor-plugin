'use strict';
/* Advisor page, part 5: the Review tab. Pick a repeater, choose options, log in, watch the
 * review, read the report.
 * A5 target pinning: the full key is always shown; a name shared with another heard repeater,
 * or a name Advisor remembers with a different key, needs an explicit "I'm sure" tick; and the
 * login goes only to the exact key that `prepare` echoed back.
 * A6 password: one field (pwInput), outside any <form>, never autofilled or saved. Its value is
 * read in exactly one place, the body of the login request to openHop, and the field is
 * cleared whatever happens and whenever the tab is hidden. scripts/check_password_use.py
 * enforces this. */

const RV = {
  adverts: null, advError: '', advLoading: false,  // heard repeaters: [{pubkey, name, last, snr, zero}]
  search: '', pasteErr: '',
  sel: null,                                      // {pubkey, name, row, source: 'list' | 'paste'}
  sure: false, windowS: 300, admin: false,
  flow: '',                                       // '' | preparing | login | starting
  msg: null,                                      // {cls, title, text}: the last start attempt
  cancelling: false, scrollToStatus: false,
};
let pwInput = null;
const rvEls = {};
const LIST_MAX = 60;
const LOGIN_FAILED = "Login failed (wrong password, or the repeater didn't answer).";
const STEP_LABEL = {
  queued: 'Waiting to start', login: 'Logging in to the repeater', connect: 'Connecting to the companion', contact: 'Adding the repeater as a contact',
  revoke: 'Removing Advisor’s access from an earlier review', owner: 'Reading owner info', telemetry: 'Reading telemetry',
  neighbours: 'Reading neighbours', status: 'Reading status', settings: 'Reading settings', ver: 'Reading the firmware version',
  sampling: 'Watching the counters', samples: 'Watching the counters', setperm: 'Removing Advisor’s admin access',
  self_revoke: 'Removing Advisor’s admin access', analyse: 'Working out findings', analyze: 'Working out findings', disconnect: 'Finishing up',
};

function clearPw() { if (pwInput) pwInput.value = ''; }
document.addEventListener('visibilitychange', () => { if (document.hidden) clearPw(); });
window.addEventListener('pagehide', clearPw);

// ---------------------------------------------------------------- heard repeaters
async function loadAdverts() {
  if (RV.advLoading) return;
  RV.advLoading = true; drawList();
  try {
    const r = await api('GET', API_ADVERTS);
    const byKey = new Map();
    for (const a of (Array.isArray(r.data) ? r.data : []).slice(0, 2000)) {
      if (!isObj(a)) continue;
      const pk = typeof a.pubkey === 'string' ? a.pubkey.trim().toLowerCase() : '';
      if (!HEX64.test(pk)) continue;
      const row = { pubkey: pk, name: meshText(a.node_name, 32), last: toEpoch(a.last_seen),
        snr: typeof a.snr === 'number' && isFinite(a.snr) ? a.snr : null, zero: a.zero_hop === true || a.zero_hop === 1 };
      const old = byKey.get(pk);
      if (!old || (row.last || 0) > (old.last || 0)) byKey.set(pk, row);
    }
    RV.adverts = [...byKey.values()].sort((a, b) => (b.last || 0) - (a.last || 0));
    RV.advError = '';
    if (RV.sel) RV.sel.row = RV.adverts.find((a) => a.pubkey === RV.sel.pubkey) || null;
  } catch (e) {
    if (!e.auth) RV.advError = e.message;
  }
  RV.advLoading = false;
  drawList(); drawSelection(); drawControls();
}
const norm = (n) => String(n || '').toLowerCase();
/* Look-alike names: compare what a person would see, not the code points. Common Latin, Cyrillic
 * and Greek homoglyphs fold to Latin, and 0 / 1 fold to o / l; used only for comparing. */
const HOMOGLYPHS = {
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ɡ': 'g',
  'α': 'a', 'ε': 'e', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'χ': 'x', 'κ': 'k', 'μ': 'm', 'ν': 'n', 'η': 'h', 'β': 'b',
  'ι': 'i', 'ζ': 'z', '0': 'o', '1': 'l',
};
function nameKey(n) {
  const s = String(n || '').normalize('NFKC').toLowerCase()
    .replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, '').replace(/\s+/g, ' ').trim();
  let out = '';
  for (const ch of s) out += HOMOGLYPHS[ch] || ch;
  return out;
}
function dupNameSet() {
  const seen = new Map();
  for (const a of RV.adverts || []) if (a.name) seen.set(nameKey(a.name), (seen.get(nameKey(a.name)) || 0) + 1);
  return new Set([...seen].filter(([, n]) => n > 1).map(([k]) => k));
}

// ---------------------------------------------------------------- selection and A5
function select(pk, source) {
  if (RV.flow) return;
  const row = (RV.adverts || []).find((a) => a.pubkey === pk) || null;
  let name = row ? row.name : '';
  if (!name) for (const [n, k] of pins()) if (k === pk) { name = n; break; }
  RV.sel = { pubkey: pk, name, row, source };
  RV.sure = false; rvEls.sure.checked = false;
  RV.msg = null;
  clearPw();   // a password typed for another repeater must not go to this one
  if (source === 'paste') for (const r of rvEls.list.querySelectorAll('input[type=radio]')) r.checked = false;
  else { rvEls.paste.value = ''; RV.pasteErr = ''; }
  syncChecked(); drawSelection(); drawControls();
}
/* Why this pick needs a second look: other heard repeaters with the same name, and a
 * remembered key for this name that differs. */
function selRisk() {
  const out = { dups: [], pin: '' };
  if (!RV.sel || !RV.sel.name) return out;
  const n = nameKey(RV.sel.name);
  out.dups = (RV.adverts || []).filter((a) => a.pubkey !== RV.sel.pubkey && a.name && nameKey(a.name) === n);
  for (const [name, pk] of pins()) if (nameKey(name) === n && pk !== RV.sel.pubkey) { out.pin = pk; break; }
  return out;
}
const needSure = () => { const r = selRisk(); return r.dups.length > 0 || !!r.pin; };

// ---------------------------------------------------------------- start: prepare, log in, review
function blockedReason() {
  if (S.auth) return { why: 'Sign in to openHop first (see the message at the top of the page).' };
  if (!running()) return { why: "The Advisor service isn't running, so reviews can't start." };
  const cr = companionReady();
  if (!cr.ok) return { why: cr.why, tab: cr.tab };
  if (reviewActive()) return { why: 'A review is running. Wait for it to finish, or cancel it.' };
  if (!RV.sel) return { why: 'Pick a repeater above, or paste its public key.' };
  if (needSure() && !RV.sure) return { why: 'Tick “I’m sure this is my repeater” above to continue.' };
  const lim = rtObj('limits');
  const next = isObj(lim.next_allowed) ? toEpoch(lim.next_allowed[RV.sel.pubkey]) : null;
  if (next && next > repeaterNow()) return { why: 'This repeater was reviewed recently. To keep the mesh quiet, you can review it again at ' + clockTime(next) + ' (in ' + inFuture(next) + ').' };
  if (Number.isInteger(lim.reviews_last_hour) && Number.isInteger(lim.max_per_hour) && lim.reviews_last_hour >= lim.max_per_hour) {
    return { why: 'Advisor has run ' + lim.reviews_last_hour + ' reviews in the last hour, its limit, to keep the mesh quiet. Try again later.' };
  }
  return null;
}
function failMsg(title, text) { const e = new Error(text); e.title = title; return e; }
function withTimeout(promise, ms) {
  let t;
  return Promise.race([promise, new Promise((_, rej) => { t = setTimeout(() => rej(new Error('timeout')), ms); })]).finally(() => clearTimeout(t));
}

async function startReview() {
  if (RV.flow || blockedReason()) { drawControls(); return; }
  const target = { pubkey: RV.sel.pubkey, name: RV.sel.name || RV.sel.pubkey.slice(0, 8) };
  const admin = RV.admin, windowS = RV.windowS;
  const companion = ourCompanion();
  RV.flow = 'preparing'; RV.msg = null; drawControls();
  try {
    // 1. Advisor gets ready (and, for admin, records the repeater in its revocation ledger).
    let prep;
    try { prep = await runCmd('prepare', { pubkey: target.pubkey, name: target.name.slice(0, 32), admin }, 90000); } catch (e) {
      if (e.auth) throw e;
      throw failMsg('Advisor couldn’t get ready', e.refused ? 'The service said: ' + e.message : e.message);
    }
    // A5: log in only to the key Advisor echoed, and only if it is the one picked.
    if (prep.ready !== true || prep.pubkey !== target.pubkey) {
      throw failMsg('Stopped for safety', 'Advisor got ready for a different repeater than the one you picked, so no password was sent. Pick the repeater again and retry.');
    }
    // 2. Log in. The password goes straight to openHop; this is the only place it is read.
    RV.flow = 'login'; drawControls();
    let login;
    try {
      login = await withTimeout(api('POST', API_LOGIN, { companion_name: companion.name, pub_key: prep.pubkey, password: pwInput.value }), 60000);
    } catch (e) {
      if (e.auth) throw e;
      throw failMsg('Not logged in', LOGIN_FAILED);
    } finally {
      clearPw();
    }
    const d = isObj(login) && isObj(login.data) ? login.data : {};
    if (!isObj(login) || login.success === false || d.success !== true) throw failMsg('Not logged in', LOGIN_FAILED);
    const acl = Number.isInteger(d.acl_permissions) ? d.acl_permissions & 3 : 0;
    const role = d.is_admin === true ? 'admin' : ROLE_NAMES[acl];
    const fw = Number.isInteger(d.firmware_ver_level) && d.firmware_ver_level >= 0 && d.firmware_ver_level < 10000 ? d.firmware_ver_level : null;
    // 3. Start the review.
    RV.flow = 'starting'; drawControls();
    let started;
    try { started = await runCmd('review', { pubkey: prep.pubkey, window_s: windowS, role, fw_level: fw }, 30000); } catch (e) {
      if (e.auth) throw e;
      throw failMsg('Logged in, but the review didn’t start', (e.refused ? 'The service said: ' + e.message : e.message)
        + ' Advisor tracks every login until it confirms it has no admin access left; if it can’t confirm, the banner above tells you what to do.');
    }
    if (started.started !== true) throw failMsg('The review didn’t start', 'The service didn’t confirm it. Try again in a moment.');
    RV.msg = admin && role !== 'admin'
      ? { cls: 'warn', title: 'Reviewing without settings', text: 'You asked to check settings, but that password logs in as ' + ROLE_LABEL[role] + ', not admin. Advisor is reviewing as ' + ROLE_LABEL[role] + ' and skips the settings.' }
      : null;
    RV.scrollToStatus = true;
    RV.admin = false; rvEls.admin.checked = false;   // A3: admin is opt-in for each review
  } catch (e) {
    RV.msg = e.auth ? { cls: 'bad', title: 'Signed out', text: e.message } : { cls: 'bad', title: e.title || 'The review didn’t start', text: e.message };
  } finally {
    clearPw();
    RV.flow = '';
    await refreshRuntime();
    render();
  }
}

async function cancelReview() {
  if (RV.cancelling) return;
  RV.cancelling = true; drawStatus();
  try {
    await runCmd('cancel', {}, 20000);
    toast('Cancelling. Advisor stops after the current request' + (review().state === 'running' ? ' and removes any admin access it was given.' : '.'));
  } catch (e) {
    if (!e.auth) toast('Couldn’t cancel: ' + e.message, true);
  }
  RV.cancelling = false;
  await refreshRuntime();
  render();
}

// ---------------------------------------------------------------- view: build once
function initReview(root) {
  // Step 1: pick
  rvEls.search = h('input', { type: 'search', id: 'rv-search', autocomplete: 'off', spellcheck: 'false', placeholder: 'Name or start of key',
    on: { input: () => { RV.search = rvEls.search.value; drawList(); } } });
  rvEls.list = h('div', { class: 'rep-list', id: 'rv-list' });
  rvEls.count = h('p', { class: 'hint', id: 'rv-count', 'aria-live': 'polite' });
  rvEls.refresh = h('button', { type: 'button', class: 'small-btn', text: 'Refresh list', on: { click: loadAdverts } });
  rvEls.paste = h('input', { type: 'text', id: 'rv-paste', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', maxlength: 100,
    'aria-describedby': 'rv-paste-hint rv-paste-err', on: { input: onPaste, blur: onPasteBlur } });
  rvEls.pasteErr = h('p', { class: 'err', id: 'rv-paste-err' });
  rvEls.selBox = h('div', { class: 'sel-box', 'aria-live': 'polite' });
  rvEls.sure = h('input', { type: 'checkbox', id: 'rv-sure', on: { change: () => { RV.sure = rvEls.sure.checked; drawControls(); } } });
  rvEls.sureRow = h('div', { class: 'check-row sure-row', hidden: true }, rvEls.sure,
    h('label', { for: 'rv-sure', text: 'I’m sure this is my repeater (I checked the full key)' }));

  // Step 2: options
  const win = (s, label) => h('label', { class: 'seg' }, h('input', { type: 'radio', name: 'rv-window', value: String(s), checked: s === RV.windowS,
    on: { change: () => { RV.windowS = s; } } }), h('span', { text: label }));
  rvEls.admin = h('input', { type: 'checkbox', id: 'rv-admin', 'aria-describedby': 'rv-admin-hint', on: { change: () => { RV.admin = rvEls.admin.checked; drawControls(); } } });

  // Step 3: log in and start. No <form>: nothing here looks like a sign-in to a password manager.
  const pwId = 'adv-repeater-pw-' + cmdId().slice(-8);
  pwInput = h('input', { type: 'password', id: pwId, name: pwId, autocomplete: 'off', 'data-lpignore': 'true', 'data-1p-ignore': '',
    'data-form-type': 'other', autocapitalize: 'off', spellcheck: 'false', 'aria-describedby': 'rv-pw-hint',
    on: { keydown: (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); startReview(); } } } });
  rvEls.pwLabel = h('label', { for: pwId });
  rvEls.pwHint = h('p', { class: 'hint', id: 'rv-pw-hint' });
  rvEls.start = h('button', { type: 'button', class: 'primary big', 'aria-describedby': 'rv-why', on: { click: startReview } });
  rvEls.why = h('p', { class: 'hint why', id: 'rv-why', 'aria-live': 'polite' });
  rvEls.toComp = h('button', { type: 'button', class: 'link-btn', text: 'Open the Companion tab', hidden: true, on: { click: () => showTab('companion') } });
  rvEls.msg = h('div', { 'aria-live': 'polite' });
  rvEls.status = h('div', { class: 'stack' });

  const step = (n, title, ...kids) => h('fieldset', { class: 'step' }, h('legend', { class: 'step-title' }, h('span', { class: 'step-n', 'aria-hidden': 'true', text: n }), title), kids);
  root.append(
    rvEls.status,
    h('section', { class: 'panel', 'aria-labelledby': 'h-start' },
      h('h2', { class: 'display panel-title', id: 'h-start', text: 'Review a repeater' }),
      h('p', { class: 'panel-lead measure', text: 'Advisor logs in to a repeater you run, reads how it is doing over the mesh, and suggests changes. It never changes the repeater’s settings; you run the suggested commands yourself.' }),
      step('1', 'Pick your repeater',
        h('div', { class: 'field' }, h('label', { for: 'rv-search', text: 'Search repeaters openHop heard in the last 7 days' }),
          h('div', { class: 'row' }, rvEls.search, rvEls.refresh)),
        rvEls.list, rvEls.count,
        h('div', { class: 'field paste' }, h('label', { for: 'rv-paste', text: 'Or paste its public key' }), rvEls.paste,
          h('p', { class: 'hint', id: 'rv-paste-hint', text: '64 characters, 0-9 and a-f. Use this if openHop hasn’t heard it lately.' }), rvEls.pasteErr),
        rvEls.selBox, rvEls.sureRow),
      step('2', 'Choose what to check',
        h('fieldset', { class: 'sub' }, h('legend', { class: 'label', text: 'How long to watch the repeater' }),
          h('div', { class: 'segs' }, win(60, '1 min'), win(300, '5 min'), win(1800, '30 min')),
          h('p', { class: 'hint', text: 'Longer gives steadier numbers. It doesn’t add much traffic: Advisor checks a few times over the window.' })),
        h('div', { class: 'check-row' }, rvEls.admin, h('label', { for: 'rv-admin', text: 'Also check settings (needs the admin password; Advisor removes its access afterwards)' })),
        h('p', { class: 'hint indent', id: 'rv-admin-hint', text: 'Without it, Advisor logs in as a guest and reads status, neighbours and telemetry only.' }),
        h('p', { class: 'budget' }, h('strong', { text: 'Mesh traffic: ' }), 'a review sends about 20-36 short messages over the mesh, each with a reply. Advisor runs at most 6 reviews an hour, and one per repeater every 10 minutes.')),
      step('3', 'Log in and start',
        h('div', { class: 'field' }, rvEls.pwLabel, pwInput, rvEls.pwHint),
        h('div', { class: 'actions' }, rvEls.start, rvEls.toComp), rvEls.why, rvEls.msg)));
  drawList(); drawSelection(); drawControls();
}

function onPaste() {
  const v = rvEls.paste.value.trim().toLowerCase().replace(/[\s:]/g, '');
  if (HEX64.test(v)) { RV.pasteErr = ''; drawPasteErr(); select(v, 'paste'); return; }
  if (RV.sel && RV.sel.source === 'paste') { RV.sel = null; clearPw(); drawSelection(); drawControls(); }
  if (RV.pasteErr && !v) { RV.pasteErr = ''; drawPasteErr(); }
}
function onPasteBlur() {
  const v = rvEls.paste.value.trim().toLowerCase().replace(/[\s:]/g, '');
  RV.pasteErr = !v || HEX64.test(v) ? '' : /[^0-9a-f]/.test(v)
    ? 'A public key has only 0-9 and a-f. Check for extra characters.'
    : 'A public key is 64 characters; this has ' + v.length + '.';
  drawPasteErr();
}
function drawPasteErr() {
  rvEls.pasteErr.textContent = RV.pasteErr;
  if (RV.pasteErr) rvEls.paste.setAttribute('aria-invalid', 'true'); else rvEls.paste.removeAttribute('aria-invalid');
}

// ---------------------------------------------------------------- view: redraws
function drawList() {
  const box = rvEls.list;
  if (!box) return;
  const q = RV.search.trim().toLowerCase();
  const all = RV.adverts || [];
  const hits = q ? all.filter((a) => norm(a.name).includes(q) || a.pubkey.startsWith(q)) : all;
  const dups = dupNameSet();
  paint(box, [S.auth, RV.adverts && RV.adverts.length, RV.adverts && RV.adverts.map((a) => a.pubkey + a.name), q, RV.advLoading, RV.advError], () => {
    if (RV.adverts === null && S.auth) return h('p', { class: 'list-msg muted', text: 'Sign in to openHop to see the repeaters it has heard.' });
    if (RV.adverts === null && !RV.advError) return h('p', { class: 'list-msg muted', role: 'status', text: 'Loading the repeaters openHop has heard…' });
    if (RV.advError && !RV.adverts) {
      return h('div', { class: 'list-msg' }, h('p', { class: 'bad', text: 'Couldn’t load the repeaters openHop has heard. ' + RV.advError }),
        h('p', { class: 'hint', text: 'Press Refresh list to try again, or paste your repeater’s public key below.' }));
    }
    if (!all.length) return h('p', { class: 'list-msg muted', text: 'openHop hasn’t heard any repeaters in the last 7 days. Paste your repeater’s public key below instead.' });
    if (!hits.length) return h('p', { class: 'list-msg muted', text: 'No heard repeater matches “' + RV.search.trim().slice(0, 40) + '”. Try part of the name, or the first characters of the key.' });
    return h('div', { role: 'radiogroup', 'aria-label': 'Heard repeaters' }, hits.slice(0, LIST_MAX).map((a) => {
      const meta = [a.last ? 'heard ' + ago(a.last) : 'not heard recently', a.snr != null ? 'SNR ' + a.snr.toFixed(1) + ' dB' : ''].filter(Boolean).join(' · ');
      return h('label', { class: 'rep', 'data-pk': a.pubkey },
        h('input', { type: 'radio', name: 'rv-rep', value: a.pubkey, on: { change: () => select(a.pubkey, 'list') } }),
        h('span', { class: 'rep-body' },
          h('span', { class: 'rep-line' }, h('span', { class: 'rep-name' + (a.name ? '' : ' muted'), text: a.name || 'No name' }), key8(a.pubkey)),
          h('span', { class: 'rep-meta' }, h('span', { text: meta }),
            a.zero ? badge('Zero hop', 'badge-zero', 'Heard directly, not through another repeater') : null,
            a.name && dups.has(nameKey(a.name)) ? badge('Same name as another', 'badge-warn') : null)));
    }));
  });
  rvEls.count.textContent = !all.length || !hits.length ? '' : hits.length > LIST_MAX
    ? 'Showing ' + LIST_MAX + ' of ' + hits.length + '. Type a name to narrow the list.'
    : plural(hits.length, 'repeater', 'repeaters') + (q ? ' match.' : ', most recently heard first.');
  rvEls.refresh.disabled = RV.advLoading;
  rvEls.refresh.textContent = RV.advLoading && RV.adverts ? 'Refreshing…' : 'Refresh list';
  syncChecked();
}
function syncChecked() {
  for (const lab of rvEls.list.querySelectorAll('label.rep')) {
    const on = !!RV.sel && RV.sel.source === 'list' && lab.dataset.pk === RV.sel.pubkey;
    lab.classList.toggle('on', on);
    lab.firstChild.checked = on;
  }
}

function drawSelection() {
  const risk = selRisk(), sel = RV.sel;
  paint(rvEls.selBox, [sel && sel.pubkey, sel && sel.name, sel && sel.row, risk], () => {
    if (!sel) return h('p', { class: 'hint', text: 'No repeater picked yet.' });
    const heard = sel.row ? [sel.row.last ? 'Heard ' + ago(sel.row.last) : '', sel.row.snr != null ? 'SNR ' + sel.row.snr.toFixed(1) + ' dB' : '', sel.row.zero ? 'zero hop' : ''].filter(Boolean).join(' · ')
      : 'openHop hasn’t heard this key in the last 7 days. The review may fail if it is out of range.';
    const warn = [];
    if (risk.dups.length) {
      warn.push(h('p', {}, 'Another heard repeater is also called “' + sel.name + '”: ',
        risk.dups.slice(0, 5).map((a, i) => [i ? ', ' : '', key8(a.pubkey)]), '. Names can be copied; keys can’t.'));
    }
    if (risk.pin) {
      warn.push(h('p', {}, 'When you last reviewed “' + sel.name + '”, its key started ', key8(risk.pin), '. This one starts ', key8(sel.pubkey),
        '. Someone may be posing as your repeater, or it was replaced or reset.'));
    }
    return h('div', { class: 'sel' + (warn.length ? ' risky' : '') },
      h('p', { class: 'sel-label', text: 'Selected' }),
      h('p', { class: 'sel-name' }, h('strong', { text: sel.name || 'Unknown name' }), h('span', { class: 'hint inline', text: ' ' + heard })),
      h('div', { class: 'sel-key' }, h('span', { class: 'hint', text: 'Full public key' }), keyView(sel.pubkey)),
      h('p', { class: 'hint', text: 'Check the key against your repeater (its first 8 characters are in bold) before you type its password.' }),
      warn.length ? h('div', { class: 'note bad a5', role: 'alert' }, h('strong', { class: 'note-title', text: 'Check this is your repeater' }), warn) : null);
  });
  rvEls.sureRow.hidden = !needSure();
}

function drawControls() {
  if (!rvEls.start) return;
  const blocked = blockedReason(), busy = !!RV.flow;
  const k8 = RV.sel ? RV.sel.pubkey.slice(0, 8) : '';
  rvEls.pwLabel.textContent = 'Repeater password (sent over the mesh, encrypted to ' + (k8 || 'the repeater’s key') + '; Advisor never stores it)';
  rvEls.pwHint.textContent = RV.admin
    ? 'The admin password. Advisor uses admin access only to read settings, then removes it.'
    : 'The guest password. Leave it blank if the repeater has none.';
  pwInput.disabled = busy;
  rvEls.start.disabled = busy || !!blocked;
  rvEls.start.setAttribute('aria-busy', busy ? 'true' : 'false');
  rvEls.start.textContent = { preparing: 'Getting ready…', login: 'Logging in…', starting: 'Starting review…' }[RV.flow] || 'Log in and start review';
  rvEls.why.textContent = busy ? '' : blocked ? blocked.why : '';
  rvEls.toComp.hidden = busy || !(blocked && blocked.tab);
  for (const el of [rvEls.admin, rvEls.sure, rvEls.paste, rvEls.search]) el.disabled = busy;
  paint(rvEls.msg, [RV.msg], () => (RV.msg ? note(RV.msg.cls, RV.msg.title, RV.msg.text) : null));
}

/* The top of the tab: a running review's progress, or how the last one ended. */
function drawStatus() {
  const r = review(), state = r.state, name = meshText(r.name, 32) || (hex64(r.pubkey) ? hex64(r.pubkey).slice(0, 8) : 'the repeater');
  if (state === 'preparing' || state === 'running') {
    paint(rvEls.status, ['run', r.review_id, r.pubkey, name, RV.cancelling], () => {
      rvEls.pStep = h('p', { class: 'prog-step', 'aria-live': 'polite' });
      rvEls.pBar = h('progress', { max: 100, value: 0, 'aria-labelledby': 'h-prog' });
      rvEls.pPct = h('span', { class: 'prog-pct' });
      rvEls.pEta = h('p', { class: 'hint' });
      return h('section', { class: 'panel prog', 'aria-labelledby': 'h-prog' },
        h('h2', { class: 'display panel-title', id: 'h-prog', tabindex: '-1' }, 'Reviewing ', h('span', { class: 'plain', text: name })),
        h('p', { class: 'sel-key' }, keyView(r.pubkey)),
        rvEls.pStep, h('div', { class: 'prog-row' }, rvEls.pBar, rvEls.pPct), rvEls.pEta,
        h('div', { class: 'actions' }, h('button', { type: 'button', disabled: RV.cancelling, 'aria-busy': RV.cancelling ? 'true' : null,
          text: RV.cancelling ? 'Cancelling…' : 'Cancel review', on: { click: cancelReview } })),
        h('p', { class: 'hint', text: 'You can leave this page; the review carries on and the report waits here.' }));
    });
    const p = typeof r.progress === 'number' && isFinite(r.progress) ? Math.max(0, Math.min(1, r.progress)) : 0;
    const step = state === 'preparing' ? 'Getting ready' : STEP_LABEL[r.step] || (str(r.step, 40).replace(/[_.-]+/g, ' ') || 'Working');
    if (rvEls.pStep.textContent !== step) rvEls.pStep.textContent = step;
    rvEls.pBar.value = Math.round(p * 100);
    rvEls.pPct.textContent = Math.round(p * 100) + ' %';
    const eta = typeof r.eta_s === 'number' && isFinite(r.eta_s) && r.eta_s > 0 ? 'About ' + (r.eta_s < 90 ? Math.round(r.eta_s) + ' s' : Math.round(r.eta_s / 60) + ' min') + ' left' : '';
    rvEls.pEta.textContent = [eta, toEpoch(r.started_at) ? 'started ' + clockTime(r.started_at) : ''].filter(Boolean).join(' · ');
  } else if (state === 'done' && isObj(r.report)) {
    paint(rvEls.status, ['done', r.review_id, str(r.report.review_id, 40)], () => panel('h-report', 'Report', null,
      renderReport(r.report, { prefix: 'rv' })));
  } else if (state === 'failed') {
    paint(rvEls.status, ['failed', r.review_id, str(r.error, 300)], () => note('bad', 'The review of ' + name + ' didn’t finish',
      (str(r.error, 300) || 'No reason was given.') + ' Advisor tracks every login until it confirms it has no admin access left; if it can’t confirm, the banner above tells you what to do.'));
  } else if (state === 'cancelled') {
    paint(rvEls.status, ['cancelled', r.review_id], () => note('', 'Review of ' + name + ' cancelled', 'Anything already read was saved to History. Start again below when you’re ready.'));
  } else {
    paint(rvEls.status, ['idle'], () => null);
  }
  if (RV.scrollToStatus && rvEls.status.firstChild) {
    RV.scrollToStatus = false;
    rvEls.status.scrollIntoView({ block: 'start', behavior: 'smooth' });
    const t = rvEls.status.querySelector('[tabindex="-1"]');
    if (t) t.focus({ preventScroll: true });
  }
}

function drawReview() { drawList(); drawStatus(); drawSelection(); drawControls(); }
