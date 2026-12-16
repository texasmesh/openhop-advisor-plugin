'use strict';
/* Advisor page, part 6: the Settings tab's Context card. Mesh Lens (local, read-only) and
 * CoreScope (an outside server, off by default). The page owns config key `context` only:
 * saving re-reads the config and changes that key alone, like the companion card does.
 * The service validates the CoreScope address again on every use (C1, C8); the checks here are
 * there to explain a mistake before saving, not to be trusted. */

const CORESCOPE_INSTANCES = ['scope.txme.sh', 'analyzer.meshtexas.org'];
const CS_OTHER = 'other';
const CS_NOTICE = 'Advisor sends the public key of the repeater you review to this CoreScope server. Anyone running it could learn which repeater you\'re checking, and slow lookups appear on its public /api/perf page. The server also sees your public IP address. Nothing else is sent: no passwords, no keys of your own.';
const CS_ERRORS = {
  not_public: 'That address leads into a private network, so Advisor won’t contact it.',
  connect: 'Couldn’t connect to the server. Check the address, or try again later.',
  tls: 'The server’s secure connection couldn’t be verified (a certificate problem).',
  timeout: 'The server didn’t answer within 8 seconds. Try again later.',
  not_corescope: 'The server answered, but not like a CoreScope server. Check the address.',
  too_large: 'The server’s answer was too large to be a CoreScope reply.',
  not_found: 'The server has no CoreScope API at that address. Check the address.',
  invalid_url: 'The saved address isn’t a valid https server address. Pick a server and save.',
  budget: 'Tested too often. Wait 10 seconds between tests (at most 10 an hour).',
};

const CX = { draft: null, base: '', saving: false, saveMsg: null, urlErr: '', urlErred: false, test: { busy: false, ok: null, text: '' } };
const cxEls = {};

/* The saved config as the form shows it: {meshlens, csOn, pick, other}. */
function ctxForm(cfg) {
  const x = isObj(cfg && cfg.context) ? cfg.context : {};
  const cs = isObj(x.corescope) ? x.corescope : {};
  const url = typeof cs.url === 'string' ? cs.url.trim().slice(0, 300) : '';
  const host = checkCsUrl(url).host || '';
  const pick = CORESCOPE_INSTANCES.includes(host) ? host : url ? CS_OTHER : CORESCOPE_INSTANCES[0];
  return { meshlens: typeof x.meshlens === 'boolean' ? x.meshlens : true, csOn: cs.enabled === true, pick, other: pick === CS_OTHER ? url : '' };
}
/* An https server address with nothing but the host: no user, port, path, query or fragment.
 * URL() turns an international name into its A-label, which is what the service stores. */
function checkCsUrl(v) {
  v = String(v || '').trim();
  if (!v) return { err: 'Type the server’s address, starting with https://' };
  let u;
  try { u = new URL(v); } catch (_) { return { err: 'That isn’t a web address. Use the form https://scope.example.org' }; }
  if (u.protocol !== 'https:') return { err: 'Use an https:// address. Advisor only talks to CoreScope over a secure connection.' };
  if (u.username || u.password) return { err: 'Remove the user name or password from the address.' };
  if (u.port && u.port !== '443') return { err: 'Leave out the port: Advisor only uses the standard https port.' };
  if (u.pathname !== '/' || u.search || u.hash || /[?#]/.test(v)) return { err: 'Use the server’s address only, with nothing after the name (no /path, ? or #).' };
  const host = u.hostname.toLowerCase();
  if (host.startsWith('[') || /^[0-9.]+$/.test(host) || /^0x/i.test(host)) return { err: 'Use the server’s name, not an IP address.' };
  if (!instanceOf(host)) return { err: 'Use the server’s full name, like scope.example.org.' };
  return { url: 'https://' + host, host };
}
function ctxValue(d) {
  const url = d.pick === CS_OTHER ? checkCsUrl(d.other).url || '' : 'https://' + d.pick;
  return { meshlens: d.meshlens, corescope: { enabled: d.csOn, url } };
}
const ctxDirty = () => !!CX.draft && JSON.stringify(CX.draft) !== JSON.stringify(ctxForm(S.cfg));

// ---------------------------------------------------------------- actions
async function saveContext() {
  if (CX.saving || !CX.draft) return;
  if (CX.draft.pick === CS_OTHER) {
    const c = checkCsUrl(CX.draft.other);
    if (c.err) { CX.urlErr = c.err; CX.urlErred = true; drawContext(); cxEls.url.focus(); return; }
  }
  CX.saving = true; CX.saveMsg = null; drawContext();
  try {
    const c = await fetchConfig(true);
    c.context = ctxValue(CX.draft);
    await postConfig(c);
    const copy = JSON.parse(JSON.stringify(c));
    delete copy._cmd;
    S.cfg = copy;
    CX.test = { busy: false, ok: null, text: '' };
    CX.saveMsg = { ok: true, text: reviewActive() ? 'Saved. The review in progress keeps the settings it started with; the next one uses these.' : 'Saved. The next review uses these settings.' };
  } catch (e) {
    if (!e.auth) CX.saveMsg = { ok: false, text: 'Couldn’t save: ' + e.message };
  }
  CX.saving = false;
  await refreshRuntime();
  render();
}
function testError(msg) {
  const m = String(msg || '');
  const cat = Object.keys(CS_ERRORS).find((k) => new RegExp('\\b' + k + '\\b').test(m));
  return cat ? CS_ERRORS[cat] : 'The test failed: ' + (str(m, 200) || 'no reason given') + '.';
}
async function testCorescope() {
  if (CX.test.busy) return;
  CX.test = { busy: true, ok: null, text: '' }; drawContext();
  try {
    const r = await runCmd('corescope_test', {}, 30000);
    if (r.ok === false) throw Object.assign(new Error(str(r.error, 100)), { refused: true });
    const host = instanceOf(r.instance) || 'The server';
    const n = Number.isInteger(r.nodes) && r.nodes >= 0 ? r.nodes : null;
    CX.test = { busy: false, ok: true, text: n == null ? host + ' answered, but didn’t say how many nodes it knows.' : host + ' answered: it knows ' + n.toLocaleString() + ' nodes.' };
  } catch (e) {
    CX.test = { busy: false, ok: false, text: e.auth ? e.message : e.refused ? testError(e.message) : e.message };
  }
  drawContext();
}

// ---------------------------------------------------------------- view: build once, sync after
function switchRow(id, label, on) {
  const input = h('input', { type: 'checkbox', role: 'switch', id, class: 'switch', on: { change: on } });
  return [input, h('div', { class: 'switch-row' }, input, h('label', { for: id, text: label }))];
}
function initContext(root) {
  const setDraft = (k, v) => { CX.draft[k] = v; CX.saveMsg = null; if (!CX.test.busy) CX.test = { busy: false, ok: null, text: '' }; drawContext(); };
  let row;
  [cxEls.ml, row] = switchRow('cx-ml', 'Use Mesh Lens data', () => setDraft('meshlens', cxEls.ml.checked));
  cxEls.mlRow = row;
  [cxEls.cs, row] = switchRow('cx-cs', 'Get outside context from CoreScope', () => setDraft('csOn', cxEls.cs.checked));
  cxEls.csRow = row;
  cxEls.mlStatus = h('p', { class: 'ctx-status', id: 'cx-ml-st' });
  cxEls.csStatus = h('p', { class: 'ctx-status', id: 'cx-cs-st' });
  cxEls.ml.setAttribute('aria-describedby', 'cx-ml-hint cx-ml-st');
  cxEls.cs.setAttribute('aria-describedby', 'cx-cs-hint cx-cs-st cx-notice');
  cxEls.pick = h('select', { id: 'cx-inst', on: { change: () => { setDraft('pick', cxEls.pick.value); if (cxEls.pick.value === CS_OTHER) cxEls.url.focus(); } } },
    CORESCOPE_INSTANCES.map((i) => h('option', { value: i, text: i })), h('option', { value: CS_OTHER, text: 'Other (type an https address)…' }));
  cxEls.test = h('button', { type: 'button', 'aria-describedby': 'cx-test-why', on: { click: testCorescope } });
  cxEls.testWhy = h('p', { class: 'hint', id: 'cx-test-why' });
  cxEls.testOut = h('p', { class: 'result', role: 'status' });
  cxEls.url = h('input', { type: 'url', id: 'cx-url', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', maxlength: 300,
    placeholder: 'https://scope.example.org', 'aria-describedby': 'cx-url-hint cx-url-err',
    on: {
      input: () => { CX.draft.other = cxEls.url.value; CX.saveMsg = null; if (!CX.test.busy) CX.test = { busy: false, ok: null, text: '' }; if (CX.urlErred) CX.urlErr = checkCsUrl(cxEls.url.value).err || ''; drawContext(); },
      blur: () => { if (!cxEls.url.value.trim()) return; CX.urlErr = checkCsUrl(cxEls.url.value).err || ''; CX.urlErred = CX.urlErred || !!CX.urlErr; drawContext(); },
    } });
  cxEls.urlErr = h('p', { class: 'err', id: 'cx-url-err' });
  cxEls.urlField = h('div', { class: 'field' }, h('label', { for: 'cx-url', text: 'Server address' }), cxEls.url,
    h('p', { class: 'hint', id: 'cx-url-hint', text: 'https:// and the server’s name only.' }), cxEls.urlErr);
  cxEls.save = h('button', { type: 'button', class: 'primary', on: { click: saveContext } });
  cxEls.saveOut = h('p', { class: 'result', role: 'status' });
  cxEls.load = h('p', { class: 'muted', role: 'status', text: 'Loading Advisor’s settings…' });
  cxEls.err = h('div');
  cxEls.form = h('div', { class: 'ctx-form' },
    h('div', { class: 'ctx-opt' }, cxEls.mlRow,
      h('p', { class: 'hint ctx-indent', id: 'cx-ml-hint', text: 'Local and read-only: positions, path-ID collisions and advert history from Mesh Lens on this repeater.' }),
      cxEls.mlStatus),
    h('div', { class: 'ctx-opt' }, cxEls.csRow,
      h('p', { class: 'hint ctx-indent', id: 'cx-cs-hint', text: 'Off unless you turn it on. CoreScope collects what community observers hear; Advisor asks one server about the repeater you review, at most 6 lookups a review.' }),
      cxEls.csStatus,
      h('div', { class: 'ctx-indent' },
        h('div', { class: 'field' }, h('label', { for: 'cx-inst', text: 'CoreScope server' }), h('div', { class: 'row cs-row' }, cxEls.pick, cxEls.test)),
        cxEls.urlField, cxEls.testWhy, cxEls.testOut,
        h('div', { class: 'note warn', id: 'cx-notice' }, h('strong', { class: 'note-title', text: 'What the CoreScope server learns' }), h('p', { class: 'small', text: CS_NOTICE })))),
    h('div', { class: 'actions ctx-save' }, cxEls.save, cxEls.saveOut));
  root.append(h('section', { class: 'panel', 'aria-labelledby': 'h-ctx' },
    h('h2', { class: 'display panel-title', id: 'h-ctx', text: 'Context' }),
    h('p', { class: 'panel-lead measure', text: 'Extra sources Advisor can use next to what the repeater itself reports. Every fact is tagged with where it came from, and the repeater’s own data wins when they disagree.' }),
    cxEls.load, cxEls.err, cxEls.form));
}

const agoShort = (t) => { const d = repeaterNow() - t; return d >= 0 && d < 60 ? Math.round(d) + ' s ago' : ago(t); };
const ctxLine = (cls, glyph, text) => [h('span', { class: 'st-icon st-' + cls, 'aria-hidden': 'true', text: glyph }), h('span', { text })];
function mlStatus(saved) {
  const cs = isObj(S.rt && S.rt.context_status) ? S.rt.context_status : {};
  const st = isObj(cs.meshlens) ? cs.meshlens : null;
  if (!saved.meshlens) return ctxLine('skip', '–', 'Off: reviews don’t read Mesh Lens.');
  if (!st) return ctxLine('skip', '…', 'Looking for Mesh Lens…');
  const at = toEpoch(st.updated_at), detail = str(st.detail, 60);
  if (st.state === 'used') return ctxLine('ok', '✓', 'Found' + (at ? ', updated ' + agoShort(at) : '') + (detail ? ' (' + detail + ')' : '') + '.');
  if (st.state === 'not_installed') return ctxLine('skip', '–', 'Mesh Lens isn’t installed on this repeater. Reviews go ahead without it.');
  if (st.state === 'stale') return ctxLine('warn', '!', 'Found, but its data is old' + (at ? ' (last updated ' + ago(at) + ')' : '') + '. Check that Mesh Lens is running.');
  if (st.state === 'invalid') return ctxLine('warn', '!', 'Found, but Advisor couldn’t read its data' + (detail ? ' (' + detail + ')' : '') + '.');
  return ctxLine('skip', '…', 'Turning on: the service checks for Mesh Lens within a minute.');
}
function csStatus(saved) {
  const cs = isObj(S.rt && S.rt.context_status) ? S.rt.context_status : {};
  const st = isObj(cs.corescope) ? cs.corescope : null;
  if (!saved.csOn) return ctxLine('skip', '–', 'Off: Advisor doesn’t contact any outside server.');
  if (st && st.state === 'configured') {
    // C8: when the server last changed, so a change nobody here made stands out.
    const at = toEpoch(st.changed_at);
    return ctxLine('ok', '✓', 'On: reviews ask ' + (instanceOf(st.instance) || 'the saved server') + '.' + (at ? ' Server set ' + ago(at) + ' (' + when(at) + ').' : ''));
  }
  if (st && st.state === 'invalid') return ctxLine('bad', '!', CS_ERRORS.invalid_url);
  return ctxLine('skip', '…', 'Turning on…');
}

function drawContext() {
  if (!cxEls.form) return;
  const ready = !!S.cfg;
  cxEls.load.hidden = ready || !!S.cfgError;
  paint(cxEls.err, [!ready && S.cfgError], () => (!ready && S.cfgError ? note('bad', 'Couldn’t load Advisor’s settings', S.cfgError) : null));
  cxEls.form.hidden = !ready;
  if (!ready) return;
  const saved = ctxForm(S.cfg), base = JSON.stringify(saved);
  // Follow the saved config until the reader starts changing things.
  if (!CX.draft || (CX.base !== base && !ctxDirty())) { CX.draft = Object.assign({}, saved); CX.urlErr = ''; CX.urlErred = false; }
  CX.base = base;
  const d = CX.draft, dirty = ctxDirty();
  cxEls.ml.checked = d.meshlens;
  cxEls.cs.checked = d.csOn;
  if (cxEls.pick.value !== d.pick) cxEls.pick.value = d.pick;
  if (document.activeElement !== cxEls.url && cxEls.url.value !== d.other) cxEls.url.value = d.other;
  cxEls.urlField.hidden = d.pick !== CS_OTHER;
  cxEls.urlErr.textContent = CX.urlErr;
  if (CX.urlErr) cxEls.url.setAttribute('aria-invalid', 'true'); else cxEls.url.removeAttribute('aria-invalid');
  for (const el of [cxEls.ml, cxEls.cs, cxEls.pick, cxEls.url]) el.disabled = CX.saving;

  paint(cxEls.mlStatus, [saved.meshlens, S.rt && S.rt.context_status && S.rt.context_status.meshlens, Math.floor(repeaterNow() / 5)], () => mlStatus(saved));
  paint(cxEls.csStatus, [saved.csOn, S.rt && S.rt.context_status && S.rt.context_status.corescope, Math.floor(repeaterNow() / 60)], () => csStatus(saved));

  // Test asks the service about the SAVED server, so it waits for unsaved changes.
  const savedUrl = saved.pick === CS_OTHER ? checkCsUrl(saved.other).url : 'https://' + saved.pick;
  const why = CX.test.busy ? '' : dirty ? 'Save first: Test checks the saved server.' : !saved.csOn ? 'Turn CoreScope on and save to test it.' : !savedUrl ? 'Save a valid server address first.' : !running() ? 'The Advisor service isn’t running.' : '';
  cxEls.test.disabled = CX.test.busy || !!why;
  cxEls.test.setAttribute('aria-busy', CX.test.busy ? 'true' : 'false');
  cxEls.test.textContent = CX.test.busy ? 'Testing…' : 'Test';
  cxEls.testWhy.textContent = why || (CX.test.busy || CX.test.text ? '' : 'Asks the saved server how many nodes it knows. No repeater key is sent.');
  cxEls.testOut.textContent = CX.test.text;
  cxEls.testOut.className = 'result' + (CX.test.ok === true ? ' ok' : CX.test.ok === false ? ' bad' : '');

  cxEls.save.disabled = CX.saving || !dirty;
  cxEls.save.setAttribute('aria-busy', CX.saving ? 'true' : 'false');
  cxEls.save.textContent = CX.saving ? 'Saving…' : 'Save context settings';
  cxEls.saveOut.textContent = CX.saveMsg ? CX.saveMsg.text : dirty && !CX.saving ? 'You have unsaved changes.' : '';
  cxEls.saveOut.className = 'result' + (CX.saveMsg ? (CX.saveMsg.ok ? ' ok' : ' bad') : ' muted');
}
