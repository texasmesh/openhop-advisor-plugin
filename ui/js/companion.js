'use strict';
/* Advisor page, part 4: the Companion tab. Connect, Rotate key and Remove through openHop's
 * identity API, adapted from OpenBot's page. openHop starts a new companion at once, but a
 * deleted one keeps its port until openHop restarts, so every new companion gets a port nobody
 * used since then (setup.retired). A Remove that fails stays listed, with Retry.
 * A4: the companion must listen on 127.0.0.1 only. That is checked on openHop's own listing
 * after Connect and on every load; anything else blocks reviews. */

const LOOPBACK = '127.0.0.1';
const isLocalHost = (host) => ['127.0.0.1', 'localhost', '::1', ''].includes(String(host || '').trim());
const compPort = (c) => Number(isObj(c.settings) ? c.settings.tcp_port : NaN);

// ---------------------------------------------------------------- config (only our keys)
async function loadConfig() {
  try { S.cfg = await fetchConfig(false); S.cfgError = ''; } catch (e) { if (!e.auth) S.cfgError = e.message; }
}
function compCfg() {
  const c = isObj(S.cfg && S.cfg.companion) ? S.cfg.companion : {};
  return { name: str(c.name, 64), host: typeof c.host === 'string' ? c.host : LOOPBACK, port: Number.isInteger(c.port) ? c.port : 0 };
}
/* setup as it stands: ports freed by an openHop restart, and failed removes whose companion is
 * gone, are left out. */
function readSetup(c) {
  const raw = isObj(c && c.setup) ? c.setup : {};
  const retired = (Array.isArray(raw.retired) ? raw.retired : []).filter((r) => isObj(r) && Number.isInteger(r.port)
    && !(S.ident.started && typeof r.at === 'number' && r.at < S.ident.started));
  const failed = (Array.isArray(raw.remove_failed) ? raw.remove_failed : []).filter((f) => isObj(f) && typeof f.name === 'string'
    && (!S.ident.list || S.ident.list.some((x) => x.name === f.name)));
  return { retired, remove_failed: failed };
}
/* Re-read the saved config, change only companion and setup, save. Other keys, and a _cmd the
 * service hasn't picked up yet, survive. */
async function saveOwn(mutate) {
  const c = await fetchConfig(true);
  c.companion = isObj(c.companion) ? c.companion : { name: '', host: LOOPBACK, port: 0 };
  c.setup = readSetup(c);
  await mutate(c);
  await postConfig(c);
  const copy = JSON.parse(JSON.stringify(c));
  delete copy._cmd;
  S.cfg = copy;
}

// ---------------------------------------------------------------- openHop's companions
async function loadIdentities() {
  try {
    const r = await api('GET', API_IDENTITIES);
    const list = isObj(r.data) && Array.isArray(r.data.configured_companions) ? r.data.configured_companions : [];
    S.ident.list = list.filter((c) => isObj(c) && typeof c.name === 'string').slice(0, 200);
    S.ident.error = '';
  } catch (e) {
    if (!e.auth) S.ident.error = e.message;
  }
  try {
    const r = await api('GET', API_STATS);
    const st = isObj(r.stats) ? r.stats : isObj(r.data) ? r.data : r;
    if (typeof st.uptime_seconds === 'number') S.ident.started = Date.now() / 1000 - st.uptime_seconds;
  } catch (_) { /* only frees held ports sooner */ }
}
function ourCompanion() {
  const c = compCfg();
  if (!S.ident.list || !isLocalHost(c.host) || !c.port) return null;
  return S.ident.list.find((x) => compPort(x) === c.port) || null;
}
const bindOf = (c) => (isObj(c && c.settings) && typeof c.settings.bind_address === 'string' ? c.settings.bind_address : '');
/* remote (config points off this repeater), error, loading, none, open (A4 failed) or ours. */
function compState() {
  if (!S.cfg) return S.cfgError ? 'error' : 'loading';
  if (!isLocalHost(compCfg().host)) return 'remote';
  if (S.ident.error) return 'error';
  if (!S.ident.list) return 'loading';
  const ours = ourCompanion();
  if (!ours) return 'none';
  return bindOf(ours) === LOOPBACK ? 'ours' : 'open';
}
/* For the Review tab: may a review start, and if not, why. */
function companionReady() {
  const s = compState();
  if (s === 'ours') return { ok: true };
  if (s === 'loading') return { ok: false, why: "Checking Advisor's companion…" };
  if (s === 'open') return { ok: false, why: "Advisor's companion accepts connections from other machines. Fix it on the Companion tab before reviewing.", tab: true };
  if (s === 'error') return { ok: false, why: "Couldn't check Advisor's companion. See the Companion tab.", tab: true };
  return { ok: false, why: 'Set up Advisor’s companion first.', tab: true };
}

function freePort() {
  const used = new Set([...(S.ident.list || []).map(compPort), ...readSetup(S.cfg).retired.map((r) => r.port)]);
  for (let p = 5001; p < 5100; p++) if (!used.has(p)) return p;
  throw new Error('No free port from 5001 to 5099. Restart openHop to free the ports of removed companions.');
}
function freeName(base) {
  const names = new Set((S.ident.list || []).map((c) => c.name));
  base = String(base || 'Advisor').replace(/-\d+$/, '');
  if (!names.has(base)) return base;
  for (let i = 2; ; i++) if (!names.has(base + '-' + i)) return base + '-' + i;
}
async function createCompanion(name) {
  const port = freePort(), want = freeName(name);
  const r = await api('POST', API_CREATE_ID, { name: want, type: 'companion',
    settings: { node_name: 'Advisor', tcp_port: port, bind_address: LOOPBACK } });
  return { port, name: str(isObj(r.data) && r.data.name, 64) || want, later: /restart required/i.test(str(r.message, 300)) };
}
/* Delete a companion; a failure is recorded in setup.remove_failed (shown with Retry). */
async function removeCompanion(c, name, port) {
  try {
    const r = await api('DELETE', API_DELETE_ID + '?name=' + encodeURIComponent(name) + '&type=companion');
    c.setup.remove_failed = c.setup.remove_failed.filter((f) => f.name !== name);
    c.setup.retired.push({ port, at: Date.now() / 1000 });
    return { ok: true, later: /restart required/i.test(str(r.message, 300)) };
  } catch (e) {
    if (e.auth) throw e;
    c.setup.remove_failed = c.setup.remove_failed.filter((f) => f.name !== name).concat([{ name, port, error: str(e.message, 200), at: Date.now() / 1000 }]);
    return { ok: false, error: e.message };
  }
}
async function removeAndRecord(name, port) {
  let res;
  await saveOwn(async (c) => { res = await removeCompanion(c, name, port); });
  return res;
}
/* A4 after create: read openHop's list again and check the new companion's bind address. */
async function verifyBind(port) {
  await loadIdentities();
  const c = (S.ident.list || []).find((x) => compPort(x) === port);
  return c ? bindOf(c) === LOOPBACK : null;
}

// ---------------------------------------------------------------- actions
/* A17: while Advisor may still be an admin somewhere, changing its key strands that access. */
async function ledgerSecondConfirm(verb) {
  const names = ledgerPending().map((e) => str(e.name, 32) || hex64(e.pubkey).slice(0, 8));
  if (!names.length) return true;
  return confirmDialog({ title: 'Advisor may still be an admin on ' + names.join(', '), danger: true, confirm: verb + ' anyway',
    body: ['Advisor removes its own admin access with its current key. After you ' + verb.toLowerCase() + ', it can’t do that any more, and you’d have to run the setperm command from the banner on each repeater yourself.',
      'Try “Retry now” in the banner first.'] });
}
async function compAction(label, fn) {
  if (S.ident.busy) return;
  S.ident.busy = label; drawCompanion();
  try { await fn(); } catch (e) { if (!e.auth) toast(label + ' failed: ' + e.message, true); }
  S.ident.busy = '';
  await loadIdentities();
  render();
}
async function doConnect() {
  await loadIdentities();
  const made = await createCompanion('Advisor');
  await saveOwn((c) => { c.companion = { name: made.name, host: LOOPBACK, port: made.port }; });
  if (made.later) { toast('Companion ' + made.name + ' created. openHop must restart before Advisor can use it.'); return; }
  const ok = await verifyBind(made.port);
  if (ok === false) toast('Companion ' + made.name + ' was created, but openHop reports it accepts connections from other machines. Reviews stay off until that is fixed.', true);
  else toast('Companion ' + made.name + ' created on port ' + made.port + '. You can start a review.');
}
async function doRotate() {
  const old = ourCompanion();
  if (!old) return;
  if (!(await confirmDialog({ title: 'Give Advisor a new key?', confirm: 'Rotate key', danger: true,
    body: 'Advisor moves to a new companion with a new key, and the old one is deleted. Repeaters that gave the old key access keep that entry until you remove it with setperm.' }))) return;
  if (!(await ledgerSecondConfirm('Rotate key'))) return;
  await loadIdentities();
  const made = await createCompanion(old.name);
  if (made.later) { toast('The new companion needs an openHop restart before it works. Advisor stays on the old one; remove ' + made.name + ' or restart openHop and rotate again.', true); return; }
  await saveOwn((c) => { c.companion = { name: made.name, host: LOOPBACK, port: made.port }; });
  const res = await removeAndRecord(old.name, compPort(old));
  const ok = await verifyBind(made.port);
  if (ok === false) toast('New key in use, but openHop reports the new companion accepts connections from other machines. Reviews stay off until that is fixed.', true);
  else toast(res.ok ? 'New key in use. The old companion ' + old.name + ' is removed.' : 'New key in use, but removing ' + old.name + ' failed: ' + res.error, !res.ok);
}
async function doRemove() {
  const old = ourCompanion() || (S.ident.list || []).find((x) => compPort(x) === compCfg().port);
  if (!old) return;
  if (!(await confirmDialog({ title: 'Remove Advisor’s companion ' + str(old.name, 64) + '?', confirm: 'Remove companion', danger: true,
    body: 'Its key is deleted for good and Advisor can’t review until you connect again. Saved reviews are kept.' }))) return;
  if (!(await ledgerSecondConfirm('Remove'))) return;
  await saveOwn((c) => { c.companion = { name: '', host: LOOPBACK, port: 0 }; });
  const res = await removeAndRecord(old.name, compPort(old));
  toast(res.ok ? 'Removed ' + str(old.name, 64) + (res.later ? '. openHop frees its port when it restarts.' : '.') : 'Remove failed: ' + res.error, !res.ok);
}
async function doRetryRemove(f) {
  const res = await removeAndRecord(f.name, f.port);
  toast(res.ok ? 'Removed ' + str(f.name, 64) + '.' : 'Still failing: ' + res.error, !res.ok);
}

// ---------------------------------------------------------------- view
const COMP_RT = {
  unset: ['Not set up', ''], idle: ['Idle', 'ok'], connecting: ['Connecting', 'warn'],
  connected: ['Connected', 'ok'], error: ['Error', 'bad'],
};
function compButton(text, fn, cls, extraDisabled) {
  const mine = S.ident.busy === text;
  return h('button', { type: 'button', class: cls || '', 'aria-busy': mine ? 'true' : null, disabled: !!S.ident.busy || !!extraDisabled,
    text: mine ? text + '…' : text, on: { click: () => compAction(text, fn) } });
}
function drawCompanion() {
  const box = els.companion;
  if (!box) return;
  const state = compState(), ours = ourCompanion(), setup = readSetup(S.cfg), ledger = ledgerPending();
  const rc = rtObj('companion'), busyReview = reviewActive();
  const sig = [state, S.ident.busy, S.ident.error, S.cfgError, ours, compCfg(), setup, ledger.map((e) => e.pubkey), rc.state, rc.error, advisorKey(), busyReview];
  paint(box, sig, () => {
    let main;
    if (state === 'loading') main = h('p', { class: 'muted', role: 'status', text: 'Checking openHop’s companions…' });
    else if (state === 'error') {
      main = [note('bad', 'Couldn’t read openHop’s companions', S.ident.error || S.cfgError || 'Unknown error.'),
        h('div', { class: 'actions gap-top' }, compButton('Try again', async () => { await loadConfig(); }))];
    } else if (state === 'remote') {
      const c = compCfg();
      main = [note('bad', 'Advisor is set to a companion on another machine', 'It points at ' + str(c.host, 64) + ':' + c.port + '. Advisor only uses a companion on this repeater, so reviews are off. Connect makes a local one.'),
        h('div', { class: 'actions gap-top' }, compButton('Connect', doConnect, 'primary'))];
    } else if (state === 'none') {
      main = [h('p', { class: 'measure' }, 'Advisor needs its own companion on this repeater to talk to the mesh. ',
        h('strong', { text: 'Connect' }), ' creates one named Advisor that only programs on this repeater can reach (127.0.0.1), on a free port. It never advertises itself.'),
      compCfg().port ? h('p', { class: 'hint', text: 'The companion Advisor used before (port ' + compCfg().port + ') is no longer in openHop.' }) : null,
      h('div', { class: 'actions gap-top' }, compButton('Connect', doConnect, 'primary', busyReview))];
    } else {
      const bind = bindOf(ours) || 'not reported';
      const [rtLabel, rtCls] = COMP_RT[rc.state] || ['Unknown', ''];
      const key = hex64(ours.public_key) || advisorKey();
      main = [
        state === 'open' ? note('bad', 'This companion accepts connections from other machines',
          'openHop reports it listening on ' + str(bind, 64) + ', not 127.0.0.1, so another computer could connect and act as Advisor. Reviews are off. Remove it, then Connect to make a new one.') : null,
        facts([
          ['Name', str(ours.name, 64)],
          ['Status', h('span', {}, h('span', { class: 'pill ' + rtCls, text: rtLabel }), rc.state === 'idle' ? h('span', { class: 'hint inline', text: ' Connects only during a review.' }) : null)],
          rc.state === 'error' && str(rc.error, 300) ? ['Last error', str(rc.error, 300)] : null,
          ['Port', String(compPort(ours))],
          ['Listens on', h('span', { class: state === 'open' ? 'bad' : '' }, str(bind, 64), state === 'open' ? ' (not this repeater only)' : ' (this repeater only)')],
          ['Advisor’s key', key ? keyWithCopy(key, 'Advisor’s public key') : 'not reported'],
        ]),
        ledger.length ? note('warn', 'Advisor may still be an admin on ' + plural(ledger.length, 'repeater', 'repeaters'),
          'Rotating the key or removing the companion now means Advisor can’t remove that access itself. Use “Retry now” in the banner first.') : null,
        h('div', { class: 'setting' },
          h('div', {}, h('h3', { class: 'setting-title', text: 'Rotate key' }), h('p', { class: 'hint', text: 'Gives Advisor a new identity on the mesh. The old companion is deleted.' })),
          compButton('Rotate key', doRotate, '', busyReview)),
        h('div', { class: 'setting danger-zone' },
          h('div', {}, h('h3', { class: 'setting-title', text: 'Remove the companion' }), h('p', { class: 'hint', text: 'Deletes Advisor’s key for good. Connect makes a new one. Saved reviews are kept.' })),
          compButton('Remove', doRemove, 'danger', busyReview)),
        busyReview ? h('p', { class: 'hint', text: 'Rotate and Remove are available when the review in progress ends.' }) : null,
      ];
    }
    return panel('h-comp', 'Companion', 'The identity Advisor uses to log in to repeaters over the mesh, run by openHop on this repeater.',
      main,
      setup.remove_failed.map((f) => h('div', { class: 'note bad' }, h('strong', { class: 'note-title', text: 'Couldn’t remove ' + str(f.name, 64) }),
        h('p', { class: 'small', text: str(f.error, 200) }), compButton('Retry', () => doRetryRemove(f)))),
      setup.retired.length ? h('p', { class: 'hint gap-top', text: 'Held until openHop restarts (removed companions): port ' + setup.retired.map((r) => r.port).join(', ') + '.' }) : null);
  });
}
