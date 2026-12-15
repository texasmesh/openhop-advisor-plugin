'use strict';
/* Advisor page, part 6: the History tab. Repeaters come from the names Advisor remembers
 * (runtime pins); their saved reviews from `_cmd history`, one report from `_cmd report`,
 * drawn by the same renderer as the Review tab. Forget and Forget all delete saved data (A14). */

const HV = { pubkey: '', list: null, listErr: '', loading: false, openId: '', report: null, reportErr: '', opening: '' };
const hvEls = {};

async function loadHistory() {
  const pk = HV.pubkey;
  if (!pk) return;
  HV.loading = true; HV.listErr = ''; drawHistory();
  try {
    const r = await runCmd('history', { pubkey: pk }, 20000);
    if (HV.pubkey !== pk) return;
    HV.list = (Array.isArray(r.reviews) ? r.reviews : []).filter((x) => isObj(x) && typeof x.review_id === 'string').slice(0, 50);
  } catch (e) {
    if (HV.pubkey === pk && !e.auth) HV.listErr = e.message;
  } finally {
    if (HV.pubkey === pk) HV.loading = false;
    drawHistory();
  }
}
async function openReport(id) {
  HV.opening = id; HV.reportErr = ''; drawHistory();
  try {
    const r = await runCmd('report', { review_id: id }, 20000);
    HV.openId = id; HV.report = isObj(r.report) ? r.report : null;
    if (!HV.report) HV.reportErr = 'The saved report was empty.';
  } catch (e) {
    if (!e.auth) { HV.openId = id; HV.report = null; HV.reportErr = e.message; }
  }
  HV.opening = '';
  drawHistory();
  const t = document.getElementById('h-hist-report');
  if (t) { t.scrollIntoView({ block: 'start', behavior: 'smooth' }); t.focus({ preventScroll: true }); }
}
function pickRepeater(pk) {
  HV.pubkey = pk; HV.list = null; HV.listErr = ''; HV.openId = ''; HV.report = null; HV.reportErr = '';
  drawHistory();
  if (pk) loadHistory();
}
async function forgetOne() {
  const name = [...pins()].find(([, k]) => k === HV.pubkey);
  const label = name ? name[0] : HV.pubkey.slice(0, 8);
  if (!(await confirmDialog({ title: 'Forget ' + label + '?', confirm: 'Forget this repeater', danger: true,
    body: ['Deletes Advisor’s saved reviews of ' + label + ' and the key it remembers for that name. The repeater itself isn’t changed.',
      'Afterwards Advisor can’t warn you if a different repeater turns up using this name.'] }))) return;
  try {
    await runCmd('forget', { pubkey: HV.pubkey }, 20000);
    toast('Forgot ' + label + '.');
    pickRepeater('');
  } catch (e) { if (!e.auth) toast('Couldn’t forget ' + label + ': ' + e.message, true); }
  await refreshRuntime(); render();
}
async function forgetAll() {
  if (!(await confirmDialog({ title: 'Forget every repeater?', confirm: 'Forget all', danger: true,
    body: 'Deletes every saved review and every remembered repeater key. Repeaters themselves aren’t changed.' }))) return;
  try {
    await runCmd('forget_all', {}, 20000);
    toast('All saved reviews deleted.');
    pickRepeater('');
  } catch (e) { if (!e.auth) toast('Couldn’t forget everything: ' + e.message, true); }
  await refreshRuntime(); render();
}

function initHistory(root) {
  hvEls.select = h('select', { id: 'hv-pick', on: { change: () => pickRepeater(hvEls.select.value) } });
  hvEls.body = h('div', { class: 'stack' });
  hvEls.top = h('div');
  hvEls.report = h('div');
  root.append(h('section', { class: 'panel', 'aria-labelledby': 'h-hist' },
    h('h2', { class: 'display panel-title', id: 'h-hist', text: 'History' }),
    h('p', { class: 'panel-lead', text: 'Reviews Advisor has saved on this repeater, newest first. Up to 20 per repeater.' }),
    hvEls.top, hvEls.body), hvEls.report);
}

const CHIP = { problem: ['problem', 'problems'], check: ['worth checking', 'worth checking'], unknown: ['without enough data', 'without enough data'], fine: ['fine', 'fine'] };
function countChips(counts) {
  counts = isObj(counts) ? counts : {};
  return h('span', { class: 'chips' }, SEV_KEYS.filter((k) => Number.isInteger(counts[k]) && counts[k] > 0)
    .map((k) => h('span', { class: 'chip ' + SEV[k].cls }, h('span', { class: 'sev-icon', 'aria-hidden': 'true', text: SEV[k].icon }), plural(counts[k], CHIP[k][0], CHIP[k][1]))));
}

function drawHistory() {
  if (!hvEls.select) return;
  const p = [...pins()].sort((a, b) => a[0].localeCompare(b[0]));
  if (HV.pubkey && !p.some(([, k]) => k === HV.pubkey)) { HV.pubkey = ''; HV.list = null; HV.report = null; HV.openId = ''; }
  paint(hvEls.top, [p, !!S.rt], () => {
    if (!p.length) {
      return h('div', { class: 'empty' }, h('p', { class: 'empty-title', text: S.rtState === 'ok' ? 'No saved reviews yet' : 'Loading…' }),
        S.rtState === 'ok' ? [h('p', { class: 'muted', text: 'Each review you run is saved here, so you can see what changed next time.' }),
          h('button', { type: 'button', class: 'primary', text: 'Review a repeater', on: { click: () => showTab('review') } })] : null);
    }
    rebuild(hvEls.select, h('option', { value: '', text: 'Choose a repeater…' }), p.map(([name, pk]) => h('option', { value: pk, text: name + ' (' + pk.slice(0, 8) + ')' })));
    hvEls.select.value = HV.pubkey;
    return h('div', { class: 'field' }, h('label', { for: 'hv-pick', text: 'Repeater' }), hvEls.select);
  });
  hvEls.select.value = HV.pubkey;
  hvEls.select.disabled = !!HV.opening;

  paint(hvEls.body, [p.length, HV.pubkey, HV.list, HV.listErr, HV.loading, HV.opening, HV.openId], () => {
    if (!p.length) return null;
    const danger = h('div', { class: 'setting danger-zone' },
      h('div', {}, h('h3', { class: 'setting-title', text: 'Delete saved data' }), h('p', { class: 'hint', text: 'Only Advisor’s own records. Nothing on the mesh changes.' })),
      h('div', { class: 'actions' }, HV.pubkey ? h('button', { type: 'button', class: 'danger', text: 'Forget this repeater', on: { click: forgetOne } }) : null,
        h('button', { type: 'button', class: 'danger', text: 'Forget all', on: { click: forgetAll } })));
    if (!HV.pubkey) return [h('p', { class: 'muted', text: 'Choose a repeater to see its reviews.' }), danger];
    let list;
    if (HV.loading && !HV.list) list = h('p', { class: 'muted', role: 'status', text: 'Loading reviews…' });
    else if (HV.listErr) list = note('bad', 'Couldn’t load the reviews', HV.listErr, h('button', { type: 'button', text: 'Try again', on: { click: loadHistory } }));
    else if (!HV.list || !HV.list.length) list = h('p', { class: 'muted', text: 'No saved reviews of this repeater.' });
    else {
      list = h('ul', { class: 'hist' }, HV.list.map((x) => {
        const id = str(x.review_id, 40), opening = HV.opening === id, isOpen = HV.openId === id;
        const meta = [windowLabel(x.window_s) && windowLabel(x.window_s) + ' window', ROLE_LABEL[x.role] && 'as ' + ROLE_LABEL[x.role], str(x.fw, 30) && 'firmware ' + str(x.fw, 30)].filter(Boolean).join(' · ');
        return h('li', { class: 'hist-row' + (isOpen ? ' on' : '') },
          h('div', { class: 'hist-main' }, h('strong', { text: when(x.finished_at) || 'Unknown time' }), h('span', { class: 'hint inline', text: meta }), countChips(x.counts)),
          h('button', { type: 'button', disabled: !!HV.opening, 'aria-busy': opening ? 'true' : null, 'aria-label': 'Open the review from ' + (when(x.finished_at) || id),
            text: opening ? 'Opening…' : isOpen ? 'Showing' : 'Open', on: { click: () => openReport(id) } }));
      }));
    }
    return [list, danger];
  });

  paint(hvEls.report, [HV.openId, HV.reportErr, HV.report && str(HV.report.review_id, 40)], () => {
    if (!HV.openId) return null;
    const row = (HV.list || []).find((x) => x.review_id === HV.openId) || {};
    const meta = [windowLabel(row.window_s) && windowLabel(row.window_s) + ' window', ROLE_LABEL[row.role] && 'as ' + ROLE_LABEL[row.role]].filter(Boolean).join(' · ');
    return h('section', { class: 'panel', 'aria-labelledby': 'h-hist-report' },
      h('h2', { class: 'display panel-title', id: 'h-hist-report', tabindex: '-1', text: 'Saved report' }),
      HV.reportErr ? note('bad', 'Couldn’t open this report', HV.reportErr) : renderReport(HV.report, { prefix: 'hv', meta }));
  });
}
