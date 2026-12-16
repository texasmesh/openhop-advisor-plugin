'use strict';
/* Advisor page, part 4: the report renderer, shared by the Review and History tabs. Findings are
 * grouped by the learned board's topics (live.js), so the board turns into the report in place.
 * A report's text comes from the service, partly derived from what the repeater said over the
 * mesh, so all of it is bounded with str() and goes in as text. */

const SEV = {
  problem: { label: 'Problem', icon: '!', cls: 'sev-problem' },
  check: { label: 'Worth checking', icon: '?', cls: 'sev-check' },
  unknown: { label: 'Not enough data', icon: '–', cls: 'sev-unknown' },
  fine: { label: 'Fine', icon: '✓', cls: 'sev-fine' },
};
const SEV_KEYS = ['problem', 'check', 'unknown', 'fine'];
const sevOf = (v) => (SEV[v] ? v : 'unknown');
/* Colour is never the only signal: every tag has an icon and a word. */
const sevTag = (sev) => {
  const s = SEV[sevOf(sev)];
  return h('span', { class: 'sev ' + s.cls }, h('span', { class: 'sev-icon', 'aria-hidden': 'true', text: s.icon }), s.label);
};
/* Commands are made by the service from fixed templates (A10); the page still only offers to
 * copy something that looks like a plain CLI line. */
const CMD_OK = /^[a-z][a-z0-9 .,_-]{0,63}$/;

function cleanFindings(list) {
  return (Array.isArray(list) ? list : []).filter(isObj).slice(0, 100).map((f) => ({
    id: str(f.id, 40).replace(/[^a-z0-9-]/gi, ''),
    severity: sevOf(f.severity),
    title: str(f.title, 120) || 'Untitled finding',
    meaning: str(f.meaning, 1200),
    evidence: (Array.isArray(f.evidence) ? f.evidence : []).map((e) => str(e, 300)).filter(Boolean).slice(0, 20),
    commands: (Array.isArray(f.commands) ? f.commands : []).map((c) => str(c, 80)).filter((c) => CMD_OK.test(c)).slice(0, 8),
    heuristic: f.heuristic === true,
    basis: str(f.basis, 300),
    sources: cleanSources(f.sources),
    remote: meshText(f.remote, 160),
  }));
}
function countBy(findings) {
  const c = { problem: 0, check: 0, unknown: 0, fine: 0 };
  for (const f of findings) c[f.severity]++;
  return c;
}

/* Which board topic a finding belongs to; `data` and anything unknown get their own groups. */
const FINDING_TOPIC = {
  radio: ['noise-floor', 'decode-errors', 'radio-saved'],
  traffic: ['channel-load', 'tx-load', 'tx-queue', 'err-flags', 'busy-wait'],
  links: ['neighbours', 'link-margin', 'colocated', 'link-distance', 'link-asymmetry', 'heard-trend'],
  settings: ['txdelay', 'direct-txdelay', 'rxdelay', 'flood-max', 'flood-advert', 'duty-cycle', 'loop-detect', 'agc', 'repeat', 'permissions'],
  path_ids: ['prefix-collision', 'path-id'],
  power_clock: ['battery', 'clock', 'firmware', 'advert-history'],
};
const topicOfFinding = (id) => Object.keys(FINDING_TOPIC).find((t) => FINDING_TOPIC[t].includes(id)) || (id === 'data' ? 'data' : 'other');
const GROUPS = [...TOPIC_IDS, 'data', 'other'];
const GROUP_LABEL = Object.assign({ data: 'Data', other: 'Other' }, TOPIC_LABEL);

function findingCard(f, prefix, csHost) {
  return h('article', { class: 'finding ' + SEV[f.severity].cls, id: prefix + f.id, tabindex: '-1', 'aria-labelledby': prefix + f.id + '-t' },
    h('div', { class: 'finding-tags' }, sevTag(f.severity),
      f.heuristic ? badge('Rule of thumb', 'badge-rule', 'A judgement threshold, not a hard limit from the firmware') : null,
      f.sources.map((s) => sourceChip(s, csHost))),
    h('h3', { class: 'finding-title', id: prefix + f.id + '-t', text: f.title }),
    f.remote ? h('p', { class: 'remote-line' }, h('span', { class: 'muted', text: 'Names as reported: ' }), h('span', { class: 'remote', text: f.remote })) : null,
    f.meaning ? h('p', { class: 'finding-meaning', text: f.meaning }) : null,
    f.evidence.length ? h('ul', { class: 'evidence', 'aria-label': 'What Advisor saw' }, f.evidence.map((e) => h('li', { text: e }))) : null,
    f.commands.length ? h('div', { class: 'cmds' }, h('p', { class: 'cmds-label', text: f.commands.length === 1 ? 'Command to run on the repeater' : 'Commands to run on the repeater' }),
      f.commands.map((c) => copyRow(c))) : null,
    f.basis ? h('p', { class: 'basis', text: 'Based on: ' + f.basis }) : null);
}

/* One topic: what needs attention first (worst first), the fine ones folded away. */
function topicGroup(g, list, prefix, csHost) {
  const order = (f) => SEV_KEYS.indexOf(f.severity);
  const open = list.filter((f) => f.severity !== 'fine').sort((a, b) => order(a) - order(b));
  const fine = list.filter((f) => f.severity === 'fine');
  const c = countBy(list);
  return h('section', { class: 'rgroup', 'aria-labelledby': prefix + 'g-' + g },
    h('div', { class: 'rgroup-head' }, h('h3', { class: 'rgroup-title', id: prefix + 'g-' + g, text: GROUP_LABEL[g] }),
      h('span', { class: 'chips' }, SEV_KEYS.filter((k) => c[k]).map((k) => h('span', { class: 'chip ' + SEV[k].cls },
        h('span', { class: 'sev-icon', 'aria-hidden': 'true', text: SEV[k].icon }), c[k] + ' ' + (k === 'problem' && c[k] > 1 ? 'problems' : SEV[k].label.toLowerCase()))))),
    open.length ? h('div', { class: 'findings' }, open.map((f) => findingCard(f, prefix, csHost))) : null,
    fine.length ? h('details', { class: 'fine-group' }, h('summary', { text: 'Came back fine · ' + fine.length }),
      h('div', { class: 'findings' }, fine.map((f) => findingCard(f, prefix, csHost)))) : null);
}

function summaryStrip(sum) {
  sum = isObj(sum) ? sum : {};
  const num = (v) => (typeof v === 'number' && isFinite(v) ? v : null);
  const pct = (v) => (num(v) == null ? null : (v * 100 < 10 ? (v * 100).toFixed(1) : Math.round(v * 100)) + ' %');
  const items = [
    ['Noise floor', num(sum.noise_floor_dbm) == null ? null : Math.round(sum.noise_floor_dbm) + ' dBm'],
    ['Receiving', pct(sum.rx_share)],
    ['Transmitting', pct(sum.tx_share)],
    ['Neighbours (48 h)', num(sum.neighbours_recent) == null ? null : String(sum.neighbours_recent)],
    ['Firmware', str(sum.firmware, 40) || null],
    ['Uptime', duration(num(sum.uptime_s)) || null],
    ['Logged in as', ROLE_LABEL[sum.role] || null],
  ];
  return h('dl', { class: 'summary' }, items.map(([k, v]) => h('div', { class: 'sum-item' },
    h('dt', { text: k }), h('dd', { class: v == null ? 'muted' : '', text: v == null ? 'not measured' : v }))));
}

function sinceLine(prev, now) {
  if (!isObj(prev) || !isObj(prev.counts)) return h('p', { class: 'since muted', text: 'First review of this repeater.' });
  const parts = SEV_KEYS.map((k) => {
    const was = Number.isInteger(prev.counts[k]) ? prev.counts[k] : 0;
    return SEV[k].label + ' ' + (was === now[k] ? String(now[k]) : was + ' → ' + now[k]);
  });
  return h('p', { class: 'since' }, h('strong', { text: 'Since the last review' + (when(prev.finished_at) ? ' (' + when(prev.finished_at) + ')' : '') + ': ' }), parts.join(' · '));
}

/* opts.prefix keeps element ids unique when two reports are on the page (Review and History). */
function renderReport(rep, opts) {
  opts = opts || {};
  const prefix = (opts.prefix || 'rp') + '-';
  if (!isObj(rep)) return note('bad', "This report can't be shown", 'It was empty or damaged. Run the review again.');
  const findings = cleanFindings(rep.findings);
  const counts = countBy(findings);
  const open = findings.filter((f) => f.severity !== 'fine');
  const sh = isObj(rep.start_here) ? rep.start_here : {};
  const target = findings.find((f) => f.id && f.id === str(sh.finding_id, 40));
  const startSev = sevOf(sh.severity || (target && target.severity) || 'fine');
  const goTo = target ? h('button', { type: 'button', class: 'link-btn', text: 'Go to this finding', on: { click: () => {
    const el = document.getElementById(prefix + target.id);
    if (el && el.closest('details')) el.closest('details').open = true;
    if (el) { el.scrollIntoView({ block: 'start', behavior: 'smooth' }); el.focus({ preventScroll: true }); }
  } } }) : null;

  const log = rep.events != null ? rep.events : opts.events;
  const lg = replayOf(log);
  const csHost = corescopeHost(cleanSourceStatus(rep.sources || opts.sources), lg ? cleanEvents(lg.events) : []);
  const groups = GROUPS.map((g) => [g, findings.filter((f) => topicOfFinding(f.id) === g)]).filter(([, l]) => l.length);

  return h('div', { class: 'report' },
    h('p', { class: 'report-meta' }, h('strong', { text: str(rep.name, 32) || 'Unnamed repeater' }), ' ', key8(rep.pubkey),
      when(rep.finished_at) ? ' · finished ' + when(rep.finished_at) : '', opts.meta ? ' · ' + opts.meta : ''),
    h('div', { class: 'start-here ' + SEV[startSev].cls },
      h('p', { class: 'start-label', text: 'Start here' }),
      h('div', { class: 'start-row' }, sevTag(startSev), h('span', { class: 'start-title', text: str(sh.title, 120) || (counts.problem + counts.check ? 'See the findings below' : 'Nothing to change') })),
      goTo),
    summaryStrip(rep.summary),
    sinceLine(rep.previous, counts),
    open.length || !groups.length ? null : h('p', { class: 'muted', text: 'Nothing needs your attention.' }),
    groups.length ? h('div', { class: 'rgroups' }, groups.map(([g, l]) => topicGroup(g, l, prefix, csHost)))
      : h('p', { class: 'muted', text: 'This review produced no findings.' }),
    replaySection(log, csHost));
}
