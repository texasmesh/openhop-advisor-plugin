'use strict';
/* About tab: license, what leaves the repeater, services and data, third-party software,
 * license texts, acknowledgements, the disclaimer and the SBOM. Everything comes from about.json
 * (generated at build time, see docs/ABOUT.md), fetched from this page's own directory.
 * Needs h() from api.js. Every string is treated as untrusted and goes in as text; links must be
 * https and open in a new tab. This file is identical in every plugin: don't edit a copy. */

const ABOUT_URL = 'about.json';
const ABOUT_NONE = "About information isn't available in this build.";
const ABOUT_KINDS = { 'vendored-code': 'Vendored code', font: 'Font', artwork: 'Artwork', data: 'Data' };

function renderAbout(container, opts) {
  // opts.skipDisclaimer: the page already shows the disclaimer prominently (openCatalog's
  // "Read this first"), so don't repeat it at the bottom.
  opts = opts || {};
  if (container.dataset.about) return;   // already loading or drawn: the tab can call this on every redraw
  container.dataset.about = 'loading';
  container.replaceChildren(h('p', { class: 'muted', role: 'status', text: 'Loading…' }));
  fetch(ABOUT_URL, { cache: 'no-store', credentials: 'same-origin' })
    .then((r) => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
    .then((d) => {
      if (!d || typeof d !== 'object' || Array.isArray(d)) throw new Error('not an object');
      container.replaceChildren(...aboutSections(d, opts));
      container.dataset.about = 'done';
    })
    .catch(() => {
      container.replaceChildren(h('p', { class: 'muted', role: 'status', text: ABOUT_NONE }));
      container.dataset.about = 'failed';   // not retried: the tab redraws on every poll
    });
}

function aboutSections(d, opts) {
  opts = opts || {};
  const txt = (v, max = 400) => (typeof v === 'string' ? v.slice(0, max) : typeof v === 'number' && isFinite(v) ? String(v) : '');
  const list = (v) => (Array.isArray(v) ? v.filter((x) => x && typeof x === 'object' && !Array.isArray(x)) : []);
  const safeUrl = (u) => { try { const x = new URL(String(u)); return x.protocol === 'https:' && x.href.length <= 600 ? x.href : ''; } catch (_) { return ''; } };
  const link = (url, label) => {
    const href = safeUrl(url), t = txt(label, 200) || (href && href.replace(/^https:\/\//, '').slice(0, 80)) || '';
    return href ? h('a', { href, target: '_blank', rel: 'noopener noreferrer', text: t }) : h('span', { text: t });
  };
  let n = 0;
  const section = (title, lead, ...kids) => {
    const id = 'about-h-' + (n++);
    return h('section', { class: 'panel about-sec', 'aria-labelledby': id },
      h('h2', { class: 'display panel-title', id, text: title }), lead && h('p', { class: 'about-lead', text: lead }), kids);
  };
  /* A table that becomes a stack of cards on a phone: every cell carries its column name.
     Sortable when the page loads js/sortable.js (makeSortable); plain otherwise. */
  const table = (cols, rows) => {
    const t = h('table', { class: 'about-table' },
      h('thead', {}, h('tr', {}, cols.map((c) => h('th', { scope: 'col', text: c })))),
      h('tbody', {}, rows.map((r) => h('tr', {}, r.map((cell, i) => h('td', { 'data-label': cols[i] }, cell))))));
    const wrap = h('div', { class: 'about-tablewrap' }, t);
    if (typeof makeSortable === 'function') makeSortable(t, 'about:' + cols.join('|'));
    return wrap;
  };

  const out = [];
  const lic = d.license && typeof d.license === 'object' ? d.license : {};
  const spdx = txt(lic.spdx, 60), licText = txt(lic.text, 200000);

  // 1. Name, version, summary, links
  const links = list(d.links).filter((l) => safeUrl(l.url));
  out.push(h('section', { class: 'panel about-sec', 'aria-labelledby': 'about-h-name' },
    h('h2', { class: 'display panel-title', id: 'about-h-name' }, txt(d.name, 100) || 'About', d.version ? h('span', { class: 'about-ver', text: ' ' + txt(d.version, 40) }) : null),
    txt(d.summary, 2000) && h('p', { text: txt(d.summary, 2000) }),
    txt(d.copyright, 300) && h('p', { class: 'muted', text: txt(d.copyright, 300) }),
    links.length ? h('ul', { class: 'about-links' }, links.map((l) => h('li', {}, link(l.url, l.label)))) : null));

  // 2. License
  if (spdx || licText) {
    const body = h('pre', { class: 'about-text', id: 'about-lic-text', tabindex: 0, 'aria-label': 'License text', hidden: true, text: licText });
    const btn = h('button', { type: 'button', class: 'about-toggle', 'aria-expanded': 'false', 'aria-controls': 'about-lic-text', text: 'Show full text',
      on: { click: () => { const open = body.hidden; body.hidden = !open; btn.setAttribute('aria-expanded', String(open)); btn.textContent = open ? 'Hide full text' : 'Show full text'; } } });
    out.push(section('License', null,
      h('p', {}, 'Free software under the ', h('strong', { text: spdx || 'license below' }), spdx ? ' license.' : '.'),
      licText ? [h('div', { class: 'actions' }, btn), body] : null));
  }

  // 3. What leaves this repeater
  const egress = list(d.egress);
  out.push(section('What leaves this repeater', egress.length ? 'Nothing is sent anywhere unless a feature that needs it is in use.' : null,
    egress.length ? table(['To', 'What is sent', 'When'], egress.map((e) => [txt(e.to), txt(e.what, 800), txt(e.when)]))
      : h('p', { text: 'Nothing. This plugin sends no data off the repeater.' })));

  // 4. Services and data
  const services = list(d.services);
  if (services.length) {
    out.push(section('Services and data', 'Where data comes from, and the terms and credit that go with it.',
      table(['Service', 'Used for', 'Terms'], services.map((s) => [link(s.url, txt(s.name, 120)), txt(s.used_for, 400), txt(s.terms, 800)]))));
  }

  // 5. Software
  const software = list(d.software);
  if (software.length) {
    out.push(section('Software', 'Third-party software this plugin ships with or runs on.',
      table(['Name', 'Version', 'License', 'Kind', 'Link'], software.map((s) => {
        const kind = txt(s.kind, 30), kindLabel = ABOUT_KINDS[kind];
        return [h('span', {}, txt(s.name, 120), txt(s.notes, 400) ? h('span', { class: 'about-note', text: txt(s.notes, 400) }) : null),
          txt(s.version, 60), txt(s.license, 120), kindLabel ? h('span', { class: 'about-kind', text: kindLabel }) : kind === 'library' || !kind ? '' : kind,
          safeUrl(s.url) ? link(s.url, 'Website') : ''];
      }))));
  }

  // 6. License texts (collapsed)
  const texts = list(d.license_texts).filter((t) => txt(t.text, 200000));
  if (texts.length) {
    out.push(section('License texts', 'The full license for each bundled item.',
      texts.map((t) => h('details', { class: 'about-details' }, h('summary', { text: txt(t.name, 120) || 'License' }),
        h('pre', { class: 'about-text', tabindex: 0, 'aria-label': (txt(t.name, 120) || 'License') + ' license text', text: txt(t.text, 200000) })))));
  }

  // 7. Acknowledgements
  const acks = list(d.acknowledgements).filter((a) => txt(a.text, 800));
  if (acks.length) {
    out.push(section('Acknowledgements', null,
      h('ul', { class: 'about-acks' }, acks.map((a) => h('li', {}, txt(a.text, 800), safeUrl(a.url) ? [' ', link(a.url, 'Link')] : null)))));
  }

  // 8. Disclaimer
  const disc = txt(d.disclaimer && typeof d.disclaimer === 'object' ? d.disclaimer.text : d.disclaimer, 3000);
  if (disc && !opts.skipDisclaimer) out.push(section('Disclaimer', null, h('p', { text: disc })));

  // 9. SBOM
  const sb = d.sbom && typeof d.sbom === 'object' ? d.sbom : null;
  if (sb && (txt(sb.format, 60) || safeUrl(sb.url))) {
    const count = typeof sb.components === 'number' && isFinite(sb.components) ? sb.components : null;
    out.push(section('Software bill of materials', null,
      h('p', { text: (txt(sb.format, 60) || 'SBOM') + (count !== null ? ', ' + count + (count === 1 ? ' component' : ' components') : '') }),
      safeUrl(sb.url) ? h('p', {}, link(sb.url, 'Download SBOM for this version')) : null));
  }
  return out;
}
