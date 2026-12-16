// sortable.js: click-to-sort tables. The same file in every plugin; change it everywhere or nowhere.
//
//   makeSortable(table, key)       call after the table is built (and after every rebuild)
//   makeSortable(table, key, { server: (col, dir) => ..., initial: { col, dir } })
//                                  server mode, for paged tables: the rows are not reordered here;
//                                  a choice calls server(colIndex, 'asc'|'desc') (or server(null, null)
//                                  for "As listed"), which should fetch the first page in that order
//                                  and rebuild the table. initial = the order the server used, when
//                                  nothing has been chosen yet (shown as the sorted column).
//
// Headers (the first row of <thead>):
//   <th data-sort="text|num|date|none" data-sort-default="asc|desc">  (text if absent; none = not sortable)
// Cells:
//   <td data-v="...">  the value to sort by when the shown text isn't (e.g. "3 h ago" -> a timestamp).
//                      Empty, "—" or a non-number in a num/date column sorts last either way.
// Rows:
//   <tr data-sort-with-prev>  stays directly under the row above it (detail and confirm rows).
//   <tfoot> rows never move.
//
// The choice is kept per key for the life of the page, so a table rebuilt by a refresh comes back
// sorted the same way. Until the user picks a column the rows keep the order they were built in.
// Headers become buttons (keyboard and screen readers; aria-sort on the sorted <th>). A "Sort by"
// menu is put before the table for the phone card layout, where the header row is hidden: the
// plugin's CSS shows .sort-bar only at the width where its tables turn into cards.
'use strict';

const SORT_STATE = new Map(); // key -> { col, dir }
// The sort control that had keyboard focus ({ key, col }, col 'menu' for the select). A refresh
// that rebuilds the table removes the focused element; makeSortable puts focus back on the new
// one, unless the user has since moved focus somewhere else.
let SORT_FOCUS = null;
function sortFocusTrack(el, key, col) {
  el.addEventListener('focus', () => { SORT_FOCUS = { key, col }; });
  el.addEventListener('blur', (e) => {
    if (e.relatedTarget && SORT_FOCUS && SORT_FOCUS.key === key && SORT_FOCUS.col === col) SORT_FOCUS = null;
  });
}

function makeSortable(table, key, opts) {
  opts = opts || {};
  if (!table || !table.tHead || !table.tHead.rows.length || !table.tBodies.length) return;
  const heads = Array.from(table.tHead.rows[0].cells);
  const cols = [];
  heads.forEach((th, i) => {
    const type = th.dataset.sort || 'text';
    if (type === 'none') return;
    const label = th.textContent.trim();
    if (!label) return;
    cols.push({ i, th, type, label, first: th.dataset.sortDefault || (type === 'text' ? 'asc' : 'desc') });
  });
  if (!cols.length) return;

  const apply = () => {
    const st = SORT_STATE.get(key) || (opts.server && opts.initial) || null;
    for (const c of cols) {
      const on = st && st.col === c.i;
      if (on) c.th.setAttribute('aria-sort', st.dir === 'asc' ? 'ascending' : 'descending');
      else c.th.removeAttribute('aria-sort');
      c.arrow.textContent = on ? (st.dir === 'asc' ? '▲' : '▼') : '';
      c.th.classList.toggle('sorted', !!on);
    }
    if (select) select.value = st ? st.col + ':' + st.dir : '';
    if (!st || opts.server) return;
    const c = cols.find((x) => x.i === st.col);
    if (!c) return;
    for (const body of table.tBodies) sortBody(body, c, st.dir);
  };

  // Header buttons (built once per table element).
  for (const c of cols) {
    let btn = c.th.querySelector(':scope > button.sort-btn');
    if (!btn) {
      btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sort-btn';
      while (c.th.firstChild) btn.appendChild(c.th.firstChild);
      const arrow = document.createElement('span');
      arrow.className = 'sort-arrow';
      arrow.setAttribute('aria-hidden', 'true');
      btn.appendChild(arrow);
      c.th.appendChild(btn);
      sortFocusTrack(btn, key, c.i);
      btn.addEventListener('click', () => {
        const st = SORT_STATE.get(key) || (opts.server && opts.initial) || null;
        const dir = st && st.col === c.i ? (st.dir === 'asc' ? 'desc' : 'asc') : c.first;
        SORT_STATE.set(key, { col: c.i, dir });
        apply();
        if (opts.server) opts.server(c.i, dir);
      });
    }
    c.arrow = btn.querySelector('.sort-arrow');
  }

  // "Sort by" menu for the card layout.
  let select = null;
  const prev = table.previousElementSibling;
  const wrapHost = table.parentElement;
  let bar = prev && prev.classList.contains('sort-bar') ? prev : null;
  if (!bar && wrapHost) {
    bar = document.createElement('div');
    bar.className = 'sort-bar';
    const id = 'sort-' + String(key).replace(/[^A-Za-z0-9_-]/g, '-');
    const lab = document.createElement('label');
    lab.htmlFor = id;
    lab.textContent = 'Sort by';
    select = document.createElement('select');
    select.id = id;
    const none = document.createElement('option');
    none.value = '';
    none.textContent = 'As listed';
    select.appendChild(none);
    for (const c of cols) {
      const order = c.first === 'asc' ? ['asc', 'desc'] : ['desc', 'asc'];
      for (const dir of order) {
        const o = document.createElement('option');
        o.value = c.i + ':' + dir;
        o.textContent = c.label + ' ' + dirWord(c.type, dir);
        select.appendChild(o);
      }
    }
    sortFocusTrack(select, key, 'menu');
    select.addEventListener('change', () => {
      let st = null;
      if (!select.value) SORT_STATE.delete(key);
      else {
        const [col, dir] = select.value.split(':');
        st = { col: Number(col), dir };
        SORT_STATE.set(key, st);
      }
      apply();
      if (opts.server) opts.server(st ? st.col : null, st ? st.dir : null);
    });
    bar.append(lab, select);
    wrapHost.insertBefore(bar, table);
  } else if (bar) {
    select = bar.querySelector('select');
  }
  apply();
  const lost = !document.activeElement || document.activeElement === document.body;
  if (SORT_FOCUS && SORT_FOCUS.key === key && lost) {
    const c = cols.find((x) => x.i === SORT_FOCUS.col);
    const el = SORT_FOCUS.col === 'menu' ? select : c && c.th.querySelector(':scope > button.sort-btn');
    if (el && el.isConnected) el.focus({ preventScroll: true });
  }
}

function dirWord(type, dir) {
  if (type === 'num') return dir === 'asc' ? '(low to high)' : '(high to low)';
  if (type === 'date') return dir === 'asc' ? '(oldest first)' : '(newest first)';
  return dir === 'asc' ? '(A to Z)' : '(Z to A)';
}

function sortValue(td, type) {
  if (!td) return null;
  const raw = (td.dataset.v !== undefined ? td.dataset.v : td.textContent).trim();
  if (!raw || raw === '—' || raw === '-') return null;
  if (type === 'num' || type === 'date') {
    const n = Number(raw.replace(/[,\s]/g, ''));
    return Number.isFinite(n) ? n : null;
  }
  return raw;
}

const SORT_COLLATOR = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

function sortBody(body, c, dir) {
  // Group each row with the rows that must stay under it.
  const groups = [];
  for (const tr of Array.from(body.rows)) {
    if (tr.hasAttribute('data-sort-with-prev') && groups.length) groups[groups.length - 1].rows.push(tr);
    else groups.push({ rows: [tr], v: sortValue(tr.cells[c.i], c.type), n: groups.length });
  }
  const sign = dir === 'asc' ? 1 : -1;
  groups.sort((a, b) => {
    if (a.v === null || b.v === null) return a.v === b.v ? a.n - b.n : a.v === null ? 1 : -1;
    const d = c.type === 'text' ? SORT_COLLATOR.compare(a.v, b.v) : a.v - b.v;
    return d ? d * sign : a.n - b.n;
  });
  const frag = document.createDocumentFragment();
  for (const g of groups) for (const tr of g.rows) frag.appendChild(tr);
  body.appendChild(frag);
}
