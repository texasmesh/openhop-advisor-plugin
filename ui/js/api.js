'use strict';
/* Starter page, part 1: helpers and the openHop API. Vanilla JS, no build step, no CDN.
 * Security: everything that comes from the service or the network goes into the page through
 * textContent or setAttribute. There is no HTML parsing anywhere on this page, so a hostile
 * string (a greeting, an error) can never become markup or script. */

/* Follow openHop's theme. openHop keeps the user's theme id in the openhop_theme cookie (same
 * origin as this page) and puts it on <html> as data-theme, plus a "dark" class for every theme
 * but light. We do the same, before anything paints, and again when the tab regains focus so a
 * theme change made in openHop follows us here. */
const THEMES = ['light', 'dark', 'midnight', 'cyberpunk', 'dracula', 'nord', 'forest', 'synthwave', 'hacker', 'amoled'];
function themeFromCookie() {
  for (const part of document.cookie.split(';')) {
    const at = part.indexOf('=');
    if (at < 0 || part.slice(0, at).trim() !== 'openhop_theme') continue;
    let v = part.slice(at + 1).trim();
    try { v = decodeURIComponent(v); } catch (_) { /* keep raw */ }
    return THEMES.includes(v) ? v : 'dark';
  }
  return 'dark';
}
function applyTheme() {
  const id = themeFromCookie(), root = document.documentElement;
  if (root.dataset.theme !== id) root.dataset.theme = id;
  root.classList.toggle('dark', id !== 'light');
}
applyTheme();
document.addEventListener('visibilitychange', () => { if (!document.hidden) applyTheme(); });
window.addEventListener('focus', applyTheme);

const PLUGIN_ID = 'advisor';
const API_SETTINGS = '/api/plugins/settings';
const API_RUNTIME = '/api/plugins/runtime';

const $ = (s, r = document) => r.querySelector(s);
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/* Element builder: the only way this page makes DOM. Text goes in as text; event handlers come
 * in as on:{click: fn}. Attributes that can carry script or styles are refused outright, so
 * even a careless edit later cannot reintroduce an injection path. */
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (/^on/i.test(k) && k !== 'on') throw new Error('inline handlers are not allowed');
    if (k === 'style' || k === 'srcdoc') throw new Error('attribute not allowed: ' + k);
    if (k === 'text') e.textContent = String(v);
    else if (k === 'class') e.className = String(v);
    else if (k === 'on') for (const [ev, fn] of Object.entries(v)) e.addEventListener(ev, fn);
    else e.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of kids.flat(2)) {
    if (c == null || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}

/* Coerce anything from the service to a bounded string before showing it. */
function str(v, max = 200) {
  if (typeof v === 'string') return v.length > max ? v.slice(0, max) : v;
  if (typeof v === 'number' && isFinite(v)) return String(v);
  return '';
}

/* Sign-in (as OpenBot's page does it): openHop serves this page same-origin, so the session
 * cookie usually suffices. If openHop also wants a bearer token we take it from ?token= (kept
 * for later loads) or from where openHop's own UI stores it. A 401 hands over to onAuthNeeded,
 * which app.js points at its "sign in again" banner. */
const TOKEN_KEYS = ['pymc_jwt_token', 'openhop_token', 'auth_token', 'access_token', 'jwt', 'token'];
function saveToken(t) {
  try { sessionStorage.setItem('pymc_jwt_token', t); } catch (_) { /* storage blocked */ }
  try { localStorage.setItem('pymc_jwt_token', t); } catch (_) { /* storage blocked */ }
}
function getToken() {
  try {
    const q = new URLSearchParams(location.search).get('token');
    if (q && q.trim()) { saveToken(q.trim()); return q.trim(); }
  } catch (_) { /* ignore */ }
  for (const get of [() => localStorage, () => sessionStorage, () => parent.localStorage, () => parent.sessionStorage]) {
    try {
      const s = get();
      for (const k of TOKEN_KEYS) { const v = s.getItem(k); if (v && v.trim()) return v.trim().replace(/^["']|["']$/g, ''); }
    } catch (_) { /* cross-origin or blocked */ }
  }
  return '';
}
const authCtx = { onAuthNeeded: () => {}, onAuthOk: () => {} };

/* One fetch wrapper for every call, so errors read the same everywhere: a network failure, a
 * signed-out session and an API error each become an Error with a sentence a person can act on.
 * err.auth marks a 401, err.network an unreachable repeater. */
async function api(method, url, body) {
  const headers = { Accept: 'application/json', 'Content-Type': 'application/json' };
  const t = getToken();
  if (t) headers.Authorization = 'Bearer ' + t;
  let res;
  try {
    res = await fetch(url, { method, headers, credentials: 'same-origin', cache: 'no-store',
      body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (e) {
    const err = new Error('Cannot reach the repeater. Check your connection, then try again.');
    err.network = true;
    throw err;
  }
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) {
    authCtx.onAuthNeeded();
    const err = new Error('Your openHop sign-in has expired. Sign in to openHop again.');
    err.auth = true;
    throw err;
  }
  authCtx.onAuthOk();
  if (!res.ok || data.success === false) {
    const err = new Error(str(data.error, 300) || str(data.message, 300) || 'HTTP ' + res.status);
    err.status = res.status;
    throw err;
  }
  return data;
}

/* The plugin's saved config. Deep-copied so callers can change it freely. The _cmd mailbox key
 * is dropped unless asked for: a form must not re-send an old command by accident. */
async function fetchConfig(keepCmd) {
  const r = await api('GET', API_SETTINGS + '?id=' + encodeURIComponent(PLUGIN_ID));
  const c = r.config || r.saved || r.defaults || {};
  const out = JSON.parse(JSON.stringify(isObj(c) ? c : {}));
  if (!keepCmd) delete out._cmd;
  return out;
}
/* Save the WHOLE config: openHop replaces it, it does not merge. restart:false keeps the service up. */
const postConfig = (config) => api('POST', API_SETTINGS, { id: PLUGIN_ID, config, restart: false });
async function fetchRuntime() {
  const r = await api('GET', API_RUNTIME + '?id=' + encodeURIComponent(PLUGIN_ID));
  return isObj(r.runtime) ? r.runtime : {};
}

/* app.js fills these in, so the mailbox code below can ask: what time is it on the repeater,
 * has the service finished command <id>, what did it answer, and please re-read runtime.json. */
const cmdCtx = { now: () => Date.now(), isProcessed: () => false, result: () => null, refresh: async () => {} };

/* Command ids carry the REPEATER's clock (the service rejects ids more than 10 min old or 2 min
 * ahead), so a phone with a wrong clock still works. Format: c-<13-digit ms>-<random a-z0-9>. */
function cmdId() {
  const a = new Uint8Array(8);
  crypto.getRandomValues(a);
  let s = '';
  for (const b of a) s += '0123456789abcdefghijklmnopqrstuvwxyz'[b % 36];
  return 'c-' + Math.round(cmdCtx.now()) + '-' + s;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* A saved _cmd is still waiting if the service hasn't processed it AND it is young enough to
 * run. Without the age test, an old id that fell off runtime.json's "last 50" list would
 * look unprocessed and block every later command forever. */
const CMD_MAX_AGE_MS = 10 * 60 * 1000;
function hasOpenCmd(c) {
  if (!isObj(c) || typeof c.id !== 'string' || !c.id || cmdCtx.isProcessed(c.id)) return false;
  const m = /^c-([0-9]{13})-/.exec(c.id);
  return !!m && cmdCtx.now() - Number(m[1]) <= CMD_MAX_AGE_MS;
}

/* Send a command: re-read the saved config (so nothing else is clobbered), add _cmd, save.
 * Never overwrite a _cmd the service hasn't picked up: wait for it, up to 15 s, then give up.
 * Returns the command id; watch runtime.mailbox.results[id] for the answer. */
async function sendCmd(action, args) {
  const deadline = Date.now() + 15000;
  for (;;) {
    const payload = await fetchConfig(true);
    if (!hasOpenCmd(payload._cmd)) {
      const id = cmdId();
      payload._cmd = { id, action, args: args || {} };
      await postConfig(payload);
      return id;
    }
    if (Date.now() > deadline) throw new Error('Another action is still waiting for the service. Try again in a moment.');
    await sleep(1000);
    await cmdCtx.refresh();
  }
}

/* Send a command and wait for the service's answer. Resolves with the result object; rejects
 * with err.refused (the service said no, with its reason) or err.timeout. */
async function runCmd(action, args, waitMs) {
  const id = await sendCmd(action, args);
  const until = Date.now() + (waitMs || 15000);
  for (;;) {
    const r = cmdCtx.result(id);
    if (isObj(r)) {
      if (r.ok) return isObj(r.result) ? r.result : {};
      const err = new Error(str(r.error, 300) || 'no reason given');
      err.refused = true;
      throw err;
    }
    if (Date.now() > until) {
      const err = new Error("The service didn't answer in " + Math.round((waitMs || 15000) / 1000) + ' seconds. Check that it is running, then try again.');
      err.timeout = true;
      throw err;
    }
    await sleep(500);
    await cmdCtx.refresh();
  }
}
