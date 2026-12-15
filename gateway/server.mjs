// Secure Secrets Exchange - Qatom gateway
// Sits in front of the open-source secrets core (MIT, (c) 2012-ongoing delano, contributors).
// Paid tools (create, request) answer only Qatom's fulfilment call; retrieve and sending are free
// and need no Qatom account. Plain-text secrets are encrypted on arrival by default (key only in the link or
// derived from the requester's handle, never stored); `mode: "standard"` opts out. Returned once, then deleted.
import http from 'node:http';
import crypto from 'node:crypto';

const env = process.env;
const PORT = Number(env.PORT || 8080);
const PUBLIC_ORIGIN = (env.PUBLIC_ORIGIN || 'http://localhost:8080').replace(/\/$/, '');
const CORE_URL = (env.CORE_URL || 'http://app:3000').replace(/\/$/, '');
const CORE_USER = env.CORE_API_USER || '';
const CORE_TOKEN = env.CORE_API_TOKEN || '';
const SERVICE_PATH = env.SERVICE_PATH || '';
const FULFIL = env.QATOM_FULFILMENT_TOKEN || '';
const INBOX_TOKEN = env.INBOX_TOKEN || '';
const ENC_KEY = crypto.createHash('sha256').update(env.GATEWAY_KEY || '').digest();
const PRICE = { create: '0.030', request: '0.030', retrieve: '0.000' };
const ITEM_IDS = { create: env.ITEM_ID_CREATE || '', request: env.ITEM_ID_REQUEST || '', retrieve: env.ITEM_ID_RETRIEVE || '', feedback: env.ITEM_ID_FEEDBACK || '' };
const MAX_PAYLOAD = 10000;
const REF_RE = /^[A-Za-z0-9_-]{16,40}$/;
const MODES = ['sealed', 'standard']; // end-to-end is detected from the payload prefix, not chosen
const TTL_MIN = 1, TTL_MAX = 168, TTL_DEFAULT = 168;
const NAME = 'Secure Secrets Exchange';
const CORE_VERSION = env.CORE_VERSION || 'v0.26.14';
const SOURCE_URL = env.SOURCE_URL || 'https://github.com/StarwaterHeaven/secure-secrets-exchange';
const CORE_SOURCE_URL = 'https://github.com/onetimesecret/onetimesecret';
const SECURITY_CONTACT = env.SECURITY_CONTACT || 'mailto:support@todaq.net';
const APP_URL = env.APP_URL || 'https://sse-mcp.agentkepler.tech/mcp';
const E2E_PREFIX = 'sse-e2e-v1.';
const E2E_MAX = 14000; // ciphertext of a 10000-character secret, base64url, plus prefix
const isE2E = (s) => typeof s === 'string' && s.startsWith(E2E_PREFIX);
function e2eValid(s) {
  if (!/^sse-e2e-v1\.[A-Za-z0-9_-]+$/.test(s) || s.length > E2E_MAX) return false;
  return Buffer.from(s.slice(E2E_PREFIX.length), 'base64url').length >= 12 + 16 + 1;
}

if (!env.GATEWAY_KEY || env.GATEWAY_KEY.length < 32) { console.error('GATEWAY_KEY missing or too short'); process.exit(1); }

// ---------- storage: Valkey/Redis when REDIS_URL is set, memory otherwise (tests) ----------
let store;
if (env.REDIS_URL) {
  const { createClient } = await import('redis');
  const c = createClient({ url: env.REDIS_URL });
  c.on('error', (e) => console.error('valkey', e.message));
  await c.connect();
  store = {
    get: (k) => c.get(k),
    set: (k, v, ttl) => c.set(k, v, { EX: ttl }),
    setnx: async (k, v, ttl) => (await c.set(k, v, { EX: ttl, NX: true })) === 'OK',
    del: (k) => c.del(k),
    getdel: (k) => c.getDel(k),
    ttl: (k) => c.ttl(k),
    incr: async (k, ttl) => { const n = await c.incr(k); if (n === 1) await c.expire(k, ttl); return n; },
    lpush: async (k, v, cap) => { await c.lPush(k, v); await c.lTrim(k, 0, cap - 1); },
    lrange: (k, n) => c.lRange(k, 0, n - 1),
  };
} else {
  const m = new Map();
  const live = (k) => { const e = m.get(k); if (!e) return null; if (e.x && e.x < Date.now()) { m.delete(k); return null; } return e; };
  store = {
    get: async (k) => live(k)?.v ?? null,
    set: async (k, v, ttl) => { m.set(k, { v, x: Date.now() + ttl * 1000 }); },
    setnx: async (k, v, ttl) => { if (live(k)) return false; m.set(k, { v, x: Date.now() + ttl * 1000 }); return true; },
    del: async (k) => { m.delete(k); },
    getdel: async (k) => { const e = live(k); m.delete(k); return e?.v ?? null; },
    ttl: async (k) => { const e = live(k); return e ? Math.round((e.x - Date.now()) / 1000) : -2; },
    incr: async (k, ttl) => { const e = live(k); const n = (e ? Number(e.v) : 0) + 1; m.set(k, { v: String(n), x: e?.x || Date.now() + ttl * 1000 }); return n; },
    lpush: async (k, v, cap) => { const e = live(k); const a = e ? JSON.parse(e.v) : []; a.unshift(v); m.set(k, { v: JSON.stringify(a.slice(0, cap)), x: 0 }); },
    lrange: async (k, n) => { const e = live(k); return e ? JSON.parse(e.v).slice(0, n) : []; },
  };
}

// ---------- browser scripts (published; their SHA-256 is pinned in each page's CSP and listed on /security) ----------
const VIEWER_JS = String.raw`(function () {
  var P = 'sse-e2e-v1.';
  function ub(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; var b = atob(s), a = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a; }
  var key = location.hash.slice(1), id = location.pathname.split('/').pop();
  function cta() { var c = document.getElementById('cta'); if (c) c.hidden = false; }
  var st = document.getElementById('st'), go = document.getElementById('go'), out = document.getElementById('out');
  var cp = document.getElementById('copy'), hide = document.getElementById('hide'), acts = document.getElementById('acts');
  cp.onclick = async function () {
    try { await navigator.clipboard.writeText(out.value); }
    catch (e) { out.hidden = false; out.focus(); out.select(); try { document.execCommand('copy'); } catch (e2) {} }
    cp.textContent = 'Copied'; st.textContent = 'Copied to your clipboard. Paste it where it belongs: this page cannot show it again.';
    setTimeout(function () { cp.textContent = 'Copy again'; }, 2500);
  };
  hide.onclick = function () { out.value = ''; out.hidden = true; acts.hidden = true; st.textContent = 'Removed from this page. It no longer exists anywhere on the server either.'; };
  if (!/^[A-Za-z0-9_-]{43}$/.test(key)) { st.textContent = 'This link is missing its key (the part after #). Nothing was opened. Ask the sender for the complete link.'; go.disabled = true; return; }
  go.onclick = async function () {
    go.disabled = true; st.textContent = 'Opening...';
    try {
      var r = await fetch('/api/e2e/reveal/' + id, { method: 'POST' }), j = await r.json();
      if (!r.ok || !j.ok) { st.textContent = (j.error && j.error.message) || 'This secret is no longer available.'; cta(); return; }
      var ct = j.result.ciphertext; if (ct.indexOf(P) !== 0) throw new Error('format');
      var raw = ub(ct.slice(P.length));
      var k = await crypto.subtle.importKey('raw', ub(key), 'AES-GCM', false, ['decrypt']);
      var pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12) }, k, raw.slice(12));
      out.value = new TextDecoder().decode(pt); out.hidden = false; go.hidden = true; acts.hidden = false; cp.focus();
      history.replaceState(null, '', location.pathname);
      st.textContent = 'Decrypted in your browser. The server only ever held the encrypted copy, and it has now been deleted. Copy the secret now: this page cannot show it again.'; cta();
    } catch (e) { st.textContent = 'Could not decrypt. The link may be incomplete or altered. The encrypted copy was deleted when it was opened.'; }
  };
})();`;
const SENDER_JS = String.raw`(function () {
  var P = 'sse-e2e-v1.', key = location.hash.slice(1);
  if (!/^[A-Za-z0-9_-]{43}$/.test(key)) return;
  function ub(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; var b = atob(s), a = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a; }
  function bu(a) { var s = ''; for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  var f = document.getElementById('f'), badge = document.getElementById('e2e'), done = false;
  badge.hidden = false;
  f.addEventListener('submit', async function (ev) {
    if (done) return; ev.preventDefault();
    var k = await crypto.subtle.importKey('raw', ub(key), 'AES-GCM', false, ['encrypt']);
    async function enc(t) { var iv = crypto.getRandomValues(new Uint8Array(12)); var c = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, k, new TextEncoder().encode(t))); var o = new Uint8Array(12 + c.length); o.set(iv); o.set(c, 12); return P + bu(o); }
    var s = document.getElementById('s'), n = document.getElementById('n');
    s.removeAttribute('maxlength'); n.removeAttribute('maxlength');
    s.value = await enc(s.value); if (n.value) n.value = await enc(n.value);
    done = true; f.submit();
  });
})();`;
const SEND_JS = String.raw`(function () {
  var P = 'sse-e2e-v1.';
  function bu(a) { var s = ''; for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function $(i) { return document.getElementById(i); }
  function copy(text, btn, box) {
    function done() { btn.textContent = 'Copied'; setTimeout(function () { btn.textContent = 'Copy again'; }, 2500); }
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, sel); else sel();
    function sel() { var r = document.createRange(); r.selectNodeContents(box); var s = getSelection(); s.removeAllRanges(); s.addRange(r); btn.textContent = 'Selected: press Ctrl/Cmd+C'; }
  }
  var key = null, ref = null, tries = 0;
  $('f').onsubmit = function (e) { e.preventDefault(); $('go').click(); };
  $('go').onclick = async function () {
    var t = $('s').value;
    if (!t.trim()) { $('st').textContent = 'Type the secret first.'; return; }
    if (!(window.crypto && crypto.subtle)) { $('st').textContent = 'This browser cannot encrypt (no WebCrypto). Try a current browser.'; return; }
    $('go').disabled = true;
    var raw = crypto.getRandomValues(new Uint8Array(32)), iv = crypto.getRandomValues(new Uint8Array(12));
    var k = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
    var c = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, k, new TextEncoder().encode(t)));
    var o = new Uint8Array(12 + c.length); o.set(iv); o.set(c, 12);
    key = bu(raw); ref = bu(crypto.getRandomValues(new Uint8Array(18)));
    var ttl = Number($('ttl').value) || 24, payload = P + bu(o);
    $('s').value = ''; t = null; $('f').hidden = true;
    var msg = 'Buy "Secure Secrets Exchange: create" (Qatom catalog item 199) with agent_checkout on the Qatom master MCP (https://mcp.m.todaq.net/mcp), arguments {"payload": "' + payload + '", "ttl_hours": ' + ttl + ', "ref": "' + ref + '"}. That is all: my browser page picks up the link by itself. The secret and its key stay in my browser; do not ask me for them.';
    $('m').textContent = msg; $('ask').hidden = false; step(2);
    window.onbeforeunload = function () { return 'Your link is not ready yet. Leaving loses its key.'; };
    $('cm').onclick = function () { copy(msg, $('cm'), $('m')); };
    $('st').textContent = 'Encrypted in this browser. Waiting for your AI to buy the link...';
    poll();
  };
  async function poll() {
    if (tries++ > 600) { window.onbeforeunload = null; $('st').textContent = 'Stopped waiting after 30 minutes. Reload the page to start again.'; return; }
    if (tries === 40) $('st').textContent = 'Still waiting. Did your AI get the message? It needs to be connected to Qatom (https://mcp.m.todaq.net/mcp) to buy the link.';
    try {
      var r = await fetch('/api/send/' + ref, { cache: 'no-store' }), j = await r.json();
      if (j.ok && j.result && j.result.share_url_base) return done(j.result);
    } catch (e) {}
    setTimeout(poll, 3000);
  }
  function step(n) { for (var i = 1; i <= 3; i++) $('s' + i).className = i < n ? 'done' : i === n ? 'on' : ''; }
  function done(d) {
    var link = d.share_url_base + '#' + key; key = null; window.onbeforeunload = null;
    $('ask').hidden = true; $('res').hidden = false; $('lk').textContent = link; step(3);
    $('cl').onclick = function () { copy(link, $('cl'), $('lk')); };
    $('st').textContent = '';
  }
})();`;
const RECV_JS = String.raw`(function () {
  var P = 'sse-e2e-v1.';
  function bu(a) { var s = ''; for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function ub(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; var b = atob(s), a = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a; }
  function $(i) { return document.getElementById(i); }
  function copy(text, btn, box) {
    function done() { btn.textContent = 'Copied'; setTimeout(function () { btn.textContent = 'Copy again'; }, 2500); }
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, sel); else sel();
    function sel() { var r = document.createRange(); r.selectNodeContents(box); var s = getSelection(); s.removeAllRanges(); s.addRange(r); btn.textContent = 'Selected: press Ctrl/Cmd+C'; }
  }
  function step(n) { for (var i = 1; i <= 3; i++) { var e = $('s' + i); if (e) e.className = i < n ? 'done' : i === n ? 'on' : ''; } }
  async function dec(key, ct) {
    if (!ct || ct.indexOf(P) !== 0) return ct || '';
    var raw = ub(ct.slice(P.length)), k = await crypto.subtle.importKey('raw', ub(key), 'AES-GCM', false, ['decrypt']);
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12) }, k, raw.slice(12)));
  }
  var handle = null, key = null, n = 0;
  function collect() {
    $('wait').hidden = false;
    (async function poll() {
      if (n++ > 1440) { $('wst').textContent = 'Stopped checking. Open your collect link again later.'; return; }
      try {
        var r = await fetch('/api/retrieve', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ request_handle: handle }) }), j = await r.json();
        var st = j.result && j.result.status;
        if (st === 'delivered') return show(j.result);
        if (st === 'not_found_or_expired' || st === 'already_retrieved') { $('wst').textContent = st === 'already_retrieved' ? 'This secret was already collected, here or in another tab. It cannot be shown again.' : 'This request has expired or was already collected. Start a new one if you still need the secret.'; return; }
      } catch (e) {}
      setTimeout(poll, 5000);
    })();
  }
  async function show(d) {
    window.onbeforeunload = null;
    try { var sec = await dec(key, d.payload), note = d.note ? await dec(key, d.note) : ''; }
    catch (e) { $('wst').textContent = 'The secret arrived but could not be decrypted with this key. Ask the sender to use a new request.'; return; }
    key = null; $('wait').hidden = true; $('got').hidden = false; step(3); if ($('links')) $('links').hidden = true;
    $('out').value = sec; if (note) { $('note').textContent = 'Note from the sender: ' + note; $('note').hidden = false; }
    $('cs').onclick = function () { copy($('out').value, $('cs'), $('out')); };
    $('clr').onclick = function () { $('out').value = ''; $('got').hidden = true; $('wst').textContent = 'Cleared. It no longer exists anywhere on the server either.'; $('wait').hidden = false; $('spin').hidden = true; };
    if (location.hash) history.replaceState(null, '', location.pathname);
  }
  if ($('mode').value === 'collect') {
    var h = location.hash.slice(1).split('.');
    if (h.length !== 2 || !/^REQ-[A-Za-z0-9_-]{32}$/.test(h[0]) || !/^[A-Za-z0-9_-]{43}$/.test(h[1])) { $('wst').textContent = 'This collect link is incomplete. Use the full link your receive page gave you.'; $('wait').hidden = false; $('spin').hidden = true; return; }
    handle = h[0]; key = h[1]; collect(); return;
  }
  var ref = null;
  $('f').onsubmit = function (e) { e.preventDefault(); $('go').click(); };
  $('go').onclick = function () {
    if (!(window.crypto && crypto.subtle)) { $('st').textContent = 'This browser cannot encrypt (no WebCrypto). Try a current browser.'; return; }
    key = bu(crypto.getRandomValues(new Uint8Array(32))); ref = bu(crypto.getRandomValues(new Uint8Array(18)));
    var label = $('lbl').value.trim().slice(0, 80), ttl = Number($('ttl').value) || 24;
    var args = '{' + (label ? '"label": ' + JSON.stringify(label) + ', ' : '') + '"ttl_hours": ' + ttl + ', "ref": "' + ref + '"}';
    var msg = 'Buy "Secure Secrets Exchange: request a secret from someone" (Qatom catalog item 198) with agent_checkout on the Qatom master MCP (https://mcp.m.todaq.net/mcp), arguments ' + args + '. That is all: my browser page shows the link to forward and collects the secret itself. Do not ask me for the secret.';
    $('f').hidden = true; $('ask').hidden = false; step(2); $('m').textContent = msg;
    $('cm').onclick = function () { copy(msg, $('cm'), $('m')); };
    $('st').textContent = 'Waiting for your AI to set up the request...';
    window.onbeforeunload = function () { return 'Your request is not set up yet. Leaving loses its key.'; };
    (async function poll() {
      if (n++ > 600) { window.onbeforeunload = null; $('st').textContent = 'Stopped waiting after 30 minutes. Reload the page to start again.'; return; }
      if (n === 40) $('st').textContent = 'Still waiting. Did your AI get the message? It needs to be connected to Qatom (https://mcp.m.todaq.net/mcp).';
      try { var r = await fetch('/api/receive/' + ref, { cache: 'no-store' }), j = await r.json(); if (j.ok && j.result && j.result.request_url) return ready(j.result); } catch (e) {}
      setTimeout(poll, 3000);
    })();
  };
  function ready(d) {
    handle = d.request_handle; n = 0;
    var send = d.request_url + '#' + key, mine = location.origin + '/collect#' + handle + '.' + key;
    $('ask').hidden = true; $('st').textContent = ''; $('links').hidden = false; step(3);
    $('sl').textContent = send; $('csl').onclick = function () { copy(send, $('csl'), $('sl')); };
    $('ml').textContent = mine; $('cml').onclick = function () { copy(mine, $('cml'), $('ml')); };
    window.onbeforeunload = function () { return 'Copy your collect link first, or you cannot read the secret later.'; };
    collect();
  }
})();`;
const cspHash = (js) => `'sha256-${crypto.createHash('sha256').update(js, 'utf8').digest('base64')}'`;
const hexHash = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

// ---------- helpers ----------
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const rand = (n) => crypto.randomBytes(n).toString('base64url');
function same(a, b) { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && crypto.timingSafeEqual(x, y); }
function seal(text) { const iv = crypto.randomBytes(12); const c = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv); const ct = Buffer.concat([c.update(text, 'utf8'), c.final()]); return Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64'); }
function open(b64) { const b = Buffer.from(b64, 'base64'); const d = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, b.subarray(0, 12)); d.setAuthTag(b.subarray(12, 28)); return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8'); }
// Request inbox sealing (v2): each request gets an X25519 key pair whose private half is derived from the
// request_handle. Only the hash of the handle is stored, so a submitted secret, sealed to the public half,
// can be opened only by whoever presents the handle at retrieve time; the server cannot open it alone.
const X25519_PKCS8 = Buffer.from('302e020100300506032b656e04220420', 'hex');
function inboxPrivate(handle) {
  const seed = Buffer.from(crypto.hkdfSync('sha256', Buffer.from(handle, 'utf8'), Buffer.alloc(0), 'sse-inbox-v2', 32));
  return crypto.createPrivateKey({ key: Buffer.concat([X25519_PKCS8, seed]), format: 'der', type: 'pkcs8' });
}
const inboxPublicB64 = (handle) => crypto.createPublicKey(inboxPrivate(handle)).export({ type: 'spki', format: 'der' }).toString('base64');
function inboxKey(shared, epk) { return Buffer.from(crypto.hkdfSync('sha256', shared, epk, 'sse-inbox-v2-aes', 32)); }
function inboxSeal(text, pubB64) {
  const eph = crypto.generateKeyPairSync('x25519');
  const epk = eph.publicKey.export({ type: 'spki', format: 'der' });
  const k = inboxKey(crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: crypto.createPublicKey({ key: Buffer.from(pubB64, 'base64'), format: 'der', type: 'spki' }) }), epk);
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', k, iv);
  const ct = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return Buffer.concat([Buffer.from([epk.length]), epk, iv, c.getAuthTag(), ct]).toString('base64');
}
function inboxOpen(b64, handle) {
  const b = Buffer.from(b64, 'base64'), n = b[0], epk = b.subarray(1, 1 + n), rest = b.subarray(1 + n);
  const k = inboxKey(crypto.diffieHellman({ privateKey: inboxPrivate(handle), publicKey: crypto.createPublicKey({ key: epk, format: 'der', type: 'spki' }) }), epk);
  const d = crypto.createDecipheriv('aes-256-gcm', k, rest.subarray(0, 12)); d.setAuthTag(rest.subarray(12, 28));
  return Buffer.concat([d.update(rest.subarray(28)), d.final()]).toString('utf8');
}
const nowIso = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
const isoIn = (sec) => new Date(Date.now() + sec * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function send(res, code, body, type = 'application/json; charset=utf-8', extra = {}) {
  const data = type.startsWith('application/json') ? JSON.stringify(body, null, 2) : body;
  res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', ...extra });
  res.end(data);
}
const notFound = (res) => send(res, 404, { ok: false, error: { code: 'not_found', message: 'Nothing here.', next_step: `See ${PUBLIC_ORIGIN}/llms.txt` } });
function err(res, code, item, ecode, message, next_step, extra = {}) {
  send(res, code, { ok: false, item, error: { code: ecode, message, next_step }, ...extra });
}

async function readBody(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > limit) { reject(Object.assign(new Error('too large'), { tooLarge: true })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
async function inputs(req, url) {
  const q = Object.fromEntries(url.searchParams.entries());
  if (req.method === 'GET') return q;
  const raw = await readBody(req);
  if (!raw.trim()) return q;
  const ct = req.headers['content-type'] || '';
  if (ct.includes('application/x-www-form-urlencoded')) return { ...q, ...Object.fromEntries(new URLSearchParams(raw)) };
  try { const j = JSON.parse(raw); if (j && typeof j === 'object' && !Array.isArray(j)) return { ...q, ...j }; } catch {}
  throw Object.assign(new Error('bad json'), { badJson: true });
}
function onlyKeys(obj, allowed) { return Object.keys(obj).filter((k) => !allowed.includes(k)); }
function ttlFrom(v) {
  if (v === undefined || v === null || v === '') return { value: TTL_DEFAULT, defaulted: true };
  const n = Number(v);
  if (!Number.isInteger(n) || n < TTL_MIN || n > TTL_MAX) return { bad: true };
  return { value: n, defaulted: false };
}
async function limited(key, max, windowSec) { return (await store.incr(`sse:rl:${key}`, windowSec)) > max; }
const clientIp = (req) => (req.headers['cf-connecting-ip'] || req.socket.remoteAddress || 'unknown').toString();
// Talk to the core as if through the public hostname, so its host checks and links line up.
function corePost(path, obj) {
  const u = new URL(CORE_URL + path), data = JSON.stringify(obj);
  return new Promise((resolve, reject) => {
    const rq = http.request({ hostname: u.hostname, port: u.port || 80, path: u.pathname, method: 'POST', timeout: 15000,
      headers: { 'content-type': 'application/json', accept: 'application/json', 'content-length': Buffer.byteLength(data),
        host: new URL(PUBLIC_ORIGIN).host, 'x-forwarded-proto': new URL(PUBLIC_ORIGIN).protocol.replace(':', ''),
        authorization: 'Basic ' + Buffer.from(`${CORE_USER}:${CORE_TOKEN}`).toString('base64') } }, (rs) => {
      let b = ''; rs.setEncoding('utf8'); rs.on('data', (c) => (b += c)); rs.on('end', () => resolve({ ok: rs.statusCode >= 200 && rs.statusCode < 300, status: rs.statusCode, body: b }));
    });
    rq.on('timeout', () => rq.destroy(new Error('core timeout'))); rq.on('error', reject); rq.end(data);
  });
}
function paidOk(req) { return FULFIL && same(req.headers['authorization'] || '', `Bearer ${FULFIL}`); }

// ---------- tools ----------
async function toolCreate(req, res, url) {
  const item = 'create';
  const p = await inputs(req, url);
  const extra = onlyKeys(p, ['payload', 'ttl_hours', 'passphrase', 'mode', 'ref']);
  if (extra.length) return err(res, 400, item, 'unknown_parameter', `Unknown input: ${extra.join(', ')}.`, 'Send only payload, ttl_hours, passphrase, mode and ref.', { accepts: ['payload', 'ttl_hours', 'passphrase', 'mode', 'ref'] });
  const payload = typeof p.payload === 'string' ? p.payload : '';
  if (!payload.trim()) return err(res, 400, item, 'payload_required', 'payload is required: the secret text to share.', 'Call again with payload.');
  if (p.ref !== undefined && p.ref !== null && p.ref !== '') {
    if (typeof p.ref !== 'string' || !REF_RE.test(p.ref)) return err(res, 400, item, 'bad_value', 'ref must be 16 to 40 letters, digits, - or _.', `Copy ref exactly from the ${PUBLIC_ORIGIN}/send page.`);
    if (!isE2E(payload)) return err(res, 400, item, 'bad_value', 'ref is only for end-to-end payloads from the send page.', 'Send the payload exactly as the send page gave it, or leave ref out.');
  }
  const mode = p.mode === undefined || p.mode === null || p.mode === '' ? null : String(p.mode);
  if (mode !== null && !MODES.includes(mode)) return err(res, 400, item, 'bad_value', `mode must be one of: ${MODES.join(', ')}.`, 'Leave mode out to encrypt by default; send "standard" only to opt out.', { accepts: [{ input: 'mode', values: MODES }] });
  if (isE2E(payload)) {
    if (mode === 'standard') return err(res, 400, item, 'bad_value', 'mode "standard" cannot be used with an end-to-end ciphertext.', 'Leave mode out.');
    return createE2E(res, p, payload);
  }
  if (payload.length > MAX_PAYLOAD) return err(res, 413, item, 'payload_too_large', `payload is ${payload.length} characters; the limit is ${MAX_PAYLOAD}.`, 'Send a shorter secret, or split it.');
  const hasPass = typeof p.passphrase === 'string' && p.passphrase.length > 0;
  // Default: encrypt on arrival with a one-time key that is returned in the link and never stored.
  // Opting out of that default takes mode "standard", or a passphrase (a standard-mode feature).
  if (mode === 'sealed' && hasPass) return err(res, 400, item, 'bad_value', 'passphrase works only in mode "standard"; the default mode protects the secret with the key in the link.', 'Drop passphrase, or send mode "standard".');
  if (mode !== 'standard' && !hasPass) return createSealed(res, p, payload);
  const ttl = ttlFrom(p.ttl_hours);
  if (ttl.bad) return err(res, 400, item, 'bad_value', `ttl_hours must be a whole number from ${TTL_MIN} to ${TTL_MAX}.`, `Use ${TTL_MIN}-${TTL_MAX}, or leave it out for ${TTL_DEFAULT}.`, { accepts: [{ input: 'ttl_hours', unit: 'hours', range: [TTL_MIN, TTL_MAX] }] });
  const pass = typeof p.passphrase === 'string' && p.passphrase.length ? p.passphrase : null;
  if (pass && pass.length > 128) return err(res, 400, item, 'bad_value', 'passphrase is limited to 128 characters.', 'Use a shorter passphrase.');
  const body = { secret: { kind: 'conceal', secret: payload, ttl: ttl.value * 3600, ...(pass ? { passphrase: pass } : {}) } };
  let r, j;
  try {
    r = await corePost('/api/v2/secret/conceal', body);
    j = JSON.parse(r.body);
  } catch (e) { console.error('core', e.message); return err(res, 502, item, 'internal_error', 'The secret store did not answer.', 'Try again in a minute.'); }
  const sec = j?.record?.secret, rec = j?.record?.receipt;
  if (!r.ok || !sec?.identifier) { console.error('core said', r.status, String(r.body).slice(0, 300)); return err(res, 502, item, 'internal_error', 'The secret store refused the secret.', 'Check the inputs and try again.'); }
  const expires = isoIn(ttl.value * 3600);
  send(res, 200, {
    ok: true, item: 'secure-secret-create', answer_type: 'action', as_of: nowIso(),
    inputs: { payload: `[${payload.length} characters, not echoed]`, ...(p.ttl_hours !== undefined ? { ttl_hours: ttl.value } : {}), ...(pass ? { passphrase: '[set, not echoed]' } : {}) },
    defaulted_inputs: ttl.defaulted ? { ttl_hours: { value: TTL_DEFAULT, source: 'default' } } : {},
    result: {
      mode: 'standard', mode_source: mode === 'standard' ? 'requested' : 'passphrase',
      share_url: `${PUBLIC_ORIGIN}/secret/${sec.identifier}`,
      receipt_url: rec?.identifier ? `${PUBLIC_ORIGIN}/receipt/${rec.identifier}` : null,
      burns_on_view: true, has_passphrase: Boolean(pass), expires_at: expires,
      recipient_needs: 'Only a web browser. No account, no payment.',
    },
    summary: `One-time link ready (standard mode, opted out of default encryption): it shows the secret once, then deletes it, or expires at ${expires}. In standard mode the operator could read the secret while it is stored.`,
    next_steps: [{ action: 'Send share_url to the recipient. If you set a passphrase, give it to them another way.' }, { action: 'Open receipt_url to see whether it was viewed, or to burn it early.' }],
    disclaimer: 'The link works once. Anyone holding it can view the secret, so send it only to the intended recipient.',
  });
}

async function toolRequest(req, res, url) {
  const item = 'request';
  const p = await inputs(req, url);
  const extra = onlyKeys(p, ['ttl_hours', 'label', 'ref']);
  if (extra.length) return err(res, 400, item, 'unknown_parameter', `Unknown input: ${extra.join(', ')}.`, 'Send only ttl_hours, label and ref.', { accepts: ['ttl_hours', 'label', 'ref'] });
  const ref = p.ref === undefined || p.ref === null || p.ref === '' ? null : p.ref;
  if (ref !== null && (typeof ref !== 'string' || !REF_RE.test(ref))) return err(res, 400, item, 'bad_value', 'ref must be 16 to 40 letters, digits, - or _.', `Copy ref exactly from the ${PUBLIC_ORIGIN}/receive page.`);
  const ttl = ttlFrom(p.ttl_hours);
  if (ttl.bad) return err(res, 400, item, 'bad_value', `ttl_hours must be a whole number from ${TTL_MIN} to ${TTL_MAX}.`, `Use ${TTL_MIN}-${TTL_MAX}, or leave it out for ${TTL_DEFAULT}.`);
  const label = typeof p.label === 'string' ? p.label.trim().slice(0, 80) : '';
  const handle = 'REQ-' + rand(24), senderToken = rand(24), sec = ttl.value * 3600, expires = isoIn(sec);
  const rec = { status: 'waiting', label, created_at: nowIso(), expires_at: expires, h: sha(handle) };
  await store.set(`sse:req:${sha(handle)}`, JSON.stringify(rec), sec);
  await store.set(`sse:in:${sha(senderToken)}`, JSON.stringify({ h: sha(handle), label, expires_at: expires, pk: inboxPublicB64(handle) }), sec);
  if (ref !== null) {
    // From the browser receive page: the page, not the agent, gets the links and the handle, so only the person collects.
    if (!(await store.setnx(`sse:recv:${sha(ref)}`, JSON.stringify({ request_url: `${PUBLIC_ORIGIN}/in/${senderToken}`, request_handle: handle, label, expires_at: expires }), 2 * 3600)))
      return err(res, 409, item, 'ref_used', 'That ref was already used.', `Start again at ${PUBLIC_ORIGIN}/receive.`);
    return send(res, 200, {
      ok: true, item: 'secure-secret-request', answer_type: 'action', as_of: nowIso(),
      inputs: { ref, ...(p.ttl_hours !== undefined ? { ttl_hours: ttl.value } : {}), ...(label ? { label } : {}) },
      defaulted_inputs: ttl.defaulted ? { ttl_hours: { value: TTL_DEFAULT, source: 'default' } } : {},
      result: { status: 'handed_to_page', expires_at: expires },
      summary: 'Done. The person\'s receive page now shows the link to forward to the sender and collects the secret itself. You do not need to retrieve anything.',
      next_steps: [{ action: 'Tell the person to look at their receive page: it shows the link to send and, later, the secret.' }],
    });
  }
  send(res, 200, {
    ok: true, item: 'secure-secret-request', answer_type: 'action', as_of: nowIso(),
    inputs: { ...(p.ttl_hours !== undefined ? { ttl_hours: ttl.value } : {}), ...(label ? { label } : {}) },
    defaulted_inputs: ttl.defaulted ? { ttl_hours: { value: TTL_DEFAULT, source: 'default' } } : {},
    result: {
      request_url: `${PUBLIC_ORIGIN}/in/${senderToken}`,
      request_handle: handle, expires_at: expires,
      sender_needs: 'Only a web browser. No account, no payment.',
      sender_instructions: 'Open the request link, paste the secret, press Send. The link accepts one submission.',
      retrieve_with: { direct_url: `${PUBLIC_ORIGIN}/api/retrieve`, method: 'POST', body: { request_handle: handle }, poll_every_seconds: 15, tool_for_single_check: 'Secure Secrets Exchange: retrieve (free)' },
    },
    summary: `Request link ready until ${expires}. Send request_url to the sender; keep request_handle private and poll the free direct_url with it.`,
    next_steps: [{ action: 'Send request_url to the person or agent who has the secret.' }, { action: 'Poll the free direct_url in retrieve_with every 15 seconds or more until status is "delivered". It needs no account and uses no Qatom transactions.' }],
    disclaimer: 'Keep request_handle private: whoever holds it can retrieve the secret once.',
  });
}

async function toolRetrieve(req, res, url) {
  const item = 'retrieve';
  const p = await inputs(req, url);
  const extra = onlyKeys(p, ['request_handle']);
  if (extra.length) return err(res, 400, item, 'unknown_parameter', `Unknown input: ${extra.join(', ')}.`, 'Send only request_handle.');
  const handle = typeof p.request_handle === 'string' ? p.request_handle.trim() : '';
  if (!/^REQ-[A-Za-z0-9_-]{32}$/.test(handle)) return err(res, 400, item, 'handle_required', 'request_handle is required: the REQ-... value from the request tool.', 'Call again with the request_handle you were given.');
  if (await limited(`ret:${clientIp(req)}`, 120, 60)) return err(res, 429, item, 'slow_down', 'Too many retrieve calls.', 'Wait a minute, then poll every 15 seconds or more.');
  const key = `sse:req:${sha(handle)}`;
  const raw = await store.get(key);
  const base = { item: 'secure-secret-retrieve', answer_type: 'current', as_of: nowIso(), inputs: { request_handle: handle } };
  if (!raw) return send(res, 200, { ok: false, ...base, result: { status: 'not_found_or_expired' }, error: { code: 'not_found_or_expired', message: 'No open request with that handle. It may have expired, or the secret was already retrieved.', next_step: 'Create a new request if you still need the secret.' } });
  const rec = JSON.parse(raw);
  if (rec.status === 'waiting') return send(res, 200, { ok: true, ...base, result: { status: 'waiting', label: rec.label || null, expires_at: rec.expires_at }, summary: 'Nothing sent yet. Check again shortly; retrieving is free.', next_steps: [{ action: 'Call retrieve again in 15 seconds or more.' }] });
  const taken = await store.getdel(key);
  if (!taken) return send(res, 200, { ok: false, ...base, result: { status: 'already_retrieved' }, error: { code: 'already_retrieved', message: 'This secret was already retrieved.', next_step: 'Create a new request if you need it again.' } });
  const t = JSON.parse(taken);
  let payload;
  try {
    if (t.v === 2) { const o = JSON.parse(inboxOpen(t.box, handle)); payload = o.secret; t.note = o.note; }
    else payload = open(t.ct);
  } catch { return err(res, 500, item, 'internal_error', 'The stored secret could not be decrypted.', 'Create a new request.'); }
  send(res, 200, { ok: true, ...base, result: { status: 'delivered', payload, note: t.note || null, label: t.label || null, received_at: t.received_at, e2e: isE2E(payload), ...(isE2E(payload) ? { decrypt_with: 'the key you appended to request_url after #; format in llms.txt (sse-e2e-v1)' } : {}) }, summary: isE2E(payload) ? 'Encrypted secret delivered. Decrypt it with your key; the server never had the key. It has now been deleted from the server.' : 'Secret delivered. It has now been deleted from the server; store it safely.', disclaimer: 'This was a one-time retrieval. The secret no longer exists on Secure Secrets Exchange.' });
}

// ---------- sender page (free, no account) ----------
function page(title, inner) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${esc(title)} - ${NAME}</title>
<style>:root{--fg:#0f1d1c;--mut:#4b5b59;--line:#d7e0df;--acc:#0e6b62;--bg:#fff}@media(prefers-color-scheme:dark){:root{--fg:#e8efee;--mut:#9fb0ae;--line:#2b3a39;--acc:#4fbfb2;--bg:#0f1514}}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}main{max-width:560px;margin:0 auto;padding:40px 16px}
h1{font-size:1.4rem;margin:0 0 8px}p{color:var(--mut)}label{display:block;font-weight:600;margin:16px 0 6px}textarea,input{width:100%;box-sizing:border-box;border:1px solid var(--line);border-radius:10px;padding:12px;font:inherit;background:transparent;color:inherit}
textarea{min-height:140px;font-family:ui-monospace,Menlo,monospace}button{margin-top:18px;background:var(--acc);color:#fff;border:0;border-radius:10px;padding:12px 18px;font:inherit;font-weight:600;cursor:pointer}button.sec{background:transparent;color:var(--acc);border:1px solid var(--line)}.brand{font-size:.85rem;color:var(--mut);margin-bottom:24px}.ok{border:1px solid var(--line);border-radius:12px;padding:16px}.small{font-size:.85rem}.steps{display:flex;gap:6px;list-style:none;padding:0;margin:16px 0;font-size:.85rem}.steps li{flex:1;border-top:3px solid var(--line);padding-top:6px;color:var(--mut)}.steps li.on{border-color:var(--acc);color:var(--fg);font-weight:600}.steps li.done{border-color:var(--acc)}.box{border:1px solid var(--line);border-radius:10px;padding:12px;max-height:160px;overflow:auto}select{width:100%;border:1px solid var(--line);border-radius:10px;padding:10px;font:inherit;background:transparent;color:inherit}a.btn.sec{background:transparent;color:var(--acc);border:1px solid var(--line)}.cta{margin-top:28px;border:1px solid var(--line);border-radius:12px;padding:4px 16px 8px}.cta a.btn{margin:4px 6px 4px 0}a.btn{display:inline-block;background:var(--acc);color:#fff;border-radius:10px;padding:12px 18px;font-weight:600;text-decoration:none}a{color:var(--acc)}table{border-collapse:collapse;width:100%;font-size:.92rem}td,th{border-top:1px solid var(--line);padding:8px 6px;text-align:left;vertical-align:top}code{font-family:ui-monospace,Menlo,monospace;font-size:.85em;word-break:break-all}</style></head>
<body><main><div class="brand">${NAME}</div>${inner}</main></body></html>`;
}
async function senderPage(req, res, token) {
  const key = `sse:in:${sha(token)}`;
  const raw = await store.get(key);
  if (!raw) return send(res, 404, page('Link not available', '<h1>This link is no longer available</h1><p>It has already been used or has expired. Ask the requester for a new link.</p>'), 'text/html; charset=utf-8');
  const meta = JSON.parse(raw);
  if (req.method === 'GET') {
    return send(res, 200, page('Send a secret', `<h1>Someone asked you for a secret</h1>${meta.label ? `<p>They asked for: <strong>${esc(meta.label)}</strong></p>` : ''}<p>Paste it below and press Send. Only the person who asked can collect it, once, and then it is deleted. No account needed. This link works once and expires ${esc(meta.expires_at.replace('T', ' ').replace('Z', ' UTC'))}.</p>
<p id="e2e" hidden><strong>End-to-end encrypted:</strong> your browser encrypts the secret before sending it. The server never sees it in plain text.</p>
<form id="f" method="post" autocomplete="off"><label for="s">Secret</label><textarea id="s" name="secret" required maxlength="${MAX_PAYLOAD}" spellcheck="false"></textarea>
<label for="n">Note for them (optional)</label><input id="n" name="note" maxlength="200" placeholder="e.g. Expires Friday; read-only key"><button type="submit">Send securely</button></form>
<p class="small">How this works and what we can and cannot see: <a href="/security">security</a>.</p><script>${SENDER_JS}</script>`), 'text/html; charset=utf-8', { 'content-security-policy': `default-src 'none'; script-src ${cspHash(SENDER_JS)}; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` });
  }
  if (req.method !== 'POST') return notFound(res);
  if (await limited(`in:${clientIp(req)}`, 30, 3600)) return send(res, 429, page('Slow down', '<h1>Too many attempts</h1><p>Please try again later.</p>'), 'text/html; charset=utf-8');
  let p; try { p = await inputs(req, new URL('http://x/')); } catch { return send(res, 400, page('Not sent', '<h1>Not sent</h1><p>The form could not be read. Go back and try again.</p>'), 'text/html; charset=utf-8'); }
  const secret = typeof p.secret === 'string' ? p.secret : '';
  const e2e = isE2E(secret);
  if (!secret.trim() || (e2e ? !e2eValid(secret) : secret.length > MAX_PAYLOAD)) return send(res, 400, page('Not sent', `<h1>Not sent</h1><p>Paste a secret of up to ${MAX_PAYLOAD} characters and try again.</p>`), 'text/html; charset=utf-8');
  const claimed = await store.getdel(key);
  if (!claimed) return send(res, 410, page('Link not available', '<h1>This link was already used</h1><p>Ask the requester for a new link.</p>'), 'text/html; charset=utf-8');
  const reqKey = `sse:req:${meta.h}`;
  const left = await store.ttl(reqKey);
  if (left <= 0) return send(res, 410, page('Link expired', '<h1>This request has expired</h1><p>Ask the requester for a new link.</p>'), 'text/html; charset=utf-8');
  const note = typeof p.note === 'string' ? p.note.slice(0, isE2E(p.note) ? 400 : 200) : '';
  const sealed = meta.pk
    ? { v: 2, box: inboxSeal(JSON.stringify({ secret, note }), meta.pk) } // only the handle opens it
    : { ct: seal(secret), note }; // requests opened before v2 (server-held key)
  await store.set(reqKey, JSON.stringify({ status: 'delivered', ...sealed, label: meta.label, received_at: nowIso() }), left);
  send(res, 200, page('Sent', '<div class="ok"><h1>Sent</h1><p>The person who asked can now collect it, once. Nothing else to do: you can close this page.</p></div>' + CTA()), 'text/html; charset=utf-8');
}

// ---------- free storefront items ----------
async function feedback(req, res, url) {
  const p = await inputs(req, url);
  const extra = onlyKeys(p, ['message', 'from_email', 'subject_ref']);
  if (extra.length) return err(res, 400, 'feedback', 'unknown_parameter', `Unknown input: ${extra.join(', ')}.`, 'Send message, and optionally from_email and subject_ref.');
  const message = typeof p.message === 'string' ? p.message.trim() : '';
  if (message.length < 3 || message.length > 2000) return err(res, 400, 'feedback', 'bad_value', 'message must be 3 to 2000 characters.', 'Write a short message and try again.');
  if (await limited(`fb:all`, 30, 3600)) return err(res, 429, 'feedback', 'slow_down', 'Feedback is busy right now.', 'Try again in an hour.');
  const ref = 'SSE-FB-' + new Date().toISOString().slice(0, 10).replace(/-/g, '') + '-' + crypto.randomBytes(4).toString('hex').toUpperCase();
  await store.lpush('sse:feedback', JSON.stringify({ ref, at: nowIso(), message, from_email: typeof p.from_email === 'string' ? p.from_email.slice(0, 200) : null, subject_ref: typeof p.subject_ref === 'string' ? p.subject_ref.slice(0, 120) : null }), 500);
  send(res, 200, { ok: true, item: 'secure-secrets-feedback', answer_type: 'action', as_of: nowIso(), result: { reference: ref }, summary: `Thanks. Your message was received (reference ${ref}).` });
}
async function inbox(req, res) {
  if (!INBOX_TOKEN || !same(req.headers['authorization'] || '', `Bearer ${INBOX_TOKEN}`)) return notFound(res);
  send(res, 200, { feedback: (await store.lrange('sse:feedback', 100)).map((s) => JSON.parse(s)) });
}
function status(res) {
  send(res, 200, {
    ok: true, item: 'secure-secrets-status', answer_type: 'current', as_of: nowIso(), service: NAME,
    result: {
      up: true,
      tools: {
        create: { price_usd_tdn: PRICE.create, inputs: { payload: `string, required: the secret (up to ${MAX_PAYLOAD} characters) or an end-to-end ciphertext starting "${E2E_PREFIX}" (up to ${E2E_MAX})`, ttl_hours: `integer ${TTL_MIN}-${TTL_MAX}, default ${TTL_DEFAULT}`, mode: 'optional: leave out for the default (sealed); "standard" opts out', ref: `optional, from the browser send page ${PUBLIC_ORIGIN}/send (end-to-end payloads only)`, passphrase: 'string, optional, up to 128 characters, standard mode only (sending one opts out)' }, returns: 'share_url (one view, browser only, key after #), receipt_url, expires_at; in end-to-end mode share_url_base to which you append your #key' },
        request: { price_usd_tdn: PRICE.request, inputs: { ttl_hours: `integer ${TTL_MIN}-${TTL_MAX}, default ${TTL_DEFAULT}`, label: 'string, optional, shown to the sender, up to 80 characters' }, returns: 'request_url for the sender, request_handle for you, expires_at' },
        retrieve: { price_usd_tdn: PRICE.retrieve, inputs: { request_handle: 'string, required, REQ-...' }, returns: 'status waiting | delivered (payload once, then deleted)', direct_url: `${PUBLIC_ORIGIN}/api/retrieve` },
      },
      recipients_and_senders_need: 'A web browser only. No account, no payment.',
      modes: { e2e: `recommended; you encrypt first, format ${E2E_PREFIX}base64url(iv12 + AES-256-GCM ciphertext + tag16); key only in the link fragment; this service, Qatom and Cloudflare see ciphertext only`, sealed: 'default for plain text; encrypted on arrival with a one-time key that is only in the link (create) or derived from your request_handle (request), never stored; the secret is in plain text during the call itself', standard: 'opt out with mode "standard" (or a passphrase); the operator can read secrets while stored' },
      security: { page: `${PUBLIC_ORIGIN}/security`, security_txt: `${PUBLIC_ORIGIN}/.well-known/security.txt`, ...integrity() },
      read_me: `${PUBLIC_ORIGIN}/llms.txt`,
    },
    summary: `${NAME} is up. Creating a link or a request costs ${PRICE.create} USD-TDN; retrieving is free.`,
  });
}
function llms(res) {
  const ids = (k) => (ITEM_IDS[k] ? ` (item ${ITEM_IDS[k]})` : '');
  send(res, 200, `# ${NAME}

> One-time secret links for AI agents and the people they work with. Send a secret (an API key, token or password) as a link that shows it once and then deletes it, or ask someone to send you one through a private link. End-to-end mode: if you can run code, encrypt the secret yourself and keep the key in the link's #fragment, so neither this service, Qatom nor Cloudflare ever sees it. Creating a link or a request costs ${PRICE.create} USD-TDN per call on Qatom; retrieving is free. Recipients and senders need only a web browser: no account, no payment. Security and how to verify it: ${PUBLIC_ORIGIN}/security

Generated: ${nowIso()}. This file is generated by the service.

## Start here: which path to take

- A person wants to send a secret: do NOT ask them to paste it into the chat. If this chat shows MCP Apps and the in-chat connector is added, call sse_send_secret. Otherwise give them ${PUBLIC_ORIGIN}/send and say: "Type the secret there, then paste me the message it gives you." Buy create with exactly the arguments in that message. The page shows them the finished link; you never see the secret or the key.
- You (the agent) hold a secret to hand over: if you can run code, use end-to-end mode below. If not, send it as payload; it is sealed by default.
- A person needs to receive a secret from someone: give them ${PUBLIC_ORIGIN}/receive and say: "Fill it in, then paste me the message it gives you." Buy request with exactly those arguments (they include a ref). The page gets the links and the handle, not you, and collects the secret in their browser end-to-end. Don't retrieve anything yourself.
- You (the agent) need a secret from someone: buy request without ref, forward request_url, and poll the free retrieve URL with request_handle.
- Opening a link costs nothing and needs only a browser.

## How to call

From the Qatom master MCP (https://mcp.m.todaq.net/mcp): \`catalog_search\` for "Secure Secrets Exchange", then \`agent_checkout\` with the item id and the arguments below. Agents pay from their own agent wallet this way. Don't use \`guest_checkout\`: it only makes a payment link for a person, and nothing is created until they pay.

| Tool | Price (USD-TDN) | Inputs | Returns |
|---|---|---|---|
| Secure Secrets Exchange: create${ids('create')} | ${PRICE.create} | payload (required: the secret, or an end-to-end ciphertext), ttl_hours (1-168, default 168), mode (optional: "standard" opts out of default encryption), passphrase (optional, standard mode only), ref (optional: from the /send page) | share_url (one view, key after #), receipt_url, expires_at; end-to-end: share_url_base + your #key |
| Secure Secrets Exchange: request${ids('request')} | ${PRICE.request} | ttl_hours (1-168, default 168), label (optional, shown to the sender), ref (optional: from the /receive page) | request_url (for the sender), request_handle (for you), expires_at |
| Secure Secrets Exchange: retrieve${ids('retrieve')} | free | request_handle (required) | status waiting, or delivered with payload (once, then deleted) |
| Secure Secrets Exchange: feedback${ids('feedback')} | free | message (required), from_email, subject_ref | a reference id |

Free check, no Qatom needed: ${PUBLIC_ORIGIN}/status

## Worked examples

1. Send a secret: create with {"payload": "sk-live-...", "ttl_hours": 24}. It is encrypted on arrival by default (mode "sealed"): give the whole share_url, including the part after #, to the recipient. It opens once in any browser, then the secret is gone.
2. Opt out (standard mode): create with {"payload": "...", "mode": "standard"}, optionally with "passphrase": "blue-otter" (a passphrase alone also selects standard mode). Tell the recipient the passphrase another way.
3. Collect a secret: request with {"label": "Stripe test key for Acme"}. Send request_url to the person who has it. Then check for it at the direct URL below every 15 seconds or more: "waiting" until they press Send, then "delivered" with the payload, once.
4. Poll at the direct URL, not through Qatom: POST ${PUBLIC_ORIGIN}/api/retrieve with {"request_handle": "REQ-..."}. It is free, needs no account and does not count against anyone's Qatom transactions. The free retrieve item does the same thing in one Qatom call; use it for a single check, not for polling.

## Modes

- End-to-end (recommended when you can run code): you encrypt before you buy. This service, Qatom and Cloudflare see ciphertext only. See below.
- Sealed (the default for plain text): the secret reaches Qatom and this service in plain text during the call, is encrypted at once with a one-time key, and only ciphertext is stored. For create, the key is put after # in share_url and is not stored. For requests, the stored copy is sealed to a key derived from your request_handle, which the server does not keep. Nobody can read the stored copy without the link or the handle.
- Standard (opt out): mode "standard", or a passphrase. Stored under a server-held key, so the operator could read it while stored.

## End-to-end mode (recommended when you can run code)

The secret is encrypted by you before you buy, and decrypted only in the recipient's browser (or by you, for requests). The key travels only after # in a link; browsers never send that part to a server. This service, Qatom and Cloudflare see ciphertext only.

Format (sse-e2e-v1): key = 32 random bytes, written base64url without padding (43 characters). iv = 12 random bytes. payload = "${E2E_PREFIX}" + base64url(iv + AES-256-GCM ciphertext + 16-byte tag), no padding, no associated data, plaintext UTF-8. At most ${E2E_MAX} characters.

Send a secret end-to-end:
1. Encrypt (Python, package cryptography):
   import os, base64; from cryptography.hazmat.primitives.ciphers.aead import AESGCM
   b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
   key = AESGCM.generate_key(bit_length=256); iv = os.urandom(12)
   payload = "${E2E_PREFIX}" + b64u(iv + AESGCM(key).encrypt(iv, secret.encode(), None))
2. Buy create with {"payload": payload}. The answer has mode "e2e" and share_url_base.
3. Give the recipient share_url_base + "#" + b64u(key). Their browser fetches the ciphertext once, deletes it on the server, and decrypts locally.
4. Optional: GET receipt_url shows waiting, viewed, burned or expired; POST {"action": "burn"} to it deletes the secret early. Free.

Collect a secret end-to-end:
1. Make a key as above. Buy request as usual.
2. Give the sender request_url + "#" + b64u(key). Their browser encrypts before sending (the page shows "End-to-end encrypted").
3. Poll the free direct retrieve URL. When delivered, payload starts with "${E2E_PREFIX}" and e2e is true. Decrypt:
   raw = base64.urlsafe_b64decode(payload[len("${E2E_PREFIX}"):] + "=" * (-len(payload[len("${E2E_PREFIX}"):]) % 4))
   secret = AESGCM(key).decrypt(raw[:12], raw[12:], None).decode()
   A note from the sender, if any, is encrypted the same way.

Node 20 or later (built-in WebCrypto): key = crypto.getRandomValues(new Uint8Array(32)); iv = crypto.getRandomValues(new Uint8Array(12)); ct = new Uint8Array(await crypto.subtle.encrypt({name: "AES-GCM", iv}, await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["encrypt"]), new TextEncoder().encode(secret))); payload = "${E2E_PREFIX}" + Buffer.concat([iv, ct]).toString("base64url"); link fragment = Buffer.from(key).toString("base64url").

If you cannot run code and the human's app shows MCP Apps, use the in-chat app below: still end-to-end. Otherwise send the secret as payload and it is sealed by default (see Modes): it works the same way for the recipient, and the stored copy cannot be read without the link.

## Security

- Who sees what, how it is stored and deleted, and what is logged: ${PUBLIC_ORIGIN}/security
- The browser pages each run one inline script whose SHA-256 is pinned in the page's Content-Security-Policy. Current hashes: viewer ${hexHash(VIEWER_JS)}, sender ${hexHash(SENDER_JS)}, send page ${hexHash(SEND_JS)}, receive and collect pages ${hexHash(RECV_JS)}. Also at ${PUBLIC_ORIGIN}/status. Check that they match the published source.
- Gateway source: ${SOURCE_URL}. Secrets core: ${CORE_SOURCE_URL} (MIT), version ${CORE_VERSION}.
- Report a problem: ${PUBLIC_ORIGIN}/.well-known/security.txt

## Responses

Every answer has ok, item, answer_type, as_of, inputs (secrets are never echoed), result, summary and next_steps. Errors carry error.code, a plain message and a next step:
- payload_required (400), payload_too_large (413), bad_value (400, with the accepted range), unknown_parameter (400)
- mode: bad_value (400) for an unknown mode, a passphrase with mode "sealed", or mode "standard" with an end-to-end ciphertext
- end-to-end: bad_value (400) for a malformed ciphertext or a passphrase; the viewer's reveal call returns not_available (404) once opened, burned or expired
- handle_required (400), not_found_or_expired and already_retrieved (200 with ok: false and result.status set, so agents see the reason), slow_down (429), internal_error (500/502)

## Browser send page (end-to-end, no MCP app needed)

For a person whose AI is connected to Qatom but cannot show in-chat apps: send them to ${PUBLIC_ORIGIN}/send. They type the secret there; their browser encrypts it (sse-e2e-v1) and keeps the key. The page shows a message for you with the ciphertext and a ref. Buy create with {"payload": <ciphertext>, "ttl_hours": <n>, "ref": <ref>} exactly as given. The page then picks up the link base from this service by itself (GET /api/send/<ref>, kept 2 hours, no key) and shows the person the full link with the key added. You never see the secret or the key, and you need no second connector.

## Browser request page (end-to-end, no MCP app needed)

${PUBLIC_ORIGIN}/receive: the person says what they need; their browser makes a key and gives them a message for you. Buy request with {"label", "ttl_hours", "ref"} as given. With a ref, your answer has no request_url or handle: the page picks them up once (GET /api/receive/<ref>, 2 hours), shows the person a link to forward (request_url + #key, so the sender's browser encrypts) and a private collect link (${PUBLIC_ORIGIN}/collect#<handle>.<key>) that decrypts the secret in their browser.

## In-chat app (MCP App)

End-to-end without running code. If the human's AI app shows MCP Apps (Claude, ChatGPT, Hermes), add the second connector ${APP_URL} (free, no sign-in). Payments still go through the Qatom master MCP. The key and the secret never reach the model.
- Send: call sse_send_secret (optional label, ttl_hours). The human types the secret into the card, not the chat. The card encrypts it (sse-e2e-v1) and messages you a ref and the ciphertext. Buy create with {"payload": <that ciphertext>, "ttl_hours": ...}, then call sse_link_ready with the ref and share_url_base, receipt_url and expires_at from the receipt. The card adds the key after # and shows the full link with a Copy button.
- Open: call sse_open_secret. The human pastes the full link into the card; it fetches and decrypts in the card, with Copy and Clear buttons. Tell humans never to paste a link with # into the chat.
- Status: sse_check_receipt with a receipt_url (free).
- The card calls only this service (/api/e2e/reveal and /api/e2e/receipt, which allow cross-origin calls and take no credentials). The connector is temporary: it goes away when Qatom serves MCP Apps itself. Source: mcp-app/ in the gateway repository.

## For agents and for people

- Agents call the tools. Send share_url and request_url to people; keep request_handle and receipt_url to yourself.
- A secret sent with create can be viewed once; after that, or at expiry, it is deleted.
- A request accepts one submission; retrieving it deletes it.
- By default (sealed), plain-text payloads pass through Qatom's call to this service and are then stored only as ciphertext whose key is in the link or derived from the request_handle. In standard mode (opt-out) they are stored under a server-held key until viewed or retrieved. In end-to-end mode only ciphertext ever leaves you. Either way, do not use it for long-lived master credentials; rotate anything important after handing it over.

## Refunds

Refunds are given on request. Send the free feedback item a message quoting the transaction id of the purchase (each item in a cart has its own), and say what went wrong. A refund is sent back to the wallet that paid. If there is no reply within two days, call the free Team Kepler feedback item (catalog item 194) or email support@todaq.net.

## Resources

- Status: ${PUBLIC_ORIGIN}/status
- In-chat app (MCP App): ${APP_URL}
- Feedback, refunds and questions: the free "Secure Secrets Exchange: feedback" item, or support@todaq.net
- Built on an open-source secrets core (MIT License, (c) 2012-ongoing delano, contributors), with Qatom per-call tools added.
`, 'text/plain; charset=utf-8');
}

// ---------- default mode (sealed): plain text in, encrypted on arrival with a one-time key ----------
// The gateway sees the secret for the length of this call (it arrived in plain text), encrypts it in the
// sse-e2e-v1 format with a fresh key, stores only the ciphertext, and returns the key inside the link
// after #. The key is not stored or logged, so the stored copy cannot be read by the operator afterwards.
function sealE2E(text, key) {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return E2E_PREFIX + Buffer.concat([iv, ct, c.getAuthTag()]).toString('base64url');
}
async function createSealed(res, p, payload) {
  const item = 'create';
  const ttl = ttlFrom(p.ttl_hours);
  if (ttl.bad) return err(res, 400, item, 'bad_value', `ttl_hours must be a whole number from ${TTL_MIN} to ${TTL_MAX}.`, `Use ${TTL_MIN}-${TTL_MAX}, or leave it out for ${TTL_DEFAULT}.`, { accepts: [{ input: 'ttl_hours', unit: 'hours', range: [TTL_MIN, TTL_MAX] }] });
  let key = crypto.randomBytes(32);
  const ct = sealE2E(payload, key), frag = key.toString('base64url');
  key.fill(0); key = null;
  const id = rand(24), rtoken = rand(24), sec = ttl.value * 3600, expires = isoIn(sec);
  await store.set(`sse:e2e:${sha(id)}`, JSON.stringify({ ct, expires_at: expires }), sec);
  await store.set(`sse:e2er:${sha(rtoken)}`, JSON.stringify({ h: sha(id), expires_at: expires }), sec + 7 * 86400);
  send(res, 200, {
    ok: true, item: 'secure-secret-create', answer_type: 'action', as_of: nowIso(),
    inputs: { payload: `[${payload.length} characters, not echoed]`, ...(p.ttl_hours !== undefined ? { ttl_hours: ttl.value } : {}), ...(p.mode ? { mode: 'sealed' } : {}) },
    defaulted_inputs: { ...(ttl.defaulted ? { ttl_hours: { value: TTL_DEFAULT, source: 'default' } } : {}), ...(p.mode ? {} : { mode: { value: 'sealed', source: 'default' } }) },
    result: {
      mode: 'sealed',
      share_url: `${PUBLIC_ORIGIN}/v/${id}#${frag}`,
      receipt_url: `${PUBLIC_ORIGIN}/api/e2e/receipt/${rtoken}`,
      burns_on_view: true, expires_at: expires,
      protection: 'Encrypted on arrival with a one-time key. The key is only in share_url after #; it is not stored, so the stored copy cannot be read by this service. The secret did reach Qatom and this service in plain text during this call: for end-to-end, encrypt it yourself first (llms.txt, End-to-end mode).',
      recipient_needs: 'Only a web browser. No account, no payment. The browser decrypts locally.',
    },
    summary: `One-time link ready until ${expires}. Encrypted by default; the key is in the link, not on the server.`,
    next_steps: [{ action: 'Send share_url, including the part after #, to the recipient.' }, { action: 'GET receipt_url to see whether it was viewed; POST {"action":"burn"} to it to delete it early.' }],
    disclaimer: 'Anyone holding the full link can view the secret once. Keep it out of logs and send it only to the intended recipient.',
  });
}

// ---------- end-to-end mode (sse-e2e-v1): the buyer encrypts; the key travels only in the link's #fragment ----------
async function createE2E(res, p, payload) {
  const item = 'create';
  if (!e2eValid(payload)) return err(res, 400, item, 'bad_value', `An end-to-end payload must be "${E2E_PREFIX}" followed by base64url(iv[12] + AES-256-GCM ciphertext + tag[16]), at most ${E2E_MAX} characters.`, `See ${PUBLIC_ORIGIN}/llms.txt, section End-to-end mode.`);
  if (typeof p.passphrase === 'string' && p.passphrase.length) return err(res, 400, item, 'bad_value', 'passphrase is not used in end-to-end mode: the key after # in the link already protects the secret.', 'Call again without passphrase.');
  const ttl = ttlFrom(p.ttl_hours);
  if (ttl.bad) return err(res, 400, item, 'bad_value', `ttl_hours must be a whole number from ${TTL_MIN} to ${TTL_MAX}.`, `Use ${TTL_MIN}-${TTL_MAX}, or leave it out for ${TTL_DEFAULT}.`, { accepts: [{ input: 'ttl_hours', unit: 'hours', range: [TTL_MIN, TTL_MAX] }] });
  const id = rand(24), rtoken = rand(24), sec = ttl.value * 3600, expires = isoIn(sec);
  await store.set(`sse:e2e:${sha(id)}`, JSON.stringify({ ct: payload, expires_at: expires }), sec);
  await store.set(`sse:e2er:${sha(rtoken)}`, JSON.stringify({ h: sha(id), expires_at: expires }), sec + 7 * 86400);
  // From the browser send page: let the page pick up the link base. It holds no key; the key is only in that page.
  if (typeof p.ref === 'string' && p.ref) await store.setnx(`sse:send:${sha(p.ref)}`, JSON.stringify({ share_url_base: `${PUBLIC_ORIGIN}/v/${id}`, receipt_url: `${PUBLIC_ORIGIN}/api/e2e/receipt/${rtoken}`, expires_at: expires }), 2 * 3600);
  send(res, 200, {
    ok: true, item: 'secure-secret-create', answer_type: 'action', as_of: nowIso(),
    inputs: { ...(p.ref ? { ref: p.ref } : {}), payload: `[end-to-end ciphertext, ${payload.length} characters, not echoed]`, ...(p.ttl_hours !== undefined ? { ttl_hours: ttl.value } : {}) },
    defaulted_inputs: ttl.defaulted ? { ttl_hours: { value: TTL_DEFAULT, source: 'default' } } : {},
    result: {
      mode: 'e2e',
      share_url_base: `${PUBLIC_ORIGIN}/v/${id}`,
      share_url: `${PUBLIC_ORIGIN}/v/${id}#<YOUR_KEY>`,
      how_to_share: 'Replace <YOUR_KEY> with your base64url key (43 characters). The key never reaches this server: browsers do not send the part after #.',
      receipt_url: `${PUBLIC_ORIGIN}/api/e2e/receipt/${rtoken}`,
      burns_on_view: true, expires_at: expires,
      recipient_needs: 'Only a web browser. No account, no payment. The browser decrypts locally.',
    },
    summary: `End-to-end link ready until ${expires}: add your key after # and send it. The server holds only ciphertext and deletes it on first view.`,
    next_steps: [{ action: 'Send share_url_base + "#" + your key to the recipient.' }, { action: 'GET receipt_url to see whether it was viewed; POST {"action":"burn"} to it to delete it early.' }],
    disclaimer: 'Anyone holding the full link (with the key) can view the secret once. Keep the key out of logs and send the link only to the intended recipient.',
  });
}
function sendPage(res) {
  send(res, 200, page('Send a secret', `<h1>Send a secret</h1><p>Share a password, API key or token as a link that opens once and then deletes itself. Your browser encrypts it here, and the key never leaves this page: not to us, not to your AI.</p>
<ol class="steps"><li id="s1" class="on">Type the secret</li><li id="s2">Give your AI one message</li><li id="s3">Copy your link</li></ol>
<form id="f"><label for="s">1. Your secret</label><textarea id="s" spellcheck="false" autocomplete="off" maxlength="${MAX_PAYLOAD}" placeholder="Paste the password, key or token"></textarea>
<label for="ttl">Delete it if nobody opens it within</label><select id="ttl"><option value="1">1 hour</option><option value="24" selected>24 hours</option><option value="72">3 days</option><option value="168">7 days</option></select>
<button id="go" type="button">Encrypt</button></form>
<div id="ask" hidden><label>2. Copy this message and paste it to your AI</label><p class="small">It holds only the encrypted copy. Your AI buys the link on Qatom for ${PRICE.create} USD-TDN; your app may ask you to approve that. Keep this tab open: the link appears here by itself.</p><div class="box"><code id="m"></code></div><button id="cm" type="button">Copy message</button></div>
<div id="res" hidden><label>3. Your one-time link</label><div class="box"><code id="lk"></code></div><button id="cl" type="button">Copy link</button>
<p class="small">Send it to your recipient. They open it in any browser and press Reveal; it works once, then the secret is gone. You can close this tab.</p></div>
<p id="st" role="status"></p>
<p class="small">No AI connected to Qatom? Ask the person who needs the secret to send you a request link from ${PUBLIC_ORIGIN}/receive: you paste the secret into it, nothing else. <a href="/security">How this works and what we can and cannot see</a>.</p><script>${SEND_JS}</script>`), 'text/html; charset=utf-8',
  { 'content-security-policy': `default-src 'none'; script-src ${cspHash(SEND_JS)}; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` });
}
function receivePage(res, mode) {
  const collect = mode === 'collect';
  send(res, 200, page(collect ? 'Collect a secret' : 'Request a secret', `<h1>${collect ? 'Collect your secret' : 'Request a secret'}</h1>
${collect ? '<p>This page checks for the secret you requested and decrypts it here, in your browser. It can be shown once.</p>' : `<p>Ask someone for a password, API key or token without it passing through chats or email. Your browser makes the key and keeps it: not us, not your AI.</p>
<ol class="steps"><li id="s1" class="on">Say what you need</li><li id="s2">Give your AI one message</li><li id="s3">Send the link, then collect</li></ol>
<form id="f"><label for="lbl">1. What are you asking for? (the sender sees this)</label><input id="lbl" maxlength="80" placeholder="e.g. Staging database password">
<label for="ttl">The request link expires after</label><select id="ttl"><option value="1">1 hour</option><option value="24" selected>24 hours</option><option value="72">3 days</option><option value="168">7 days</option></select>
<button id="go" type="button">Continue</button></form>
<div id="ask" hidden><label>2. Copy this message and paste it to your AI</label><p class="small">Your AI sets up the request on Qatom for ${PRICE.request} USD-TDN; your app may ask you to approve that. Keep this tab open: the next step appears here by itself.</p><div class="box"><code id="m"></code></div><button id="cm" type="button">Copy message</button></div>
<div id="links" hidden><label>3a. Send this link to the person who has the secret</label><div class="box"><code id="sl"></code></div><button id="csl" type="button">Copy link to send</button>
<p class="small">They open it, paste the secret and press Send. Their browser encrypts it with your key.</p>
<label>3b. Keep this collect link for yourself</label><div class="box"><code id="ml"></code></div><button id="cml" type="button" class="sec">Copy my collect link</button>
<p class="small">Don't share it. This page collects the secret while it stays open; if you close it, open your collect link later instead.</p></div>`}
<div id="wait" hidden><p id="wst" role="status"><span id="spin">Waiting for the sender... (checking every few seconds)</span></p></div>
<div id="got" hidden><label for="out">Your secret</label><textarea id="out" readonly spellcheck="false"></textarea><p id="note" class="small" hidden></p>
<button id="cs" type="button">Copy to clipboard</button> <button id="clr" type="button" class="sec">Clear from screen</button>
<p class="small">It has now been deleted from the server. Copy it now: it cannot be shown again.</p></div>
<p id="st" role="status"></p><input type="hidden" id="mode" value="${collect ? 'collect' : 'receive'}">
<p class="small"><a href="/security">How this works and what we can and cannot see</a>.</p><script>${RECV_JS}</script>`), 'text/html; charset=utf-8',
  { 'content-security-policy': `default-src 'none'; script-src ${cspHash(RECV_JS)}; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` });
}
async function receivePickup(req, res, ref) {
  if (await limited(`recv:${clientIp(req)}`, 120, 60)) return err(res, 429, 'receive', 'slow_down', 'Too many checks.', 'Wait a minute.');
  const raw = await store.getdel(`sse:recv:${sha(ref)}`); // handed over once
  if (!raw) return send(res, 200, { ok: false, item: 'secure-secret-receive', result: { status: 'waiting' } });
  send(res, 200, { ok: true, item: 'secure-secret-receive', result: { status: 'ready', ...JSON.parse(raw) } });
}
function homePage(res) {
  send(res, 200, page('One-time secret links', `<h1>Share secrets safely, once</h1><p>Passwords, API keys and tokens, sent as a link that opens once and then deletes itself. Recipients need only a browser: no account, no payment.</p>
<p><a class="btn" href="/send">Send a secret</a></p><p class="small">Send: you type it here, your AI buys the link, and you get a one-time link to pass on.</p>
<p><a class="btn" href="/receive">Request a secret</a></p><p class="small">Request: you get a link to forward to the person who has the secret. They paste it in; you collect it in your browser.</p>
<p class="small">Each link costs ${PRICE.create} USD-TDN, paid by your AI on <a href="https://qatom.ai">Qatom</a>. Opening one is free. <a href="/security">Security</a> · <a href="/llms.txt">For AI agents</a></p>`), 'text/html; charset=utf-8',
  { 'content-security-policy': `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` });
}
async function sendPickup(req, res, ref) {
  if (await limited(`send:${clientIp(req)}`, 120, 60)) return err(res, 429, 'send', 'slow_down', 'Too many checks.', 'Wait a minute.');
  const raw = await store.get(`sse:send:${sha(ref)}`);
  if (!raw) return send(res, 200, { ok: false, item: 'secure-secret-send', result: { status: 'waiting' } });
  send(res, 200, { ok: true, item: 'secure-secret-send', result: { status: 'ready', ...JSON.parse(raw) } });
}
const CTA = (lead) => `<div class="cta" id="cta"${lead === 'hidden' ? ' hidden' : ''}><p><strong>Need to share a password or API key yourself?</strong> Do it the same way: a link that opens once, encrypted in your browser.</p>
<p><a class="btn" href="/send">Send a secret</a> <a class="btn sec" href="/receive">Request a secret</a></p>
<p class="small">Opening a link is always free. Creating one costs ${PRICE.create} USD-TDN, paid by your AI on <a href="https://qatom.ai">Qatom</a>; any AI app connected to Qatom can do it.</p></div>`;
function viewerPage(res) {
  send(res, 200, page('Secret', `<h1>Someone sent you a secret</h1><p>It is end-to-end encrypted. Your browser will download the encrypted copy and decrypt it here with the key in this link. It can be opened once; after that it is gone.</p>
<button id="go" type="button">Reveal the secret</button><p id="st" role="status"></p><textarea id="out" hidden readonly spellcheck="false" aria-label="Secret"></textarea>
<div id="acts" hidden><button id="copy" type="button">Copy to clipboard</button> <button id="hide" type="button" class="sec">Clear from screen</button></div>
${CTA('hidden')}<p class="small">How this works and what we can and cannot see: <a href="/security">security</a>.</p><script>${VIEWER_JS}</script>`), 'text/html; charset=utf-8',
  { 'content-security-policy': `default-src 'none'; script-src ${cspHash(VIEWER_JS)}; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` });
}
async function e2eReveal(req, res, id) {
  if (await limited(`e2e:${clientIp(req)}`, 60, 60)) return err(res, 429, 'view', 'slow_down', 'Too many attempts.', 'Wait a minute and try again.');
  const raw = await store.getdel(`sse:e2e:${sha(id)}`);
  if (!raw) return err(res, 404, 'view', 'not_available', 'This secret is no longer available. It was already opened, burned, or it expired.', 'Ask the sender for a new link.');
  await store.set(`sse:e2ev:${sha(id)}`, nowIso(), 7 * 86400);
  send(res, 200, { ok: true, item: 'secure-secret-view', result: { ciphertext: JSON.parse(raw).ct } });
}
async function e2eReceipt(req, res, url, rtoken) {
  const raw = await store.get(`sse:e2er:${sha(rtoken)}`);
  if (!raw) return notFound(res);
  const r = JSON.parse(raw);
  if (req.method === 'POST') {
    let p; try { p = await inputs(req, url); } catch { p = {}; }
    if (p.action !== 'burn') return err(res, 400, 'receipt', 'bad_value', 'POST {"action":"burn"} to delete the secret early.', 'Send action "burn", or GET to check status.');
    const gone = await store.getdel(`sse:e2e:${r.h}`);
    if (gone) await store.set(`sse:e2eb:${r.h}`, nowIso(), 7 * 86400);
    return send(res, 200, { ok: true, item: 'secure-secret-receipt', result: { status: gone ? 'burned' : 'already_gone' }, summary: gone ? 'Burned: the encrypted copy is deleted.' : 'Nothing to burn: it was already viewed, burned or expired.' });
  }
  const [live, viewed, burned] = await Promise.all([store.get(`sse:e2e:${r.h}`), store.get(`sse:e2ev:${r.h}`), store.get(`sse:e2eb:${r.h}`)]);
  const st = live ? 'waiting' : viewed ? 'viewed' : burned ? 'burned' : 'expired';
  send(res, 200, { ok: true, item: 'secure-secret-receipt', answer_type: 'current', as_of: nowIso(), result: { status: st, ...(viewed ? { viewed_at: viewed } : {}), expires_at: r.expires_at }, summary: { waiting: 'Not opened yet.', viewed: `Opened at ${viewed}; the encrypted copy is deleted.`, burned: 'Burned before anyone opened it.', expired: 'Expired unopened; deleted.' }[st] });
}

// ---------- security page and security.txt ----------
function integrity() {
  return {
    viewer_script_sha256: hexHash(VIEWER_JS), viewer_script_csp: cspHash(VIEWER_JS),
    sender_script_sha256: hexHash(SENDER_JS), sender_script_csp: cspHash(SENDER_JS),
    send_page_script_sha256: hexHash(SEND_JS), send_page_script_csp: cspHash(SEND_JS),
    receive_page_script_sha256: hexHash(RECV_JS), receive_page_script_csp: cspHash(RECV_JS),
    core_version: CORE_VERSION, gateway_source: SOURCE_URL, core_source: CORE_SOURCE_URL,
  };
}
function securityPage(res) {
  const i = integrity();
  send(res, 200, page('Security', `<h1>How ${NAME} keeps secrets</h1>
<p>One-time links for passwords, API keys and tokens, for AI agents and the people they work with. A link shows its secret once, then the secret is deleted. Recipients and senders need only a browser.</p>
<p>There are three modes. <strong>End-to-end</strong> is the one to use when it matters: the secret is encrypted before it leaves the buyer's agent, and the key travels only in the part of the link after <code>#</code>, which browsers never send to a server. <strong>Sealed</strong> is the default when a secret arrives in plain text: we encrypt it at once with a one-time key that lives only in the link (or, for requests, is derived from the requester's handle) and is never stored. <strong>Standard</strong> is an opt-out and asks you to trust the operator.</p>
<h2>Who can see the secret</h2>
<table><tr><th></th><th>End-to-end</th><th>Sealed (default)</th><th>Standard (opt-out)</th></tr>
<tr><td>This service (server and operator)</td><td>No: ciphertext only</td><td>During the call only; stored copy is unreadable without the link or handle</td><td>Yes, while stored</td></tr>
<tr><td>Qatom (payment rail)</td><td>No: ciphertext only</td><td colspan="2">Passes through in the purchase call</td></tr>
<tr><td>Cloudflare (TLS and tunnel)</td><td>No: ciphertext only</td><td colspan="2">Yes, in transit</td></tr>
<tr><td>The buyer's AI provider</td><td colspan="3">Yes, if the secret was in the agent's conversation. Outside our control.</td></tr>
<tr><td>The recipient</td><td colspan="3">Yes, once.</td></tr></table>
<h2>What happens to it</h2>
<ul>
<li><strong>End-to-end links:</strong> we store the ciphertext only, until first view, a burn or expiry (1 to 168 hours). Opening it deletes it on the server, then the recipient's browser decrypts it.</li>
<li><strong>End-to-end requests:</strong> the requester's agent adds a key after <code>#</code> in the request link. The sender's browser encrypts before sending. The requester decrypts after retrieving.</li>
<li><strong>Sealed links (default):</strong> encrypted on arrival in the same format as end-to-end links, with a fresh key that is put after <code>#</code> in the link and not stored or logged. We keep the ciphertext only. Deleted on first view, a burn or expiry.</li>
<li><strong>Requests (default):</strong> each request has its own X25519 key pair whose private half is derived from the requester's handle, which we store only as a hash. A submitted secret is sealed to the public half, so the stored copy opens only when the requester retrieves it with the handle. Deleted on retrieval or expiry.</li>
<li><strong>Standard links (opt-out):</strong> stored encrypted at rest by the open-source secrets core, with a key held on the server. Deleted on first view or expiry.</li>
<li><strong>Logs:</strong> the gateway logs the tool name and the Qatom transaction id. It never logs secrets, handles, keys or links.</li>
</ul>
<h2>Check it yourself</h2>
<ul>
<li>Open a link twice. The second time it is gone. A request link accepts one submission, and a second retrieve says <code>already_retrieved</code>.</li>
<li>Read the browser code. The viewer page and the sender page each run one inline script. Its SHA-256 is pinned in the page's Content-Security-Policy header, so the browser refuses any other script. Compare the hashes below with the published source.<br>
Viewer script: <code>${i.viewer_script_sha256}</code><br>Sender script: <code>${i.sender_script_sha256}</code><br>Send page script: <code>${i.send_page_script_sha256}</code><br>Receive and collect page script: <code>${i.receive_page_script_sha256}</code></li>
<li>Read the code: gateway <a href="${i.gateway_source}">${esc(i.gateway_source.replace('https://', ''))}</a>. The secrets core is the open-source project at <a href="${i.core_source}">${esc(i.core_source.replace('https://', ''))}</a> (MIT), version <code>${esc(i.core_version)}</code>.</li>
<li>Machine-readable: <a href="/status">/status</a>, <a href="/llms.txt">/llms.txt</a> (End-to-end mode and Security sections), <a href="/.well-known/security.txt">security.txt</a>.</li>
</ul>
<h2>In-chat app</h2>
<p>Claude, ChatGPT and other clients that support MCP Apps can add <code>${esc(APP_URL)}</code> as a custom connector. It draws two cards inside the chat. <strong>Send</strong>: you type the secret into the card, the card encrypts it, and only ciphertext reaches the model, which buys the link on Qatom; the card then adds the key and shows the link with a Copy button. <strong>Open</strong>: you paste a link into the card (not into the chat), and the card reveals and decrypts it, also with a Copy button. In both, the key and the secret stay inside the card and never reach the model, its provider or this server. The app sells nothing and needs no sign-in; payments stay on Qatom. It is temporary: when Qatom shows MCP Apps itself, this second connection will no longer be needed.</p>
<h2>Limits</h2>
<ul>
<li>Nobody outside can prove that the code running here is the published code. End-to-end mode is built so that this does not matter for the secret itself: the server never gets the key. A tampered page would show a different script hash.</li>
<li>Anyone holding a full link can open it once. Send it only to the intended person.</li>
<li>Do not use this for long-lived master credentials. Rotate anything important after handing it over.</li>
</ul>
<h2>Report a problem</h2>
<p>Use the contact in <a href="/.well-known/security.txt">security.txt</a>, or the free "Secure Secrets Exchange: send feedback" item on Qatom. Never include a secret.</p>`), 'text/html; charset=utf-8', { 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" });
}
function securityTxt(res) {
  const exp = new Date(Date.now() + 300 * 86400 * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  send(res, 200, `Contact: ${SECURITY_CONTACT}
Expires: ${exp}
Preferred-Languages: en
Canonical: ${PUBLIC_ORIGIN}/.well-known/security.txt
Policy: ${PUBLIC_ORIGIN}/security
`, 'text/plain; charset=utf-8');
}

// ---------- router ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://local');
  const path = url.pathname;
  try {
    if (path === '/status' && req.method === 'GET') return status(res);
    if (path === '/' && req.method === 'GET') return homePage(res);
    if (path === '/security' && req.method === 'GET') return securityPage(res);
    if (path === '/.well-known/security.txt' && req.method === 'GET') return securityTxt(res);
    if (path === '/llms.txt' && req.method === 'GET') return llms(res);
    if (path === '/api/retrieve' && (req.method === 'POST' || req.method === 'GET')) return await toolRetrieve(req, res, url);
    if (path === '/api/feedback' && req.method === 'POST') return await feedback(req, res, url);
    if (path === '/api/inbox' && req.method === 'GET') return await inbox(req, res);
    let m;
    if ((m = path.match(/^\/in\/([A-Za-z0-9_-]{32})$/))) return await senderPage(req, res, m[1]);
    if ((m = path.match(/^\/v\/([A-Za-z0-9_-]{32})$/)) && req.method === 'GET') return viewerPage(res);
    if (path === '/send' && req.method === 'GET') return sendPage(res);
    if ((path === '/receive' || path === '/collect') && req.method === 'GET') return receivePage(res, path.slice(1));
    if ((m = path.match(/^\/api\/receive\/([A-Za-z0-9_-]{16,40})$/)) && req.method === 'GET') return await receivePickup(req, res, m[1]);
    if ((m = path.match(/^\/api\/send\/([A-Za-z0-9_-]{16,40})$/)) && req.method === 'GET') return await sendPickup(req, res, m[1]);
    if (/^\/api\/e2e\/(reveal|receipt)\/[A-Za-z0-9_-]{32}$/.test(path)) {
      // Open to any origin so the in-chat app (MCP App) can reveal and check receipts. Both are keyed by an
      // unguessable id, carry no cookies, and the reveal still returns ciphertext only.
      res.setHeader('access-control-allow-origin', '*');
      if (req.method === 'OPTIONS') { res.writeHead(204, { 'access-control-allow-methods': 'GET, POST', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '86400' }); return res.end(); }
    }
    if ((m = path.match(/^\/api\/e2e\/reveal\/([A-Za-z0-9_-]{32})$/)) && req.method === 'POST') return await e2eReveal(req, res, m[1]);
    if ((m = path.match(/^\/api\/e2e\/receipt\/([A-Za-z0-9_-]{32})$/)) && (req.method === 'GET' || req.method === 'POST')) return await e2eReceipt(req, res, url, m[1]);
    if (SERVICE_PATH && (m = path.match(/^\/paid\/([^/]+)\/(create|request)$/)) && (req.method === 'POST' || req.method === 'GET')) {
      if (!same(m[1], SERVICE_PATH) || !paidOk(req)) {
        // Refused paid call: log why, never the values (hashes are 10-character prefixes).
        const a = String(req.headers['authorization'] || '');
        console.log(JSON.stringify({ at: nowIso(), refused: m[2], path_ok: same(m[1], SERVICE_PATH), auth_present: !!a, auth_bearer: a.startsWith('Bearer '), auth_len: a.length, want_len: FULFIL ? FULFIL.length + 7 : 0, auth_sha10: a ? sha(a).slice(0, 10) : null, want_sha10: FULFIL ? sha(`Bearer ${FULFIL}`).slice(0, 10) : null, method: req.method, tx: req.headers['x-qatom-transaction-id'] || null, ua: String(req.headers['user-agent'] || '').slice(0, 60) }));
        return notFound(res);
      }
      const tx = req.headers['x-qatom-transaction-id'];
      console.log(JSON.stringify({ at: nowIso(), tool: m[2], tx: tx || null }));
      return m[2] === 'create' ? await toolCreate(req, res, url) : await toolRequest(req, res, url);
    }
    return notFound(res);
  } catch (e) {
    if (e.tooLarge) return err(res, 413, 'request', 'payload_too_large', 'The request body is too large.', `Keep secrets under ${MAX_PAYLOAD} characters.`);
    if (e.badJson) return err(res, 400, 'request', 'bad_json', 'The request body is not valid JSON.', 'Send a JSON object.');
    console.error(e);
    return err(res, 500, 'request', 'internal_error', 'Something went wrong.', 'Try again in a minute.');
  }
});
server.listen(PORT, () => console.log(`${NAME} gateway on :${PORT}`));
