// page.js: approvald's phone review page (ARCHITECTURE.md §5.4 Phone flow, Passkey registration; #354), after
// tables.gen.js in one inline script under a hash CSP that requires Trusted Types. Any script on this origin could ask
// the passkey to sign any H, so agent text stays data: the page writes text only with textContent, and builds no
// HTML, URL or code from a string. It shows P first and in full, as internal/render's Single shows it, through its
// own port of internal/escape and the kinds' checks, and only then offers the passkey: H's 32 bytes are the
// challenge, so the passkey signs the P on screen or nothing rootd takes.

const REPLY_KEYS = ['allow', 'h', 'id', 'ok', 'p', 'plaintext', 'related', 'rpId'];
const MAX_EXPIRY = 253402300799999; // render's maxExpiry: 9999-12-31T23:59:59.999Z
const DEPUTY_LINE = 'DEPUTY HOST: it fetches from any origin a request names, so data can leave through it, even from a tainted task.';
const ACTIONS_LINE = 'ACTIONS: with this policy, agents push agent/** branches here with no signature, and GitHub runs each pushed ' +
  "branch's own workflows. Keep this repo's Actions secrets in environments whose deployment branch rule leaves out " +
  'agent/**, or turn Actions off.';
const RULE_LINE = '-'.repeat(40);
const YES = 'Type yes to approve';
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_AGENT = /^[a-z][a-z0-9-]{0,28}$/; // approval's agent grammar
const RE_TASK = /^task_[0-7][0-9A-HJKMNP-TV-Z]{25}$/;
const RE_FIRST = /^(human:[a-z_][a-z0-9_.-]{0,31}|agent:[a-z][a-z0-9-]{0,28})$/;
const RE_MEMBER = /^agent:[a-z][a-z0-9-]{0,28}$/;
const RE_WORD = /^[a-z_]{1,40}$/;

// Refused is a check that failed: its message is fixed text, never a byte of what failed.
class Refused extends Error {}

function refuse(why) {
  throw new Refused(why);
}

const own = (o, k) => o !== null && typeof o === 'object' && Object.hasOwn(o, k);
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const keysAre = (o, keys) => isObject(o) && Object.keys(o).sort().join('\0') === [...keys].sort().join('\0');
const safe = (n, lo, hi) => Number.isSafeInteger(n) && n >= lo && n <= hi;
const loneSurrogate = (s) => /[\uD800-\uDFFF]/u.test(s);

// parseJSON reads one JSON value strictly, where JSON.parse is lax: a name twice in an object, a lone surrogate
// (escaped or raw) and a number past float64's range are refused. Objects have no prototype, so no name is inherited.
function parseJSON(text) {
  let i = 0;
  const fail = () => refuse('not JSON');
  const ws = () => {
    while (i < text.length && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i++;
  };
  const NUM = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
  const ESC = {'"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t'};
  function str() {
    let out = '';
    for (i++; ; ) {
      const c = text[i++];
      if (c === undefined || c < ' ') fail();
      if (c === '"') break;
      if (c !== '\\') {
        out += c;
        continue;
      }
      const e = text[i++];
      if (e === 'u') {
        const h = text.slice(i, i + 4);
        if (!/^[0-9a-fA-F]{4}$/.test(h)) fail();
        out += String.fromCharCode(parseInt(h, 16));
        i += 4;
      } else if (Object.hasOwn(ESC, e)) {
        out += ESC[e];
      } else {
        fail();
      }
    }
    if (loneSurrogate(out)) fail();
    return out;
  }
  function value(depth) {
    if (depth > 64) fail();
    ws();
    const c = text[i];
    if (c === '{') {
      const o = Object.create(null);
      i++;
      ws();
      if (text[i] === '}') {
        i++;
        return o;
      }
      for (;;) {
        ws();
        if (text[i] !== '"') fail();
        const k = str();
        if (Object.hasOwn(o, k)) fail();
        ws();
        if (text[i++] !== ':') fail();
        o[k] = value(depth + 1);
        ws();
        const d = text[i++];
        if (d === '}') return o;
        if (d !== ',') fail();
      }
    }
    if (c === '[') {
      const a = [];
      i++;
      ws();
      if (text[i] === ']') {
        i++;
        return a;
      }
      for (;;) {
        a.push(value(depth + 1));
        ws();
        const d = text[i++];
        if (d === ']') return a;
        if (d !== ',') fail();
      }
    }
    if (c === '"') return str();
    for (const [w, v] of [['true', true], ['false', false], ['null', null]]) {
      if (text.startsWith(w, i)) {
        i += w.length;
        return v;
      }
    }
    NUM.lastIndex = i;
    const m = NUM.exec(text);
    if (m === null) fail();
    i += m[0].length;
    const n = Number(m[0]);
    if (!Number.isFinite(n)) fail();
    return n;
  }
  const v = value(0);
  ws();
  if (i !== text.length) fail();
  return v;
}

// jcs is RFC 8785: members sorted by their names' UTF-16 code units, no whitespace, and numbers and strings as
// ECMAScript's JSON.stringify writes them, which is what the RFC specifies. internal/jcs gives the same bytes.
function jcs(v) {
  if (v === null || v === true || v === false) return String(v);
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) refuse('not canonical');
    return JSON.stringify(v);
  }
  if (typeof v === 'string') {
    if (loneSurrogate(v)) refuse('not canonical');
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return '[' + v.map(jcs).join(',') + ']';
  if (typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => jcs(k) + ':' + jcs(v[k])).join(',') + '}';
  refuse('not canonical');
}

// canonical is text's RFC 8785 form.
function canonical(text) {
  return jcs(parseJSON(text));
}

// passes is internal/escape's Passes, from its own code points (PASS, sorted ranges).
function passes(cp) {
  let lo = 0;
  let hi = PASS.length / 2 - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (cp < PASS[2 * mid]) hi = mid - 1;
    else if (cp > PASS[2 * mid + 1]) lo = mid + 1;
    else return true;
  }
  return false;
}

// escapeText is internal/escape's String: every code point that doesn't pass as \u{XXXX}, 4 to 6 uppercase hex
// digits, and whether anything was escaped.
function escapeText(s) {
  let out = '';
  let flagged = false;
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (passes(cp)) {
      out += ch;
    } else {
      out += '\\u{' + cp.toString(16).toUpperCase().padStart(4, '0') + '}';
      flagged = true;
    }
  }
  return [out, flagged];
}

const strictB64 = (s, std) => {
  try {
    const t = std ? s : s.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(t + '='.repeat((4 - (t.length % 4)) % 4));
    const b = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return b64(b, std) === s ? b : null;
  } catch {
    return null;
  }
};

// b64 is b's base64url with no padding, or with std its padded standard base64.
function b64(b, std) {
  let bin = '';
  for (const x of new Uint8Array(b)) bin += String.fromCharCode(x);
  const s = btoa(bin);
  return std ? s : s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// unb64 is the bytes of s, strict unpadded base64url of min to max bytes, or null.
function unb64(s, min, max) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) return null;
  const b = strictB64(s, false);
  return b !== null && b.length >= min && b.length <= max ? b : null;
}

function validHost(h) {
  return h.length > 0 && h.length <= 253 && new RegExp(KINDS.host.pattern).test(h);
}

// The checks ops.Kind runs beyond its JSON schema.
const KIND_MORE = {
  hostport: (s) => {
    const i = s.indexOf(':');
    const p = s.slice(i + 1);
    return i > 0 && validHost(s.slice(0, i)) && /^[1-9][0-9]{0,4}$/.test(p) && Number(p) <= 65535;
  },
  ref: (s) => !s.includes('..') && !s.includes('//') && !s.endsWith('/') && !s.endsWith('.lock') && !s.endsWith('.'),
  sshkey: (s) => {
    const b = strictB64(s.slice(s.indexOf(' ') + 1), true);
    return b !== null && b.length <= 512;
  },
  fingerprint: (s) => {
    const b = strictB64(s.slice(7) + '=', true);
    return b !== null && b.length === 32;
  },
};

// kindValid is ops.Kind's Valid: v passes kind's grammar.
function kindValid(kind, v) {
  if (!Object.hasOwn(KINDS, kind)) return false;
  const k = KINDS[kind];
  if (k.type === 'integer') return safe(v, k.minimum, k.maximum);
  if (k.type === 'object') {
    return keysAre(v, ['len', 'sha256']) && typeof v.sha256 === 'string' && RE_HEX64.test(v.sha256) && safe(v.len, 0, Number.MAX_SAFE_INTEGER);
  }
  if (typeof v !== 'string' || (k.maxLength !== undefined && v.length > k.maxLength) || !new RegExp(k.pattern).test(v)) return false;
  return !Object.hasOwn(KIND_MORE, kind) || KIND_MORE[kind](v);
}

const fieldValid = (f, v) => (f.opt && v === '') || kindValid(f.kind, v);
const label = (f) => (f.from === 'bound' ? 'bound ' + f.name : f.name);
const value = (v) => (typeof v === 'string' ? (v === '' ? 'none' : v) : JSON.stringify(v));
const utf8 = (s) => new TextEncoder().encode(s);

async function sha256(bytes) {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return Array.from(d, (x) => x.toString(16).padStart(2, '0')).join('');
}

// digests are plaintext's {sha256, len}, by name, for render.
async function digests(plaintext) {
  const out = Object.create(null);
  for (const k of Object.keys(plaintext || {})) {
    const b = utf8(plaintext[k]);
    out[k] = {sha256: await sha256(b), len: b.length};
  }
  return out;
}

// render is internal/render's Single: the Doc of P, whose op is OPS[p.name], with plaintext the text of each
// hash-class field by name and sums its digests. It refuses what Single refuses: an op with no template, an ask.batch
// or a member of one, a key no line places, a value that fails its kind, and a missing, extra or mismatched
// plaintext. Every line it returns passes the escaper and holds no LF.
function render(p, plaintext, sums, related) {
  if (!isObject(p) || typeof p.name !== 'string' || !Object.hasOwn(OPS, p.name)) refuse('no approval template');
  const op = OPS[p.name];
  if (p.name === 'ask.batch' || own(p, 'batch')) refuse('a batch');
  if (!safe(p.expiresAt, 0, MAX_EXPIRY)) refuse('expiresAt');
  if (!isObject(p.args) || !isObject(p.bound) || !Array.isArray(p.chain) || p.chain.length < 1 || !isObject(p.quotes)) refuse('not P');
  plaintext = plaintext || Object.create(null);
  const places = (from, k) => op.fields.some((f) => f.from === from && f.name === k);
  for (const k of Object.keys(p.args)) if (!op.freeText.includes(k) && !places('arg', k)) refuse('an arg no line places');
  for (const k of Object.keys(p.bound)) if (!places('bound', k)) refuse('a bound input no line places');

  const fixed = Object.create(null);
  const vis = typeof p.bound.visibility === 'string' ? p.bound.visibility : '';
  if (places('bound', 'visibility') && vis !== 'private') fixed.visibility = 'DELIVERS TO A ' + vis.toUpperCase() + ' REMOTE';
  if (p.name === 'net.allow_domain' && (DEPUTY.includes(p.args.host) || DEPUTY.includes(p.bound.host))) fixed.host = DEPUTY_LINE;
  if (p.name === 'push.policy.set') fixed.policy = ACTIONS_LINE;

  const d = {header: [], fields: [], text: ['untrusted text'], footer: [], prompts: []};
  const lines = new Map();
  const shown = new Set();
  const textFields = [];
  for (const f of op.fields) {
    const m = f.from === 'bound' ? p.bound : p.args;
    if (!own(m, f.name)) refuse('a field missing');
    const v = m[f.name];
    if (!fieldValid(f, v)) refuse('a field not of its kind');
    if (f.kind === 'text') {
      textFields.push([f, v]);
      continue;
    }
    const line = label(f) + ': ' + value(v);
    if (escapeText(line)[1]) refuse('a field not printable');
    if (Object.hasOwn(fixed, f.name) && !shown.has(f.name)) {
      d.fields.push(fixed[f.name]);
      shown.add(f.name);
    }
    d.fields.push(line);
    lines.set(f, line);
  }

  const used = new Set();
  const addText = (lbl, name, v) => {
    let s = v;
    if (typeof v !== 'string') {
      if (!kindValid('text', v)) refuse('neither text nor {sha256, len}');
      if (!Object.hasOwn(plaintext, name) || typeof plaintext[name] !== 'string') refuse('a plaintext missing');
      s = plaintext[name];
      const sum = sums[name];
      if (sum === undefined || sum.sha256 !== v.sha256 || sum.len !== v.len) refuse('a plaintext that is not its text');
      used.add(name);
    }
    let head = '  ' + lbl + ' (' + utf8(s).length + ' bytes, ' + [...s].length + ' code points)';
    const rows = [];
    let flagged = false;
    for (const piece of s.split('\n')) {
      const [e, f] = escapeText(piece);
      rows.push('    "' + e + '"');
      flagged = flagged || f;
    }
    if (flagged) head += ' FLAGGED';
    d.text.push(head, ...rows);
  };
  for (const n of op.freeText) {
    if (!own(p.args, n)) {
      if (op.optional.includes(n)) continue;
      refuse('a free text missing');
    }
    addText(n, n, p.args[n]);
  }
  for (const [f, v] of textFields) addText(label(f), f.name, v);
  for (const k of Object.keys(plaintext)) if (!used.has(k)) refuse('a plaintext no field names');
  if (d.text.length === 1) d.text.push('  none');

  d.header.push(p.name + ', expires ' + new Date(p.expiresAt).toISOString().replace(/\.[0-9]{3}Z$/, 'Z'));
  const q = p.quotes;
  if (p.task === '') {
    d.header.push('requested by ' + p.chain[0]);
    if (p.agent !== '') d.header.push('agent ' + p.agent);
  } else {
    d.header.push('agent ' + p.agent, 'task ' + p.task, 'chain ' + p.chain.join(', '),
      'quotes by this trace: ' + q.traceItems + ' items, ' + q.traceDeny + ' deny');
  }
  if (related) {
    const to = op.target.map((n) => {
      if (!places('arg', n)) refuse('a target that is no arg field');
      return n + ' ' + value(p.args[n]);
    });
    d.header.push('a related ' + p.name + (to.length > 0 ? ' to ' + to.join(', ') : '') + ' was denied earlier in this task');
  }

  d.footer.push(RULE_LINE);
  shown.clear();
  for (const n of op.critical) {
    let f = op.fields.find((x) => x.from === 'bound' && x.name === n) || op.fields.find((x) => x.name === n);
    if (f === undefined || !lines.has(f)) refuse('a footer name with no field line');
    if (Object.hasOwn(fixed, n) && !shown.has(n)) {
      d.footer.push(fixed[n]);
      shown.add(n);
    }
    d.footer.push(lines.get(f));
  }

  d.prompts = prompts(p.name, (k) => {
    const f = op.fields.find((x) => x.from === 'bound' && x.name === k);
    return f === undefined || f.kind === 'text' ? null : value(p.bound[k]);
  });
  for (const l of [...d.header, ...d.fields, ...d.text, ...d.footer]) if (l.includes('\n') || escapeText(l)[1]) refuse('a line not printable');
  return d;
}

// prompts is render's prompts: what the human types before the key signs, for op; bound gives a bound field's value.
function prompts(op, bound) {
  const need = (k, n) => {
    const v = bound(k);
    if (v === null || v.length < n) refuse("the op's prompt has no value");
    return v;
  };
  switch (op) {
    case 'net.allow_domain': {
      const host = need('host', 1);
      const port = need('port', 1);
      const secrets = need('secrets', 1);
      const ps = [{label: 'Type the host:port to allow', want: host + ':' + port}];
      if (secrets !== '0') ps.push({label: 'Type the number of workspace credentials that work against this host', want: secrets});
      return ps;
    }
    case 'repo.merge':
      return [{label: 'Type the first 8 hex digits of the source OID', want: need('srcOid', 8).slice(0, 8)}];
    case 'approver.add': {
      const fp = need('fingerprint', 8);
      return [{label: "Type the last 8 characters of the new key's fingerprint", want: fp.slice(-8)}];
    }
    case 'push.policy.set':
      return [{label: 'Type the remote id', want: need('remoteId', 1)}];
  }
  return [{label: YES, want: 'yes'}];
}

// review is the approve flow's check of pending.get's reply text for pending id id, on the page at host: the reply
// has exactly its keys, its rpId is host, SHA-256(p) is h, p is its own RFC 8785 form, P has exactly P's keys and only
// safe integers, the op is reversible and a task's, in no batch, each plaintext is its text, and Single's Doc of it
// asks the human to type nothing. It returns the Doc, H's 32 bytes and the passkeys that may sign.
async function review(text, id, host) {
  const r = parseJSON(text);
  if (keysAre(r, ['ok', 'reason']) && r.ok === false) throw new Refused(r.reason === 'not_found' ? MSG.not_found : MSG.refused);
  if (!keysAre(r, REPLY_KEYS) || r.ok !== true || r.id !== id || r.rpId !== host || typeof r.p !== 'string' || typeof r.h !== 'string' ||
    !RE_HEX64.test(r.h) || typeof r.related !== 'boolean' || !Array.isArray(r.allow) || r.allow.length === 0) {
    refuse('not a pending.get reply');
  }
  const allow = r.allow.map((c) => unb64(c, 1, 1023) || refuse('not a credential id'));
  if (r.plaintext !== null && (!isObject(r.plaintext) || Object.values(r.plaintext).some((v) => typeof v !== 'string'))) refuse('not a plaintext');
  if ((await sha256(utf8(r.p))) !== r.h) refuse('h is not the SHA-256 of p');
  const p = parseJSON(r.p);
  if (jcs(p) !== r.p) refuse('p is not canonical');
  if (!keysAre(p, P_KEYS)) refuse("not P's keys");
  const ints = (v) => (typeof v === 'number' ? safe(v, 0, Number.MAX_SAFE_INTEGER) : typeof v !== 'object' || v === null || Object.values(v).every(ints));
  if (!ints(p)) refuse('a number that is not a safe integer');
  if (typeof p.name !== 'string' || !Object.hasOwn(OPS, p.name) || !OPS[p.name].reversible) refuse('an op a phone may not approve');
  if (typeof p.agent !== 'string' || !RE_AGENT.test(p.agent) || typeof p.task !== 'string' || !RE_TASK.test(p.task)) refuse("not a task's ask");
  if (!Array.isArray(p.chain) || p.chain.length < 1 || p.chain.length > 6 || p.chain.some((c, i) => typeof c !== 'string' || !(i === 0 ? RE_FIRST : RE_MEMBER).test(c)) ||
    p.chain[p.chain.length - 1] !== 'agent:' + p.agent) {
    refuse('not a chain');
  }
  if (!keysAre(p.quotes, ['taskDeny', 'taskItems', 'traceDeny', 'traceItems'])) refuse('not quotes');
  const doc = render(p, r.plaintext, await digests(r.plaintext), r.related);
  if (doc.prompts.length !== 1 || doc.prompts[0].label !== YES || doc.prompts[0].want !== 'yes') refuse('an op that needs a typed value');
  return {doc, challenge: Uint8Array.from(r.h.match(/../g), (x) => parseInt(x, 16)), allow};
}

// The page.

const MSG = {
  link: 'This link is not one agentbox sends. Open the link from your agentbox notification.',
  worker: 'A service worker controlled this page, so it offers no approval. The page removed every service worker: reload it.',
  loading: 'Loading the request.',
  read: 'Read the whole request. Approve it only if you expect it.',
  refused: 'This page refuses the request, so it offers no approval. Approve it with agentbox approve on your laptop.',
  not_found: 'The box has no such request waiting for a phone approval.',
  approving: 'Waiting for the passkey.',
  approved: 'Approved. The box runs the operation now.',
  cancelled: 'The passkey signed nothing.',
  failed: 'The box did not take it.',
  register: 'Register a passkey on this phone for approver ',
  registered: 'Registered. Confirm it on your laptop with agentbox passkey confirm ',
  busy: 'The box is busy. Try again in a minute.',
  unreachable: 'The box did not answer.',
};

const $ = (id) => document.getElementById(id);
const say = (msg) => {
  $('status').textContent = msg;
};

// post sends one call's body and returns the reply's text, or throws a fixed message.
async function post(path, body) {
  let res;
  try {
    res = await fetch(path, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body), mode: 'same-origin',
      credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer'});
  } catch {
    throw new Refused(MSG.unreachable);
  }
  if (res.status === 503) throw new Refused(MSG.busy);
  if (res.status !== 200) throw new Refused(MSG.unreachable);
  return res.text();
}

// outcome is the message for an approve or finish reply text: done when the reply is exactly want, else the word rootd
// refused it with.
function outcome(text, want, done) {
  let r;
  try {
    r = parseJSON(text);
  } catch {
    return MSG.failed;
  }
  if (jcs(r) === want) return done;
  return keysAre(r, ['ok', 'reason']) && r.ok === false && typeof r.reason === 'string' && RE_WORD.test(r.reason) ? MSG.failed + ' (' + r.reason + ')' : MSG.failed;
}

// once shows the one button, which runs act once.
function once(text, act) {
  const b = $('go');
  b.textContent = text;
  b.hidden = false;
  b.addEventListener('click', () => {
    b.disabled = true;
    act().catch((e) => say(e instanceof Refused && Object.values(MSG).includes(e.message) ? e.message : MSG.failed));
  }, {once: true});
}

async function approvePage(id) {
  say(MSG.loading);
  let r;
  try {
    r = await review(await post('/api/get', {id}), id, location.hostname);
  } catch (e) {
    say(e instanceof Refused && Object.values(MSG).includes(e.message) ? e.message : MSG.refused);
    return;
  }
  for (const k of ['header', 'fields', 'text', 'footer']) $(k).textContent = r.doc[k].join('\n');
  $('doc').hidden = false;
  say(MSG.read);
  once('Approve with passkey', async () => {
    say(MSG.approving);
    let c;
    try {
      c = await navigator.credentials.get({publicKey: {challenge: r.challenge, rpId: location.hostname, userVerification: 'required',
        allowCredentials: r.allow.map((x) => ({type: 'public-key', id: x})), timeout: 120000}});
    } catch {
      say(MSG.cancelled);
      return;
    }
    const a = {credentialId: b64(c.rawId), authenticatorData: b64(c.response.authenticatorData), clientDataJSON: b64(c.response.clientDataJSON),
      signature: b64(c.response.signature)};
    if (c.response.userHandle) a.userHandle = b64(c.response.userHandle);
    say(outcome(await post('/api/approve', {id, assertion: a}), '{"ok":true}', MSG.approved));
  });
}

async function registerPage(frag) {
  const q = Object.fromEntries(frag.split('&').map((kv) => kv.split('=')));
  const challenge = unb64(q.c, 32, 32);
  const user = unb64(q.u, 16, 16);
  if (challenge === null || user === null) {
    say(MSG.link);
    return;
  }
  say(MSG.register + q.n + '.');
  once('Register passkey', async () => {
    let c;
    try {
      c = await navigator.credentials.create({publicKey: {rp: {id: location.hostname, name: 'agentbox'}, user: {id: user, name: q.n, displayName: q.n},
        challenge, pubKeyCredParams: [{type: 'public-key', alg: -7}, {type: 'public-key', alg: -8}], attestation: 'direct',
        authenticatorSelection: {residentKey: 'discouraged', requireResidentKey: false, userVerification: 'required'}, timeout: 120000}});
    } catch {
      say(MSG.cancelled);
      return;
    }
    const response = {clientDataJSON: b64(c.response.clientDataJSON), attestationObject: b64(c.response.attestationObject)};
    say(outcome(await post('/api/finish', {regId: q.reg, response}), '{"ok":true,"state":"probation"}', MSG.registered + q.reg + '.'));
  });
}

// controlled unregisters every service worker of this origin and says whether one controls the page: one that does
// could change what the page shows, so the page offers no approval until a reload without it. An error is control.
async function controlled() {
  const sw = navigator.serviceWorker;
  if (sw === undefined) return false;
  try {
    const c = sw.controller !== null;
    for (const r of await sw.getRegistrations()) await r.unregister();
    return c;
  } catch {
    return true;
  }
}

async function main() {
  const frag = location.hash.slice(1);
  if (await controlled()) {
    say(MSG.worker);
    return;
  }
  if (!FRAGMENT.test(frag)) {
    say(MSG.link);
    return;
  }
  if (frag.startsWith('pnd_')) await approvePage(frag);
  else await registerPage(frag);
}

if (typeof document !== 'undefined') main();
