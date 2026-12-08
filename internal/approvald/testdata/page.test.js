// page.test.js DIR JCS_TESTDATA ESCAPE_GOLDEN: TestPageUnderNode's checks of the served script (DIR/script.js) under
// node, with no DOM and no npm. The script runs in a context of its own, with only what a browser gives it here:
// WebCrypto, TextEncoder, atob and btoa. DIR holds the cases Go wrote, each with Go's own answer.
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const {webcrypto} = require('crypto');

const [dir, jcsDir, goldenPath] = process.argv.slice(2);
const ctx = vm.createContext({crypto: webcrypto, TextEncoder, atob, btoa});
vm.runInContext(fs.readFileSync(path.join(dir, 'script.js'), 'utf8'), ctx, {filename: 'script.js'});
const S = vm.runInContext('({parseJSON, jcs, canonical, escapeText, kindValid, render, digests, review, unb64, OPS, MSG, Refused})', ctx);
const read = (name) => JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));

let checks = 0;
let fails = 0;
function check(ok, what) {
  checks++;
  if (!ok) {
    fails++;
    if (fails <= 40) console.log('FAIL ' + what);
  }
}
const refuses = (f) => {
  try {
    f();
    return false;
  } catch {
    return true;
  }
};
const show = (s) => JSON.stringify(s).slice(0, 200);
// the page decodes text strictly too: invalid UTF-8 and a byte-order mark are not JSON
const utf8 = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
const canon = (bytes) => S.canonical(utf8.decode(bytes));

function jcsChecks() {
  const shared = path.join(jcsDir, 'shared');
  for (const f of fs.readdirSync(shared).filter((f) => f.endsWith('.json'))) {
    const b = fs.readFileSync(path.join(shared, f));
    if (f.startsWith('refuse-')) {
      check(refuses(() => canon(b)), 'jcs ' + f + ': taken');
      continue;
    }
    let got;
    try {
      got = canon(b);
    } catch (e) {
      got = 'refused: ' + e.message;
    }
    check(got === fs.readFileSync(path.join(shared, f.replace(/\.json$/, '.jcs')), 'utf8'), 'jcs ' + f + ': ' + show(got));
  }
  for (const f of fs.readdirSync(path.join(jcsDir, 'rfc', 'input'))) {
    const got = canon(fs.readFileSync(path.join(jcsDir, 'rfc', 'input', f)));
    check(got === fs.readFileSync(path.join(jcsDir, 'rfc', 'output', f), 'utf8'), 'jcs rfc ' + f + ': ' + show(got));
  }
  for (const line of fs.readFileSync(path.join(jcsDir, 'appendix-b.txt'), 'utf8').split('\n')) {
    const [hex, want] = line.split(',');
    if (line.startsWith('#') || !want) continue;
    const dv = new DataView(new ArrayBuffer(8));
    dv.setBigUint64(0, BigInt('0x' + hex));
    check(S.jcs(dv.getFloat64(0)) === want, 'jcs Appendix B ' + hex);
  }
  const seeds = read('seeds.json');
  check(seeds.length === 10000, seeds.length + ' seeded documents');
  for (const [i, [input, want]] of seeds.entries()) {
    let got = null;
    try {
      got = S.canonical(input);
    } catch {}
    check(got === want, 'jcs seed ' + i + ' ' + show(input) + ': ' + show(got) + ', want ' + show(want));
  }
}

function escapeChecks() {
  let n = 0;
  for (const c of read('escape.json')) {
    let s = '';
    for (let cp = c.lo; cp <= c.hi; cp++) {
      if (cp < 0xd800 || cp > 0xdfff) {
        s += String.fromCodePoint(cp);
        n++;
      }
    }
    const [out, flagged] = S.escapeText(s);
    check(out === c.out && flagged === c.flagged, 'escape ' + c.lo.toString(16) + '-' + c.hi.toString(16));
  }
  check(n === 0x110000 - 0x800, n + ' scalar values');
  for (const c of JSON.parse(fs.readFileSync(goldenPath, 'utf8')).cases) {
    const [out, flagged] = S.escapeText(c.in);
    check(out === c.out && flagged === c.flagged, 'escape golden ' + show(c.in) + ': ' + show(out));
  }
}

function kindChecks() {
  for (const c of read('kinds.json')) check(S.kindValid(c.kind, c.v) === c.ok, 'kind ' + c.kind + ' ' + show(c.v) + ': want ' + c.ok);
}

const same = (a, b) => ['header', 'fields', 'text', 'footer', 'prompts'].every((k) => JSON.stringify(a[k] || []) === JSON.stringify(b[k] || []));

async function renderChecks() {
  let took = 0;
  for (const c of read('render.json')) {
    let d = null;
    try {
      d = S.render(S.parseJSON(c.p), c.plaintext, await S.digests(c.plaintext), c.related);
    } catch {}
    if (c.doc === null) {
      check(d === null, 'render ' + c.name + ': taken, Go refuses it');
      continue;
    }
    took++;
    check(d !== null && same(d, c.doc), 'render ' + c.name + ': ' + show(d) + '\nwant ' + show(c.doc));
  }
  check(took > 100, took + ' render cases taken');
}

async function reviewChecks() {
  for (const c of read('review.json')) {
    if (c.flip) S.OPS[c.flip].reversible = true;
    let r = null;
    let err = null;
    try {
      r = await S.review(c.text, c.id, c.host);
    } catch (e) {
      err = e;
    }
    if (c.flip) S.OPS[c.flip].reversible = false;
    if (!c.ok) {
      check(r === null && err instanceof S.Refused, 'review ' + c.name + ': ' + (r === null ? 'a ' + err : 'taken'));
      if (c.flip) check(err !== null && err.message === 'an op that needs a typed value', 'review ' + c.name + ': ' + err);
      if (c.name === "rootd's not_found") check(err !== null && err.message === S.MSG.not_found, 'review not_found: ' + err);
      continue;
    }
    check(r !== null && same(r.doc, c.doc), 'review ' + c.name + ': ' + err);
    if (r !== null) {
      check(Buffer.from(r.challenge).toString('hex') === c.h, 'review ' + c.name + ': the challenge is not H');
      check(r.allow.length === 1 && Buffer.from(r.allow[0]).toString('hex') === '010203', 'review ' + c.name + ': allow');
    }
  }
}

function b64Checks() {
  const bytes = (b) => (b === null ? null : Buffer.from(b).toString('hex'));
  for (const [s, min, max, want] of [['AQID', 1, 8, '010203'], ['', 0, 0, ''], ['AQI=', 1, 8, null], ['eB', 1, 8, null], ['eA', 1, 8, '78'],
    ['AQID', 4, 8, null], ['AQID', 1, 2, null], ['+/8', 1, 8, null], ['_-8', 1, 8, 'ffef'], [7, 1, 8, null], ['A', 0, 8, null]]) {
    check(bytes(S.unb64(s, min, max)) === want, 'unb64 ' + show(s));
  }
}

// controlled (#354, #646): the page unregisters every service worker of its origin, and reports one that controls it,
// and an error, as control. The phone gate's hostile worker answers navigations itself, so this is the one check of a
// worker that lets the page load.
async function workerChecks() {
  const script = fs.readFileSync(path.join(dir, 'script.js'), 'utf8');
  for (const [controller, fail, want] of [[{}, false, true], [null, false, false], [null, true, true]]) {
    let gone = 0;
    const reg = {unregister: async () => (gone++, true)};
    const c = vm.createContext({crypto: webcrypto, TextEncoder, atob, btoa, navigator: {serviceWorker: {controller,
      getRegistrations: async () => { if (fail) throw new Error('no registrations'); return [reg, reg]; }}}});
    vm.runInContext(script, c, {filename: 'script.js'});
    const got = await vm.runInContext('controlled()', c);
    check(got === want && gone === (fail ? 0 : 2), 'controlled: controller ' + show(controller) + ', failing ' + fail + ': ' + got + ', ' + gone + ' unregistered');
  }
}

(async () => {
  jcsChecks();
  escapeChecks();
  kindChecks();
  b64Checks();
  await renderChecks();
  await reviewChecks();
  await workerChecks();
  if (fails > 0) {
    console.log('page.test.js: ' + fails + ' of ' + checks + ' checks failed');
    process.exit(1);
  }
  console.log('page.test.js: all checks passed (' + checks + ' checks)');
})().catch((e) => {
  console.log('page.test.js: ' + (e && e.stack));
  process.exit(1);
});
