'use strict';

/**
 * evalscope-worker — the actual vm.runInContext caller.
 *
 * Spawned as a CHILD PROCESS by evalscope.ts. The whole point of the
 * separation is that if a malicious sample escapes Node's `vm` boundary
 * (which it explicitly can — `vm` is not a security sandbox per the Node
 * docs), the damage is bounded to this short-lived child process. The
 * parent reaper process never imports this file directly.
 *
 * Contract with the parent:
 *   - argv[2] is the absolute path to the source file to capture.
 *   - On success, writes a single line of JSON to stdout matching
 *     EvalScopeResult ({ layers, globals, error }) and exits 0.
 *   - On any unexpected failure, writes an EvalScopeResult with
 *     `error: <message>` and exits 0 (so JSON.parse always succeeds in
 *     the parent — actual failure modes show up in the `error` field).
 *
 * The context is a bare `vm.createContext(Object.create(null))` and every
 * helper the sandbox needs (atob/btoa, the browser stubs, the eval hook,
 * the Function-constructor hooks) is defined INSIDE the realm via
 * vm.runInContext. No host function object is ever placed in the context,
 * so `anything.constructor` a sample reaches resolves to the realm's own
 * Function (which has no host globals) rather than the host Function that
 * `console.log.constructor('return process')()` would otherwise climb to.
 * This mirrors stringarray-worker, which stays safe for the same reason.
 *
 * Written in plain CommonJS so it can be copied verbatim to dist/
 * without TS compilation. Keep it dependency-free.
 */

const vm = require('vm');
const fs = require('fs');

const TIMEOUT_MS = 5000;

const filePath = process.argv[2];
if (!filePath) {
  process.stdout.write(JSON.stringify({ layers: [], globals: [], error: 'no input path' }));
  process.exit(0);
}

let source = '';
try {
  source = fs.readFileSync(filePath, 'utf-8');
} catch (e) {
  process.stdout.write(JSON.stringify({ layers: [], globals: [], error: 'read failed: ' + e.message }));
  process.exit(0);
}

// Setup script, run once inside the realm. Everything it defines is a realm
// object, so sample code cannot use it as a bridge to the host. Captured eval
// layers, string-timer layers and Function-constructor layers all land in one
// realm-side array (`__reaperLayers`) sharing a single running index, which the
// host reads back after the sample runs.
const SETUP = `
'use strict';
(function () {
  const G = globalThis;

  function def(name, value) {
    Object.defineProperty(G, name, { value: value, writable: true, configurable: true, enumerable: false });
  }

  // Pure-JS base64 so decoding does not need host Buffer (which would leak the
  // host realm). latin1 in/out, matching the browser atob/btoa byte semantics
  // the original host-Buffer version produced.
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function atob(data) {
    const s = String(data).replace(/[^A-Za-z0-9+/]/g, '');
    let out = '';
    for (let i = 0; i < s.length; i += 4) {
      const n = (B64.indexOf(s[i]) << 18)
              | (B64.indexOf(s[i + 1]) << 12)
              | ((s[i + 2] ? B64.indexOf(s[i + 2]) : 0) << 6)
              | (s[i + 3] ? B64.indexOf(s[i + 3]) : 0);
      out += String.fromCharCode((n >> 16) & 0xff);
      if (s[i + 2]) out += String.fromCharCode((n >> 8) & 0xff);
      if (s[i + 3]) out += String.fromCharCode(n & 0xff);
    }
    return out;
  }
  function btoa(data) {
    const s = String(data);
    let out = '';
    for (let i = 0; i < s.length; i += 3) {
      const a = s.charCodeAt(i) & 0xff;
      const hasB = i + 1 < s.length, hasC = i + 2 < s.length;
      const b = hasB ? s.charCodeAt(i + 1) & 0xff : 0;
      const c = hasC ? s.charCodeAt(i + 2) & 0xff : 0;
      const n = (a << 16) | (b << 8) | c;
      out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
      out += hasB ? B64[(n >> 6) & 63] : '=';
      out += hasC ? B64[n & 63] : '=';
    }
    return out;
  }

  const layers = [];
  let layerIndex = 0;
  function record(source) { layers.push({ index: layerIndex++, length: source.length, source: source }); }

  // The realm's own eval, captured before we shadow the global. Calling it
  // indirectly runs code in the realm's global scope (the same place the
  // sample runs), so eval-defined globals stay visible to the globals scan.
  const nativeEval = G.eval;
  function reaperEval(code) {
    if (typeof code !== 'string') return undefined;
    record(code);
    try { return nativeEval(code); } catch (e) { return undefined; }
  }

  // Hook the realm's own Function constructors, reached either as the
  // \`Function\` global (called with or without \`new\`) or through any
  // function's prototype chain (\`[].constructor.constructor(...)\`,
  // async/generator variants). The proxies and traps are realm objects, so the
  // constructed functions stay in the realm.
  const ctors = [function () {}, async function () {}, function* () {}, async function* () {}]
    .map(f => Object.getPrototypeOf(f).constructor);
  for (const Ctor of ctors) {
    const wrapped = new Proxy(Ctor, {
      construct(t, a) { record('(function(){' + String(a.at(-1) ?? '') + '})'); return Reflect.construct(t, a); },
      apply(t, th, a) { record('(function(){' + String(a.at(-1) ?? '') + '})'); return Reflect.apply(t, th, a); },
    });
    Object.defineProperty(Ctor.prototype, 'constructor', { value: wrapped, writable: true, configurable: true });
    if (Ctor === ctors[0]) def('Function', wrapped);
  }

  def('eval', reaperEval);
  def('atob', atob);
  def('btoa', btoa);
  def('console', { log() {}, warn() {}, error() {} });
  def('document', { title: '', URL: 'http://localhost/', cookie: '', write() {} });
  def('location', { href: 'http://localhost/' });
  def('navigator', { userAgent: 'reaper-sandbox' });
  def('process', { env: {}, exit() {} });
  def('fetch', undefined);
  def('XMLHttpRequest', class { open() {} send() {} setRequestHeader() {} });
  // String timers are eval in disguise: capture them as layers. Function
  // callbacks stay unscheduled.
  def('setTimeout', function (fn) { if (typeof fn === 'string') reaperEval(fn); });
  def('setInterval', function (fn) { if (typeof fn === 'string') reaperEval(fn); });
  def('clearTimeout', function () {});
  def('clearInterval', function () {});
  def('window', G);
  def('self', G);
  def('__reaperLayers', layers);
})();
`;

const vmContext = vm.createContext(Object.create(null));

const layers = [];
let captureError = null;

try {
  vm.runInContext(SETUP, vmContext, { timeout: TIMEOUT_MS });
} catch (e) {
  process.stdout.write(JSON.stringify({ layers: [], globals: [], error: 'sandbox setup failed: ' + (e && e.message) }));
  process.exit(0);
}

try {
  vm.runInContext(source, vmContext, { timeout: TIMEOUT_MS });
} catch (e) {
  captureError = e && e.message ? e.message : String(e);
}

// Copy the realm-side layers into host objects before serialising.
for (const l of vmContext.__reaperLayers) {
  layers.push({ index: l.index, length: l.length, source: String(l.source) });
}

// Function-valued globals the sample itself created. The sandbox helpers are
// defined non-enumerable above, and the realm's native builtins are
// non-enumerable too, so only sample-defined globals surface here.
const globals = Object.keys(vmContext).filter(k => {
  try { return typeof vmContext[k] === 'function'; } catch { return false; }
});

process.stdout.write(JSON.stringify({ layers, globals, error: captureError }));
