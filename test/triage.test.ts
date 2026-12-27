import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { triageSource, verdictRank } from '../src/triage';
import { scanHtml } from '../src/parser/html';
import { readExample, readFixture, fixture, example } from './helpers';

test('triage: propellerads sfp.js — string-array rewrite + fold regression', () => {
  const src = readExample('propellerads-sfp/artifacts/payload.js');
  const r = triageSource(src, 'payload.js', 'payload.js');

  assert.ok(r.stringArray?.detected, 'string-array should be detected');
  // Locks the rewriter: every wrapper call must still resolve.
  assert.equal(r.stringArray!.substitutions, 2355, `substitutions drifted: ${r.stringArray!.substitutions}`);
  assert.equal(r.stringArray!.substitutions, r.stringArray!.attempted, 'some substitutions failed');
  assert.ok(r.folds > 0, 'constant-folder should have collapsed expressions');
  assert.notEqual(r.verdict, 'clean');
  assert.match(r.sha256, /^[0-9a-f]{64}$/);
});

test('triage: EtherHiding loader — recovers C2 URL, contract, selector + verdict', () => {
  const src = readExample('etherhiding/artifacts/stage1/payload.deobf.js');
  const r = triageSource(src, 'payload.deobf.js', 'payload.deobf.js');

  const urls = r.iocs.filter(i => i.type === 'url').map(i => i.value);
  const evm  = r.iocs.filter(i => i.type === 'evm-address').map(i => i.value);
  assert.ok(urls.some(u => u.includes('bsc-testnet-rpc.publicnode.com')), `urls: ${urls.join(',')}`);
  assert.ok(evm.includes('0xA1decFB75C8C0CA28C10517ce56B710baf727d2e'), `evm: ${evm.join(',')}`);
  assert.notEqual(r.verdict, 'clean');
});

test('triage: benign source scores clean', () => {
  const r = triageSource('export function add(a, b) { return a + b; }', 'ok.js', 'ok.js');
  assert.equal(r.verdict, 'clean');
  assert.equal(r.iocs.length, 0);
});

test('triage: unparseable input is never clean, and its IOCs still surface', () => {
  const r = triageSource('var u = "https://evil.example.com/x";\nfunction (', 'broken.js', 'broken.js');
  assert.ok(r.error);
  assert.ok(r.iocs.some(i => i.type === 'url' && i.value === 'https://evil.example.com/x'));
  assert.notEqual(r.verdict, 'clean');
});

test('triage: unparseable input with no signal is unknown', () => {
  const r = triageSource('function (', 'broken.js', 'broken.js');
  assert.equal(r.verdict, 'unknown');
});

test('triage: ClickFix loader is no longer scored clean', () => {
  // The injected loader folds atob()/bracket sinks away before detection, and a
  // single new Function() sink alone used to stay under threshold → CLEAN.
  const { scripts } = scanHtml(example('clickfix-xloader/sample.html'));
  assert.ok(scripts.length > 0, 'expected at least one inline script');
  const worst = scripts.reduce((acc, s) => {
    const r = triageSource(s.source, s.virtualPath, 'sample.html');
    return Math.max(acc, verdictRank(r.verdict));
  }, 0);
  assert.ok(worst >= verdictRank('suspicious'), 'ClickFix loader must not be clean');
});

test('triage: a file whose only signals are URLs stays clean', () => {
  // Links plus a quoted `curl | sh` install line in prose. Network IOCs with no
  // corroborating signal must not reach suspicious, and the command signature
  // must not fire outside an execution context.
  const r = triageSource(readFixture('triage-urls-only.js'), fixture('triage-urls-only.js'), 'triage-urls-only.js');
  assert.ok(r.iocs.some(i => i.type === 'url'), 'URLs should still be reported');
  assert.ok(!r.iocs.some(i => i.type === 'suspicious-command'), 'curl|sh prose must not flag as a command');
  assert.equal(r.verdict, 'clean');
});

test('triage: decode result flowing into eval is not clean', () => {
  const r = triageSource(readFixture('triage-decode-exec.js'), fixture('triage-decode-exec.js'), 'triage-decode-exec.js');
  assert.ok(verdictRank(r.verdict) >= verdictRank('suspicious'), `expected suspicious/malicious, got ${r.verdict}`);
  assert.ok(r.reasons.some(x => /decode result flows into code execution/.test(x)),
    `expected the loader-pattern reason, got: ${r.reasons.join('; ')}`);
});

test('triage: a decoder that hangs the worker is unknown, not clean', () => {
  // The rotator IIFE never terminates; the isolated worker times out, so the
  // decode step fails. A failed decode must floor the verdict at unknown.
  const r = triageSource(readFixture('triage-decoder-timeout.js'), fixture('triage-decoder-timeout.js'), 'triage-decoder-timeout.js');
  assert.ok(r.error, 'the worker failure should be recorded in the report');
  assert.equal(r.verdict, 'unknown');
});
