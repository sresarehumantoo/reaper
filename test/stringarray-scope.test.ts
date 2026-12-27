import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { detectAndRewriteStringArray } from '../src/analyzers/stringarray';
import { readFixture } from './helpers';

test('bug1: direct root-decoder calls are substituted and scaffolding stripped', () => {
  const r = detectAndRewriteStringArray(readFixture('sa-direct-decoder.js'), 'sa-direct-decoder.js');
  assert.equal(r.detected, true);
  assert.equal(r.attempted, 3);
  assert.equal(r.substitutions, 3);
  assert.match(r.rewritten!, /fetch\("https:\/\/example\.com\/a"/);
  assert.match(r.rewritten!, /"POST"/);
  assert.match(r.rewritten!, /"hello world"/);
  // nothing references the decoder/array anymore, so they are gone
  assert.ok(!r.rewritten!.includes('function _0xdec'), 'decoder should be stripped');
  assert.ok(!r.rewritten!.includes('function _0xarr'), 'array fn should be stripped');
  assert.ok(!/_0xdec\(/.test(r.rewritten!), 'no dangling decoder calls');
});

test('bug2: scaffolding is kept while an unresolved call still references it', () => {
  const r = detectAndRewriteStringArray(readFixture('sa-keep-referenced.js'), 'sa-keep-referenced.js');
  assert.equal(r.detected, true);
  assert.equal(r.substitutions, 1);
  assert.match(r.rewritten!, /console\.log\("https:\/\/example\.com\/a"\)/);
  // the runtime-arg call keeps the decoder (and its array) alive
  assert.ok(r.rewritten!.includes('function _0xdec'), 'decoder must be retained');
  assert.ok(r.rewritten!.includes('function _0xarr'), 'array fn must be retained');
  assert.match(r.rewritten!, /return _0xdec\(x\)/);
});

test('bug3: binding-keyed matching leaves shadowing names untouched', () => {
  const r = detectAndRewriteStringArray(readFixture('sa-scope-shadow.js'), 'sa-scope-shadow.js');
  assert.equal(r.detected, true);
  // `B(e)` uses a parameter `e`, not the decoder alias in `other` — it survives
  // intact and its call is not substituted.
  assert.match(r.rewritten!, /function B\(e\) \{\s*return e\(0x2\);\s*\}/);
  // `title`'s local `var w` survives even though a wrapper `w` existed.
  assert.match(r.rewritten!, /var w = 'local-title';/);
});

test('bug4: a reassigned index is not treated as a constant', () => {
  const r = detectAndRewriteStringArray(readFixture('sa-reassigned-index.js'), 'sa-reassigned-index.js');
  assert.equal(r.detected, true);
  assert.equal(r.substitutions, 1);
  // the constant call is decoded...
  assert.match(r.rewritten!, /console\.log\("POST"\)/);
  // ...but the reassigned-index call is left alone, NOT mis-decoded to index 0
  // (old behavior read `var i = 0` and dropped `i = 1`, decoding arr[0]).
  assert.match(r.rewritten!, /console\.log\(_0xdec\(i\)\)/);
});

test('bug5: every array/decoder pair is detected and recovered', () => {
  const r = detectAndRewriteStringArray(readFixture('sa-two-pairs.js'), 'sa-two-pairs.js');
  assert.equal(r.detected, true);
  assert.equal(r.attempted, 4);
  assert.equal(r.substitutions, 4);
  assert.match(r.rewritten!, /"https:\/\/example\.com\/one"/);
  assert.match(r.rewritten!, /"POST"/);
  assert.match(r.rewritten!, /"hello world"/);
  assert.match(r.rewritten!, /"two"/);
  assert.ok(!/_0xd1\(|_0xd2\(/.test(r.rewritten!), 'no dangling decoder calls for either pair');
});

test('bug6: wrappers with a leading local const are recognized', () => {
  const r = detectAndRewriteStringArray(readFixture('sa-wrapper-localconst.js'), 'sa-wrapper-localconst.js');
  assert.equal(r.detected, true);
  assert.ok(r.wrappers.includes('wrapObj'), 'const-object wrapper detected');
  assert.ok(r.wrappers.includes('wrapAlias'), 'const-alias wrapper detected');
  assert.equal(r.substitutions, 2);
  assert.match(r.rewritten!, /"https:\/\/example\.com\/a"/);
  assert.match(r.rewritten!, /"world"/);
});

test('bug7: a benign string array + index helper is not mistaken for a decoder', () => {
  const r = detectAndRewriteStringArray(readFixture('sa-benign-columns.js'), 'sa-benign-columns.js');
  assert.equal(r.detected, false);
  assert.equal(r.rewritten, null);
  assert.equal(r.error, null);
});
