import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { foldConstants } from '../src/analyzers/constfold';

const fold = (src: string) => foldConstants(src).code;

// Each case is a tiny benign program whose meaning the fold must preserve. The
// fold is sound only if it leaves these constructs untouched (or folds them to
// the value they genuinely evaluate to).

test('soundness: a locally shadowed atob is not folded as the global', () => {
  const src = 'function atob(s) { return "LOCAL"; } var r = atob("aGk=");';
  const out = fold(src);
  assert.match(out, /atob\("aGk="\)/, 'call to the local atob must survive');
  assert.doesNotMatch(out, /"hi"/, 'must not decode with the real global');
});

test('soundness: shadowed parseInt / Number / String.fromCharCode are not folded', () => {
  assert.match(fold('function parseInt(s){return 0;} var r = parseInt("ff", 16);'), /parseInt\("ff", 16\)/);
  assert.match(fold('function Number(s){return 0;} var r = Number("42");'), /Number\("42"\)/);
  assert.match(fold('var String = {}; var r = String.fromCharCode(72, 105);'), /String\.fromCharCode\(72, 105\)/);
});

test('soundness: parseInt with a variable radix is not folded', () => {
  const out = fold('var r = parseInt("11", radix);');
  assert.match(out, /parseInt\("11", radix\)/, 'variable radix must not collapse to 11');
  assert.doesNotMatch(out, /r = 11/);
});

test('soundness: parseInt with a string-literal radix is not folded', () => {
  const out = fold('var r = parseInt("11", "16");');
  assert.match(out, /parseInt\("11", "16"\)/);
});

test('soundness: parseInt with a literal numeric radix still folds', () => {
  assert.match(fold('var r = parseInt("11", 16);'), /r = 17\b/);
  assert.match(fold('var r = parseInt("0x1f");'), /r = 31\b/);
});

test('soundness: !/void over a side-effecting operand keeps the call', () => {
  assert.match(fold('var r = ![f()];'), /!\[f\(\)\]/, 'the call to f must not be dropped');
  assert.match(fold('var r = !{ k: g() };'), /g\(\)/);
});

test('soundness: !/void over a pure operand still folds', () => {
  assert.match(fold('var r = ![];'), /r = false/);
  assert.match(fold('var r = !![];'), /r = true/);
  assert.match(fold('var r = !0;'), /r = true/);
});

test('soundness: extra side-effecting arguments block the fold', () => {
  assert.match(fold('var r = atob("aGk=", log());'), /atob\("aGk=", log\(\)\)/);
  assert.match(fold('var r = String.fromCharCode(72, side());'), /fromCharCode\(72, side\(\)\)/);
});

test('soundness: invalid base64 passed to atob is not folded', () => {
  // '@' is outside the base64 alphabet; browser atob throws on it.
  assert.match(fold('var r = atob("@@@@");'), /atob\("@@@@"\)/);
  // A length that leaves one dangling char (len % 4 === 1) is also invalid.
  assert.match(fold('var r = atob("A");'), /atob\("A"\)/);
});

test('soundness: valid base64 still folds (and matches atob output)', () => {
  const b64 = Buffer.from('hi').toString('base64');
  assert.match(fold(`var r = atob("${b64}");`), /"hi"/);
});
