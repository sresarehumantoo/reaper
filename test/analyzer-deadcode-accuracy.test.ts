import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { analyzeUnusedImports } from '../src/analyzers/imports';
import { analyzeUnusedReferences } from '../src/analyzers/references';
import { analyzeUnreachable } from '../src/analyzers/unreachable';
import { analyzeDeadBranches } from '../src/analyzers/branches';
import { inventoryFunctions } from '../src/analyzers/functions';
import { parseCode } from '../src/parser';

const imports = (src: string, file = 'a.ts') => analyzeUnusedImports(parseCode(src, file), file);
const refs = (src: string, file = 'a.ts') => analyzeUnusedReferences(parseCode(src, file), file);
const unreach = (src: string) => analyzeUnreachable(parseCode(src, 'a.js'), 'a.js');
const branches = (src: string) => analyzeDeadBranches(parseCode(src, 'a.js'), 'a.js');

// Bug 1: imports/locals used only in TS type positions
test('type-only import is not reported as unused', () => {
  assert.equal(imports("import { T } from 't'; export const v: T = x;").length, 0);
});

test('genuinely unused import is still reported', () => {
  const f = imports("import { T } from 't';");
  assert.equal(f.length, 1);
  assert.equal(f[0].type, 'unused-import');
});

test('import used only in a generic / return type is not reported', () => {
  assert.equal(
    imports("import { W } from 'w'; export function f(): Array<W> { return []; }").length,
    0,
  );
});

test('local class used only as a type is not reported', () => {
  const f = refs('class C { x = 1 } export const v: C = make();');
  assert.ok(!f.some(x => x.message.includes("'C'")));
});

// Bug 2: internal name of a named function expression
test('internal name of a named function expression is not flagged', () => {
  const f = refs('export const compute = function computeImpl(n){ return n; };', 'a.js');
  assert.equal(f.length, 0);
});

// Bug 3: hoisting and unreachable code
test('hoisted function declaration after a terminator is reachable', () => {
  assert.equal(unreach('function r(){ throw e; function h(){} }').length, 0);
});

test('bare var (no initializer) after return is not flagged', () => {
  assert.equal(unreach('function r(){ return 1; var cached; }').length, 0);
});

test('var initializer after return is flagged at low confidence', () => {
  const f = unreach('function r(){ return 1; var c = compute(); }');
  assert.equal(f.length, 1);
  assert.equal(f[0].confidence, 'low');
});

test('genuinely unreachable statement is still flagged at high confidence', () => {
  const f = unreach('function r(){ return 1; sideEffect(); }');
  assert.equal(f.length, 1);
  assert.equal(f[0].confidence, 'high');
});

test('hoisted declaration between terminator and dead code is skipped, dead code kept', () => {
  const f = unreach('function r(){ return 1; function h(){} sideEffect(); }');
  assert.equal(f.length, 1);
  assert.equal(f[0].confidence, 'high');
});

// Bug 4: nullish coalescing and shadowed undefined
test('`false ?? true` folds to false (flags the then-branch)', () => {
  const f = branches('if (false ?? true) { a() } else { b() }');
  assert.equal(f.length, 1);
  assert.match(f[0].message, /always falsy/);
});

test('`null ?? false` folds to false', () => {
  const f = branches('if (null ?? false) { a() }');
  assert.equal(f.length, 1);
  assert.match(f[0].message, /always falsy/);
});

test('`x ?? y` with a non-constant operand is not folded', () => {
  assert.equal(branches('if (maybe ?? true) { a() }').length, 0);
});

test('shadowed `undefined` is not treated as the constant', () => {
  assert.equal(branches('function f(undefined){ if (undefined) { a() } }').length, 0);
});

test('&& and || still fold correctly', () => {
  assert.equal(branches('if (true && false) { dead() }').length, 1);
  assert.equal(branches('if (false || false) { dead() }').length, 1);
  assert.equal(branches('if (true || false) { live() } else { dead() }').length, 1);
});

// Bug 5: pure self-recursion is dead, not alive
test('a function that only calls itself is reported dead', () => {
  const inv = inventoryFunctions(
    parseCode('export function used(){ return 1; } function solo(n){ return solo(n-1); } used();', 'a.js'),
    '',
  );
  assert.equal(inv.find(e => e.name === 'solo')?.referenced, false);
  assert.equal(inv.find(e => e.name === 'used')?.referenced, true);
});

// Bug 6: dedupe by binding, not by line+name
test('two distinct bindings on one line produce two findings', () => {
  const f = refs('function f(x){} function g(x){} export { f, g };', 'a.js');
  assert.equal(f.filter(x => x.message.includes("'x'")).length, 2);
});

// Bug 7: parameter and catch confidence
test('unused parameters and catch bindings are low confidence', () => {
  const f = refs('export function h(req){ try { risky(); } catch (err) { return 1; } }', 'a.js');
  const req = f.find(x => x.message.includes("'req'"));
  const err = f.find(x => x.message.includes("'err'"));
  assert.equal(req?.confidence, 'low');
  assert.equal(err?.confidence, 'low');
});

test('ordinary unused let/const stays high confidence', () => {
  const f = refs('export function build(){ const alpha = 1; return 0; }', 'a.js');
  const alpha = f.find(x => x.message.includes("'alpha'"));
  assert.equal(alpha?.confidence, 'high');
});
