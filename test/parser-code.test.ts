import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { parseCode } from '../src/parser';

test('parseCode: JSX in a .js file parses', () => {
  const ast = parseCode('const el = <div className="x">{value}</div>;', 'component.js');
  assert.equal(ast.type, 'File');
});

test('parseCode: JSX in a .jsx file parses', () => {
  const ast = parseCode('const el = <App/>;', 'app.jsx');
  assert.equal(ast.type, 'File');
});

test('parseCode: `var await` (a script with no import/export) parses', () => {
  // Legal in sloppy-mode scripts; `unambiguous` sourceType treats a file with
  // no import/export as a script, where `await` is an ordinary identifier.
  const ast = parseCode('var await = 1; console.log(await);', 'legacy.js');
  assert.equal(ast.type, 'File');
});

test('parseCode: .mts routes through the TypeScript plugin', () => {
  // TS type syntax must parse; the old `/\.tsx?$/` test sent .mts to Flow.
  const ast = parseCode('const n: number = 1; type T = string;', 'mod.mts');
  assert.equal(ast.type, 'File');
});

test('parseCode: .cts routes through the TypeScript plugin', () => {
  const ast = parseCode('interface I { a: number } const x: I = { a: 1 };', 'mod.cts');
  assert.equal(ast.type, 'File');
});

test('parseCode: a real ESM module still parses as a module', () => {
  const ast = parseCode('import x from "y"; export const z = x;', 'esm.js');
  assert.equal(ast.type, 'File');
});

test('parseCode: plain .ts does not enable jsx (type assertion stays valid)', () => {
  const ast = parseCode('const x = <string>value;', 'cast.ts');
  assert.equal(ast.type, 'File');
});
