/**
 * obfuscator.io string-array detector and static rewriter.
 *
 * Two decoder shapes are handled:
 *
 *   (a) self-rewriting (obfuscator.io ≥ v3):
 *     function _0xARR()        { const _0x... = [...]; _0xARR = ...; return ...; }
 *     function _0xDEC(a,b)     { const arr = _0xARR(); return _0xDEC = function(x){...arr[x-K]...}, _0xDEC(a,b); }
 *     (function(arr, target){ ... while(true){...} }(_0xARR, NNN));     // IIFE shuffle
 *     function _0xWRAP(a,b)    { return _0xDEC(transform(a, b), …); }   // optional wrappers, can be nested
 *
 *   (b) simple-subtract (older obfuscator.io / many commercial packers, e.g. PropellerAds sfp.js):
 *     function _0xDEC(o, k)    { o = o - 0x1ec; var n = _0xARR(); var z = n[o]; return z; }
 *     function _0xARR()        { ... self-rewriting as in (a) ... }
 *     (function(o, k){ ... }(_0xARR, NNN))                              // rotator, may be in a SequenceExpression
 *     var alias = _0xDEC;  alias(0x123);                                // aliases instead of wrapper fns
 *
 * Both shapes can be nested arbitrarily deep inside outer IIFEs — discovery
 * walks the full AST, not just program.body. A single file may ship several
 * array/decoder pairs (e.g. mixed `none`+`base64` encodings emit one array with
 * two decoders); all pairs are detected and booted together.
 *
 * Matching is by Babel BINDING, not by name: a call resolves to a decoder only
 * when its callee identifier binds to that decoder's declaration, so a same-named
 * variable in an unrelated scope is never mistaken for scaffolding.
 *
 * Strategy (pure-data: returns rewritten source, never mutates the input):
 *   1. Locate every arrayFn (self-rewriting shape), root decoder, and IIFE
 *      shuffle anywhere in the AST.
 *   2. Discover every wrapper fn (any depth, any number of passes) AND every
 *      identifier alias `var X = decoder` (transitively, constant bindings only),
 *      keyed on binding identity.
 *   3. For each wrapper, inline enclosing-scope const objects/numbers/strings
 *      into a clone of its body so it is self-contained.
 *   4. Collect every decoder/wrapper/alias call whose args can be const-evaluated.
 *   5. Hand the boot code + wrappers + collected calls to an ISOLATED child
 *      process (see isolate.ts / stringarray-worker.cjs) which boots the vm and
 *      returns the decoded string for each call. Nothing executes in-process.
 *   6. Substitute each resolved call with its literal string.
 *   7. Strip dead obfuscator scaffolding, but only a declaration that nothing
 *      still references (so an unresolved call keeps its decoder alive).
 *
 * Executing sample code in-process (Node's `vm`) is unsafe: `vm` is not a
 * security boundary, its timeout only covers synchronous script, and it shares
 * reaper's heap (so a sample can OOM or hang the analyzer). The child-process
 * boundary in step 5 bounds all of that to a disposable process.
 */

import path from 'path';
import fs from 'fs';
import { parseCode } from '../parser';
import { traverse, generate, forEachNamedFunction } from '../util';
import * as t from '@babel/types';
import type { File, Node } from '@babel/types';
import { runIsolated } from './isolate';

// In dev (tsx) __dirname is src/analyzers/; in prod it's dist/analyzers/.
// `npm run build` copies the .cjs worker next to the compiled .js.
const WORKER_PATH = path.join(__dirname, 'stringarray-worker.cjs');

export interface StringArrayInfo {
  detected:       boolean;
  arrayFn:        string | null;
  decoderFn:      string | null;
  wrappers:       string[];
  aliases:        string[];        // identifier aliases of the decoder (e.g. `var Ne = decoder`)
  substitutions:  number;
  attempted:      number;
  rewritten:      string | null;   // full rewritten source, or null if not detected
  error:          string | null;
}

interface DecodeCall { id: number; target: string; args: (number | string)[] }

type NodePath = any;
type Binding = any;

interface ArrayFn   { name: string; path: NodePath; node: t.FunctionDeclaration; binding: Binding }
interface DecoderFn { name: string; path: NodePath; node: t.FunctionDeclaration; binding: Binding; arrayName: string }
// `call` is what the boot program runs (wrapped in an expression statement);
// `stmtPath` is the enclosing top-level statement, set only when the rotator is
// a standalone statement (not buried in a SequenceExpression) so it can be stripped.
interface Rotator   { call: t.CallExpression; stmtPath: NodePath | null; arrayName: string }

export function detectAndRewriteStringArray(source: string, filePath: string): StringArrayInfo {
  const info: StringArrayInfo = {
    detected:      false,
    arrayFn:       null,
    decoderFn:     null,
    wrappers:      [],
    aliases:       [],
    substitutions: 0,
    attempted:     0,
    rewritten:     null,
    error:         null,
  };

  let ast: File;
  try {
    ast = parseCode(source, filePath);
  } catch (e: any) {
    info.error = `parse failed: ${e.message}`;
    return info;
  }

  let programPath: NodePath = null;
  traverse(ast, { Program(p: NodePath) { programPath = p; } });

  // ── 1. Locate every arrayFn, root decoder, and IIFE shuffle ───────────────
  const arrays = findArrayFns(ast);
  if (arrays.length === 0) return info;
  const arrayNames = new Set(arrays.map(a => a.name));

  const decoders = findDecoderFns(ast, arrayNames);
  if (decoders.length === 0) return info;

  const rotators = findRotators(ast, arrayNames);

  // Only arrays actually paired with a decoder are real scaffolding; booting a
  // lone self-rewriting array would be harmless but needless.
  const usedArrayNames = new Set(decoders.map(d => d.arrayName));
  const usedArrays = arrays.filter(a => usedArrayNames.has(a.name));

  info.arrayFn   = decoders[0].arrayName;
  info.decoderFn = decoders[0].name;

  const decoderNameByBinding = new Map<Binding, string>();
  for (const d of decoders) if (d.binding) decoderNameByBinding.set(d.binding, d.name);

  // ── 2. Build the boot program (arrays → decoders → rotators) ──────────────
  // Clone the discovered nodes so we never mutate the source AST.
  const bootBody: t.Statement[] = [
    ...usedArrays.map(a => t.cloneNode(a.node, true)),
    ...decoders.map(d => t.cloneNode(d.node, true)),
    ...rotators.map(r => t.expressionStatement(t.cloneNode(r.call, true))),
  ];
  const bootCode = generate(t.program(bootBody)).code;

  // ── 3a. Discover identifier aliases of a decoder (binding-keyed) ──────────
  // Pattern: `var X = decoder` (or `var Y = X` transitively). A constant alias
  // binding is equivalent to the decoder it points at; a reassigned one is not
  // trustworthy, so it is skipped.
  const aliasToDecoderName = new Map<Binding, string>();
  for (let pass = 0; pass < 10; pass++) {
    let added = 0;
    traverse(ast, {
      VariableDeclarator(p: NodePath) {
        const { id, init } = p.node;
        if (!t.isIdentifier(id) || !t.isIdentifier(init)) return;
        const aliasBinding = p.scope.getBinding(id.name);
        if (!aliasBinding || aliasToDecoderName.has(aliasBinding)) return;
        if (!aliasBinding.constant) return;
        const initBinding = p.scope.getBinding(init.name);
        if (!initBinding) return;
        const decName = decoderNameByBinding.get(initBinding) ?? aliasToDecoderName.get(initBinding);
        if (!decName) return;
        aliasToDecoderName.set(aliasBinding, decName);
        added++;
      },
    });
    if (added === 0) break;
  }

  // ── 3b. Discover wrapper functions at any depth (binding-keyed) ───────────
  // A wrapper delegates to a decoder/alias/wrapper after transforming its args:
  //   function w(a,b){ return <decoder>(transform(a,b)); }
  // or, with a leading local const (object or alias), two statements before the
  // single return.
  const wrapperNameByBinding = new Map<Binding, string>();
  const wrapperNodes = new Map<string, t.Function>();
  const wrapperPaths = new Map<string, NodePath>();
  for (let pass = 0; pass < 10; pass++) {
    let added = 0;
    const resolvable = new Set<Binding>([
      ...decoderNameByBinding.keys(),
      ...aliasToDecoderName.keys(),
      ...wrapperNameByBinding.keys(),
    ]);
    forEachNamedFunction(ast, ({ name, kind, fnNode, path: fnPath }) => {
      if (arrayNames.has(name)) return;
      const binding = fnPath.scope.getBinding(name);
      if (!binding || decoderNameByBinding.has(binding) ||
          aliasToDecoderName.has(binding) || wrapperNameByBinding.has(binding)) return;
      const innerPath = kind === 'declaration' ? fnPath : fnPath.get('init');
      if (!isWrapperShape(innerPath, resolvable)) return;
      wrapperNameByBinding.set(binding, name);
      wrapperNodes.set(name, fnNode);
      wrapperPaths.set(name, innerPath);
      added++;
    });
    if (added === 0) break;
  }

  // ── 4a. Materialise wrapper declarations (with scope-env inlined) ─────────
  const wrapperCodes: string[] = [];
  for (const [name, node] of wrapperNodes) {
    const fnPath = wrapperPaths.get(name) ?? null;
    const env    = fnPath ? collectConstEnv(fnPath) : {};
    const cloned = t.cloneNode(node, true) as t.Function;
    inlineEnvIntoFn(cloned, env);

    if (t.isFunctionDeclaration(cloned)) {
      wrapperCodes.push(generate(cloned).code);
    } else if (t.isFunctionExpression(cloned) || t.isArrowFunctionExpression(cloned)) {
      const wrapDecl = t.variableDeclaration('var', [
        t.variableDeclarator(t.identifier(name), cloned),
      ]);
      wrapperCodes.push(generate(wrapDecl).code);
    }
  }

  // ── 4b. Collect every resolvable decoder/wrapper/alias call ───────────────
  // A direct call to a root decoder is substituted too (e.g. obfuscator.io with
  // stringArrayWrappersCount:0 emits only direct decoder calls). `attempted`
  // counts the call sites we actually hand to the worker (callee matched a
  // binding AND every argument const-evaluated).
  const calls: DecodeCall[] = [];
  const idByNode = new Map<Node, number>();
  let attempted = 0;
  traverse(ast, {
    CallExpression(p: NodePath) {
      const callee = p.node.callee;
      if (!t.isIdentifier(callee)) return;
      const binding = p.scope.getBinding(callee.name);
      if (!binding) return;

      const target =
        decoderNameByBinding.get(binding) ??
        aliasToDecoderName.get(binding) ??
        wrapperNameByBinding.get(binding) ?? null;
      if (!target) return;

      const env  = collectConstEnv(p);
      const args: (number | string | undefined)[] =
        p.node.arguments.map((a: Node) => evalConstNode(a, env));
      if (args.some(a => a === undefined)) return;

      attempted++;
      const id = calls.length;
      idByNode.set(p.node, id);
      calls.push({ id, target, args: args as (number | string)[] });
    },
  });

  // ── 5. Execute the boot + decode calls in an isolated child process ───────
  if (!fs.existsSync(WORKER_PATH)) {
    info.error = `stringarray worker missing at ${WORKER_PATH} (build did not copy .cjs?)`;
    return info;
  }
  const workerInput = JSON.stringify({
    boot: bootCode, decoders: decoders.map(d => d.name), wrappers: wrapperCodes, calls,
  });
  const run = runIsolated(WORKER_PATH, { input: workerInput });
  if (run.error || !run.stdout) {
    info.error = run.error ?? 'worker produced no output';
    return info;
  }
  let workerOut: { ok: boolean; error: string | null; results: { id: number; value: string | null }[] };
  try {
    workerOut = JSON.parse(run.stdout.toString('utf-8'));
  } catch (e: any) {
    info.error = `worker produced unparseable output: ${e?.message ?? String(e)}`;
    return info;
  }
  if (!workerOut.ok) {
    info.error = workerOut.error;
    return info;
  }

  // Boot + decoder confirmed callable in the child.
  info.detected  = true;
  info.aliases   = uniqueNames(aliasToDecoderName);
  info.wrappers  = [...wrapperNodes.keys()];
  info.attempted = attempted;

  // ── 6. Substitute each resolved call with its literal string ──────────────
  const valueById = new Map<number, string | null>();
  for (const r of workerOut.results) valueById.set(r.id, r.value);
  traverse(ast, {
    CallExpression(p: NodePath) {
      const id = idByNode.get(p.node);
      if (id === undefined) return;
      const v = valueById.get(id);
      if (typeof v === 'string') {
        p.replaceWith(t.stringLiteral(v));
        info.substitutions++;
      }
    },
  });

  // ── 7. Strip dead scaffolding, only where nothing references it ───────────
  stripScaffolding(ast, programPath, {
    arrays: usedArrays, decoders, rotators, wrapperPaths,
  });

  info.rewritten = generate(ast, { compact: false }).code;
  return info;
}

// ---------------------------------------------------------------------------
// Pattern detection
// ---------------------------------------------------------------------------

/**
 * Every self-rewriting string-array function in the AST. The shape is:
 *   function NAME() {
 *     var arr = [<mostly string literals, > 5 elements>];
 *     NAME = function () { return arr; };
 *     return NAME();
 *   }
 * The self-rewrite (reassigns its own name, returns a call to itself) is the
 * obfuscation signal that keeps a benign lookup table + index helper from being
 * mistaken for scaffolding.
 */
function findArrayFns(ast: File): ArrayFn[] {
  const out: ArrayFn[] = [];
  traverse(ast, {
    FunctionDeclaration(p: NodePath) {
      const node = p.node as t.FunctionDeclaration;
      if (!node.id) return;
      if (!isSelfRewritingArray(node)) return;
      const binding = p.scope.getBinding(node.id.name);
      out.push({ name: node.id.name, path: p, node, binding });
    },
  });
  return out;
}

function isSelfRewritingArray(fn: t.FunctionDeclaration): boolean {
  const name = fn.id!.name;
  let arrVar: string | null = null;
  let reassignsSelf = false;
  let returnsSelfCall = false;

  for (const stmt of fn.body.body) {
    if (t.isVariableDeclaration(stmt)) {
      for (const d of stmt.declarations) {
        if (t.isIdentifier(d.id) && d.init && t.isArrayExpression(d.init) &&
            isStringArray(d.init)) {
          arrVar = d.id.name;
        }
      }
    }
    if (t.isExpressionStatement(stmt) && t.isAssignmentExpression(stmt.expression) &&
        t.isIdentifier(stmt.expression.left) && stmt.expression.left.name === name &&
        t.isFunctionExpression(stmt.expression.right)) {
      reassignsSelf = true;
    }
    if (t.isReturnStatement(stmt) && t.isCallExpression(stmt.argument) &&
        t.isIdentifier(stmt.argument.callee) && stmt.argument.callee.name === name) {
      returnsSelfCall = true;
    }
  }
  return arrVar !== null && reassignsSelf && returnsSelfCall;
}

function isStringArray(arr: t.ArrayExpression): boolean {
  if (arr.elements.length <= 5) return false;
  let strings = 0;
  for (const el of arr.elements) if (t.isStringLiteral(el)) strings++;
  return strings > arr.elements.length / 2;
}

/**
 * Every root decoder in the AST. Accepts the self-rewriting shape (a) and the
 * simple-subtract shape (b); both call one of the arrayFns and index into it.
 * The arrayFn a decoder uses is returned so each pair can be booted together.
 */
function findDecoderFns(ast: File, arrayNames: Set<string>): DecoderFn[] {
  const out: DecoderFn[] = [];
  traverse(ast, {
    FunctionDeclaration(p: NodePath) {
      const node = p.node as t.FunctionDeclaration;
      if (!node.id || arrayNames.has(node.id.name)) return;
      const arrayName = decoderArrayName(node, arrayNames);
      if (!arrayName) return;
      const binding = p.scope.getBinding(node.id.name);
      out.push({ name: node.id.name, path: p, node, binding, arrayName });
    },
  });
  return out;
}

function decoderArrayName(fn: t.FunctionDeclaration, arrayNames: Set<string>): string | null {
  let arrayName: string | null = null;
  let indexesResult = false;

  for (const stmt of fn.body.body) {
    if (t.isVariableDeclaration(stmt)) {
      for (const d of stmt.declarations) {
        if (d.init && t.isCallExpression(d.init) &&
            t.isIdentifier(d.init.callee) && arrayNames.has(d.init.callee.name)) {
          arrayName = d.init.callee.name;
        }
        if (d.init && t.isMemberExpression(d.init) && d.init.computed) indexesResult = true;
      }
    }
    if (t.isReturnStatement(stmt) && stmt.argument &&
        t.isMemberExpression(stmt.argument) && stmt.argument.computed) {
      indexesResult = true;
    }
  }
  if (!arrayName) return null;

  // Shape (a): return SELF = function(){...}, SELF(...). The inner function does
  // the indexing, so `indexesResult` need not be set at the top level.
  const selfRewrite = fn.body.body.some(stmt => {
    if (!t.isReturnStatement(stmt)) return false;
    const seq  = stmt.argument;
    const head = t.isSequenceExpression(seq) ? seq.expressions[0] :
                 t.isAssignmentExpression(seq) ? seq : null;
    return !!head && t.isAssignmentExpression(head) &&
      t.isIdentifier(head.left) && head.left.name === fn.id!.name &&
      t.isFunctionExpression(head.right);
  });

  return selfRewrite || indexesResult ? arrayName : null;
}

/**
 * Every rotator/shuffle IIFE call anywhere in the AST. Shape:
 *   (function (o, k) { var Ne = decoder, n = o(); while (...) { ... } }(arrayFn, NNN))
 * Returns the wrapping ExpressionStatement (when there is one) so it can be
 * stripped, tagged with the arrayFn it shuffles.
 */
function findRotators(ast: File, arrayNames: Set<string>): Rotator[] {
  const out: Rotator[] = [];
  traverse(ast, {
    CallExpression(p: NodePath) {
      const node = p.node as t.CallExpression;
      if (!t.isFunctionExpression(node.callee)) return;
      const arrayArg = node.arguments.find((a: Node) => t.isIdentifier(a) && arrayNames.has(a.name));
      if (!arrayArg) return;
      const stmtPath = p.parentPath && p.parentPath.isExpressionStatement() ? p.parentPath : null;
      out.push({ call: node, stmtPath, arrayName: (arrayArg as t.Identifier).name });
    },
  });
  return out;
}

/**
 * A wrapper is a function whose body is (optionally) a few local const
 * declarations followed by a single `return <callee>(…)`, where <callee> binds
 * to a decoder/alias/wrapper (directly, or through a local const alias).
 */
function isWrapperShape(fnPath: NodePath, resolvable: Set<Binding>): boolean {
  const node = fnPath.node as t.Function;
  if (!t.isBlockStatement(node.body)) return false;
  const body = node.body.body;
  if (body.length === 0) return false;
  for (let i = 0; i < body.length - 1; i++) {
    if (!t.isVariableDeclaration(body[i])) return false;
  }
  const ret = body[body.length - 1];
  if (!t.isReturnStatement(ret) || !t.isCallExpression(ret.argument)) return false;
  const callee = ret.argument.callee;
  if (!t.isIdentifier(callee)) return false;

  const binding = fnPath.scope.getBinding(callee.name);
  if (!binding) return false;
  if (resolvable.has(binding)) return true;

  // One level of local const alias: `const d = decoder; return d(...)`.
  const decl = binding.path && binding.path.node;
  if (decl && t.isVariableDeclarator(decl) && t.isIdentifier(decl.init)) {
    const inner = binding.path.scope.getBinding(decl.init.name);
    if (inner && resolvable.has(inner)) return true;
  }
  return false;
}

function uniqueNames(m: Map<Binding, string>): string[] {
  const names = new Set<string>();
  for (const b of m.keys()) {
    const id = b.identifier;
    if (id && t.isIdentifier(id)) names.add(id.name);
  }
  return [...names];
}

// ---------------------------------------------------------------------------
// Scaffolding removal (reference-aware)
// ---------------------------------------------------------------------------

interface Scaffold {
  arrays:   ArrayFn[];
  decoders: DecoderFn[];
  rotators: Rotator[];
  wrapperPaths: Map<string, NodePath>;
}

/**
 * Remove the obfuscator scaffolding, but only a declaration that nothing still
 * references after substitution. arrayFns, decoders and rotators are stripped
 * only at program-body level (nested scaffolding is left in place — safer);
 * wrapper declarations are stripped at any depth. A rotator is tied to its
 * arrayFn: it stays whenever the arrayFn stays, so remaining decoder calls still
 * see the rotated array.
 */
function stripScaffolding(ast: File, programPath: NodePath, s: Scaffold): void {
  const named: { node: Node; path: NodePath; array?: boolean }[] = [];
  for (const a of s.arrays)   if (isTopLevel(a.path))   named.push({ node: a.node, path: a.path, array: true });
  for (const d of s.decoders) if (isTopLevel(d.path))   named.push({ node: d.node, path: d.path });
  for (const [, p] of s.wrapperPaths) {
    const declPath = wrapperDeclPath(p);
    if (declPath) named.push({ node: declPath.node, path: declPath });
  }

  const rotatorPaths = new Map<Node, NodePath>();
  const rotatorsByArray = new Map<Node, Node[]>();
  for (const r of s.rotators) {
    if (!r.stmtPath || !isTopLevel(r.stmtPath)) continue;
    const arr = s.arrays.find(a => a.name === r.arrayName && isTopLevel(a.path));
    if (!arr) continue;
    rotatorPaths.set(r.stmtPath.node, r.stmtPath);
    const list = rotatorsByArray.get(arr.node) ?? [];
    list.push(r.stmtPath.node);
    rotatorsByArray.set(arr.node, list);
  }

  if (named.length === 0 && rotatorPaths.size === 0) return;

  if (programPath && programPath.scope) programPath.scope.crawl();

  const candNodes = new Set<Node>(named.map(n => n.node));
  const refs = new Map<Node, NodePath[]>();
  traverse(ast, {
    Identifier(p: NodePath) {
      if (!p.isReferencedIdentifier()) return;
      const b = p.scope.getBinding(p.node.name);
      if (!b || !b.path) return;
      const declNode = b.path.node;
      if (!candNodes.has(declNode)) return;
      const list = refs.get(declNode) ?? [];
      list.push(p);
      refs.set(declNode, list);
    },
  });

  const removable = new Set<Node>([...candNodes, ...rotatorPaths.keys()]);
  let changed = true;
  while (changed) {
    changed = false;
    for (const n of named) {
      if (!removable.has(n.node)) continue;
      const rs = refs.get(n.node) ?? [];
      const blocked = rs.some(r => !isInside(r, removable));
      if (blocked) {
        removable.delete(n.node);
        changed = true;
        if (n.array) for (const rn of rotatorsByArray.get(n.node) ?? []) removable.delete(rn);
      }
    }
  }

  const allPaths: NodePath[] = [...named.map(n => n.path), ...rotatorPaths.values()];
  for (const pth of allPaths) {
    if (!removable.has(pth.node)) continue;
    if (pth.parentPath && isInside(pth.parentPath, removable)) continue;  // removed via an ancestor
    if (!pth.removed) pth.remove();
  }
}

function wrapperDeclPath(innerPath: NodePath): NodePath | null {
  if (innerPath.isFunctionDeclaration()) return innerPath;
  if (innerPath.parentPath && innerPath.parentPath.isVariableDeclarator()) return innerPath.parentPath;
  return null;
}

function isTopLevel(p: NodePath): boolean {
  return !!p && !!p.parentPath && p.parentPath.isProgram();
}

function isInside(p: NodePath, nodes: Set<Node>): boolean {
  let a = p;
  while (a) {
    if (nodes.has(a.node)) return true;
    a = a.parentPath;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Const-environment + arg evaluation
// ---------------------------------------------------------------------------

type ConstEnv = Record<string, number | string | Record<string, number | string>>;

function collectConstEnv(path: NodePath): ConstEnv {
  const env: ConstEnv = {};
  let p = path;
  while (p) {
    const scope = p.scope;
    if (scope) {
      for (const [bindingName, binding] of Object.entries(scope.bindings || {}) as any) {
        const bp = binding.path;
        if (!bp || !t.isVariableDeclarator(bp.node)) continue;
        if (bindingName in env) continue;          // inner scopes win
        if (!binding.constant) continue;           // a reassigned binding is not a constant
        const init = bp.node.init;
        if (!init) continue;
        if (t.isObjectExpression(init)) {
          const obj: Record<string, number | string> = {};
          for (const prop of init.properties) {
            if (!t.isObjectProperty(prop)) continue;
            const k = t.isIdentifier(prop.key) ? prop.key.name :
                      t.isStringLiteral(prop.key) ? prop.key.value : null;
            if (!k) continue;
            if (t.isNumericLiteral(prop.value)) obj[k] = prop.value.value;
            else if (t.isStringLiteral(prop.value)) obj[k] = prop.value.value;
          }
          if (Object.keys(obj).length > 0) env[bindingName] = obj;
        } else if (t.isNumericLiteral(init)) env[bindingName] = init.value;
        else if (t.isStringLiteral(init))    env[bindingName] = init.value;
      }
    }
    p = p.parentPath;
  }
  return env;
}

function evalConstNode(arg: Node, env: ConstEnv): number | string | undefined {
  if (t.isNumericLiteral(arg)) return arg.value;
  if (t.isStringLiteral(arg))  return arg.value;
  if (t.isUnaryExpression(arg) && arg.operator === '-') {
    const v = evalConstNode(arg.argument, env);
    return typeof v === 'number' ? -v : undefined;
  }
  if (t.isMemberExpression(arg) && !arg.computed &&
      t.isIdentifier(arg.object) && t.isIdentifier(arg.property)) {
    const obj = env[arg.object.name];
    if (obj && typeof obj === 'object') return (obj as any)[arg.property.name];
  }
  if (t.isIdentifier(arg)) {
    const v = env[arg.name];
    if (typeof v === 'number' || typeof v === 'string') return v;
  }
  if (t.isBinaryExpression(arg)) {
    const l = evalConstNode(arg.left as Node, env);
    const r = evalConstNode(arg.right, env);
    if (l === undefined || r === undefined) return undefined;
    switch (arg.operator) {
      case '+': return (l as any) + (r as any);
      case '-': return (l as any) - (r as any);
      case '*': return (l as any) * (r as any);
    }
  }
  return undefined;
}

function inlineEnvIntoFn(fn: t.Function, env: ConstEnv): void {
  // Wrap in a Program so traverse() has a root. The clone shares no nodes
  // with the original AST, so this is safe to mutate.
  const wrapper = t.isStatement(fn)
    ? (fn as t.Statement)
    : t.variableDeclaration('var', [t.variableDeclarator(t.identifier('__tmp'), fn as any)]);
  const program = t.file(t.program([wrapper]));
  traverse(program, {
    MemberExpression(p: NodePath) {
      if (p.node.computed) return;
      if (!t.isIdentifier(p.node.object) || !t.isIdentifier(p.node.property)) return;
      const obj = env[p.node.object.name];
      if (obj && typeof obj === 'object' && p.node.property.name in (obj as any)) {
        const v = (obj as any)[p.node.property.name];
        p.replaceWith(typeof v === 'number' ? t.valueToNode(v) : t.stringLiteral(v));
      }
    },
    Identifier(p: NodePath) {
      // Don't rewrite ids that aren't value references
      if (p.parent && t.isMemberExpression(p.parent) && p.parent.object !== p.node) return;
      if (p.parent && t.isVariableDeclarator(p.parent) && p.parent.id === p.node) return;
      if (p.parent && t.isFunctionDeclaration(p.parent) && p.parent.id === p.node) return;
      if (p.parent && t.isFunction(p.parent) && (p.parent as any).params?.includes(p.node)) return;
      const v = env[p.node.name];
      if (typeof v === 'number') p.replaceWith(t.valueToNode(v));
      else if (typeof v === 'string') p.replaceWith(t.stringLiteral(v));
    },
  });
}
