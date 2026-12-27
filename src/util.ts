/**
 * Shared helpers used across analyzers and reporters.
 */
import _traverse from '@babel/traverse';
import _generate from '@babel/generator';
import * as t from '@babel/types';
import type { File } from '@babel/types';

// @babel/traverse and @babel/generator are ESM, and require(esm) returns the
// module namespace, so the real function is on `.default`. Normalise both so
// every module imports the callable form from here instead of repeating the
// interop dance.
export const traverse = (typeof _traverse === 'function'
  ? _traverse
  : (_traverse as any).default) as typeof _traverse;

export const generate = (typeof _generate === 'function'
  ? _generate
  : (_generate as any).default) as typeof _generate;

/** Shannon entropy (bits/symbol) of a string. High → likely encoded/encrypted. */
export function shannonEntropy(s: string): number {
  if (s.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const c of s) freq.set(c, (freq.get(c) ?? 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export function truncate(s: string, n: number): string {
  return s.length <= n ? s : s.slice(0, n - 1) + '…';
}

// C0 controls (incl. ESC 0x1b, BEL 0x07), DEL, and C1 controls (incl. the
// 8-bit CSI 0x9b). Escaping these to a visible form also neutralises ANSI
// CSI/OSC sequences, since every such sequence needs one of these bytes as its
// introducer.
const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f]/g;

/**
 * Make sample-derived text safe to print to a terminal. A hostile sample can
 * embed raw ANSI escape and BEL sequences in IOC values, finding messages, or
 * reconstructed strings; printed verbatim they can rewrite the analyst's screen
 * or ring the bell. Each control byte becomes a visible `\xHH` so the analyst
 * still sees that it was there. Apply only to sample-derived text, never to
 * reaper's own static labels.
 */
export function sanitizeTerminal(s: string): string {
  return s.replace(CONTROL_CHARS, c =>
    '\\x' + c.charCodeAt(0).toString(16).padStart(2, '0'));
}

/** `line:column`, or `line:column-endLine` when an end line is given. */
export function locLabel(line: number, column: number, endLine?: number): string {
  return endLine && endLine !== line ? `${line}:${column}-${endLine}` : `${line}:${column}`;
}

/** IOC types that represent network/contact data worth defanging in reports. */
export const DEFANGABLE_IOC_TYPES = new Set<string>([
  'url', 'domain', 'ipv4', 'ipv6', 'email', 'discord-webhook',
]);

/**
 * Free-text IOC types whose value is not itself a single indicator but can
 * embed a live URL or IP (a command line, a path, a registry value). The whole
 * value must not be blanket-defanged or the non-network parts get corrupted, so
 * only the network substrings inside it are rewritten.
 */
export const FREETEXT_DEFANG_IOC_TYPES = new Set<string>([
  'suspicious-command', 'windows-path', 'registry-key',
]);

/** Render an indicator value, defanging it when enabled and the type warrants. */
export function renderIocValue(type: string, value: string, enable: boolean): string {
  if (!enable) return value;
  if (DEFANGABLE_IOC_TYPES.has(type)) return defang(value);
  if (FREETEXT_DEFANG_IOC_TYPES.has(type)) return defangText(value);
  return value;
}

/**
 * Collect the names referenced from TypeScript type positions: type
 * annotations, generic arguments, `typeof` queries, and class/interface
 * heritage clauses. @babel/traverse 8 does not create value references for
 * identifiers that appear only inside a type annotation, so a binding used
 * only as a type looks unreferenced. The unused-import and unused-variable
 * analyzers consult this set before reporting a binding as dead.
 */
export function collectTypeReferencedNames(ast: File): Set<string> {
  const names = new Set<string>();

  const addEntity = (entity: t.Node | null | undefined): void => {
    let node: any = entity;
    while (node && node.type === 'TSQualifiedName') node = node.left;
    if (node && node.type === 'Identifier') names.add(node.name);
  };

  traverse(ast, {
    TSTypeReference(path) {
      addEntity(path.node.typeName);
    },
    TSTypeQuery(path) {
      addEntity(path.node.exprName as unknown as t.Node);
    },
  });

  return names;
}

export type NamedFnKind = 'declaration' | 'expression' | 'arrow';

export interface NamedFn {
  name:   string;
  kind:   NamedFnKind;
  /** The function node itself (declaration, expression, or arrow). */
  fnNode: t.Function;
  /** NodePath of the FunctionDeclaration (declarations) or VariableDeclarator (expr/arrow). */
  path:   any /* NodePath */;
}

/**
 * Visit every *named* function in an AST: `function foo(){}` and
 * `var foo = function(){} / () => {}`. Centralises the shape-detection both the
 * function inventory and the call-graph builder used to duplicate; each caller
 * does its own per-function work from the yielded `{name, kind, fnNode, path}`.
 */
export function forEachNamedFunction(ast: File, cb: (fn: NamedFn) => void): void {
  traverse(ast, {
    FunctionDeclaration(path) {
      if (!path.node.id) return;
      cb({ name: path.node.id.name, kind: 'declaration', fnNode: path.node, path });
    },
    VariableDeclarator(path) {
      if (!t.isIdentifier(path.node.id)) return;
      const init = path.node.init;
      if (!init || (!t.isFunctionExpression(init) && !t.isArrowFunctionExpression(init))) return;
      cb({
        name:   path.node.id.name,
        kind:   t.isArrowFunctionExpression(init) ? 'arrow' : 'expression',
        fnNode: init,
        path,
      });
    },
  });
}

/**
 * Defang a network indicator for safe inclusion in reports/tickets:
 * `http://evil.com/x` → `hxxp[://]evil[.]com/x`, `1.2.3.4` → `1[.]2[.]3[.]4`,
 * `a@b.com` → `a[@]b[.]com`. Idempotent-ish for already-defanged input.
 */
export function defang(s: string): string {
  return s
    .replace(/\bhttps?:\/\//gi, m => m.replace(/^http/i, 'hxxp').replace('://', '[://]'))
    .replace(/@/g, '[@]')
    .replace(/\./g, '[.]');
}

const URL_SUBSTR_RE  = /\bhttps?:\/\/[^\s"'<>`)]+/gi;
const IPV4_SUBSTR_RE = /\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}\b/g;

/**
 * Defang only the network substrings (http(s) URLs and IPv4 addresses) embedded
 * in a free-text indicator, leaving the rest intact:
 * `curl http://evil.com/p` → `curl hxxp[://]evil[.]com/p`. URLs are rewritten
 * first so an address inside a URL isn't defanged twice.
 */
export function defangText(s: string): string {
  return s
    .replace(URL_SUBSTR_RE, defang)
    .replace(IPV4_SUBSTR_RE, m => m.replace(/\./g, '[.]'));
}
