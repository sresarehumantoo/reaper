/**
 * Static call graph builder.
 *
 * For each named function in the AST, records the set of identifiers
 * it references (calls or reads).  This is intentionally over-approximate:
 * we include all identifier references, not just confirmed call targets,
 * so that we don't accidentally mark a function dead because it was passed
 * as a callback rather than called directly.
 */
import { forEachNamedFunction, traverse } from '../util';
import * as t from '@babel/types';
import type { File } from '@babel/types';
import type { NodePath } from '@babel/traverse';

// fn name → set of names it references
export type CallGraph = Map<string, Set<string>>;

// fn name → { line, endLine, chars }
export interface FnMeta {
  line: number;
  endLine: number;
  chars: number;
}

export interface CallGraphResult {
  graph: CallGraph;
  meta:  Map<string, FnMeta>;
  /**
   * Names referenced from top-level executed code (module scope and the bodies
   * of immediately-invoked function expressions). These are the natural BFS
   * roots: whatever runs at load, and whatever it reaches, is alive.
   */
  moduleRefs: Set<string>;
}

/** Collect all identifier names referenced inside a path's subtree */
function collectRefs(path: NodePath<any>, selfName: string): Set<string> {
  const refs = new Set<string>();

  path.traverse({
    Identifier(inner: NodePath<t.Identifier>) {
      const name = inner.node.name;
      if (name !== selfName) refs.add(name);
    },
    StringLiteral(inner: NodePath<t.StringLiteral>) {
      // bracket notation: obj['methodName']() — treat the string as a potential ref
      if (
        t.isMemberExpression(inner.parentPath?.node) &&
        (inner.parentPath?.node as t.MemberExpression).computed
      ) {
        refs.add(inner.node.value);
      }
    },
  });

  return refs;
}

/** A function expression that is the callee of its own enclosing call: `(function(){})()`. */
function isImmediatelyInvoked(path: NodePath<t.Function>): boolean {
  const parent = path.parentPath;
  return !!parent && parent.isCallExpression() && parent.node.callee === path.node;
}

/**
 * Names referenced by code that actually runs when the file is loaded. Walks
 * top-level statements and descends into IIFE bodies (which also execute at
 * load), but stops at ordinary function/method bodies, which only run when
 * called. Binding identifiers (declaration names, params) are skipped; only
 * references count.
 */
function collectModuleRefs(ast: File): Set<string> {
  const refs = new Set<string>();

  traverse(ast, {
    Function(path) {
      if (!isImmediatelyInvoked(path)) path.skip();
    },
    ReferencedIdentifier(path) {
      const node = path.node as t.Identifier | t.JSXIdentifier;
      refs.add(node.name);
    },
    MemberExpression(path) {
      const prop = path.node.property;
      if (!path.node.computed && t.isIdentifier(prop)) refs.add(prop.name);
      else if (path.node.computed && t.isStringLiteral(prop)) refs.add(prop.value);
    },
  });

  return refs;
}

export function buildCallGraph(ast: File): CallGraphResult {
  const graph: CallGraph = new Map();
  const meta:  Map<string, FnMeta> = new Map();

  // Merge refs across every definition of a name rather than keeping only the
  // first: two scopes may each define `t`, and dropping the later ones would
  // lose the callees they reach.
  const addNode = (name: string, refs: Set<string>, info: FnMeta): void => {
    const existing = graph.get(name);
    if (existing) {
      for (const r of refs) existing.add(r);
    } else {
      graph.set(name, refs);
      meta.set(name, info);
    }
  };

  forEachNamedFunction(ast, ({ name, kind, fnNode, path }) => {
    // For a declaration, traverse the FunctionDeclaration path itself; for a
    // declarator, traverse the init (the function body) rather than the
    // declarator, so the variable's own name isn't captured as a self-ref.
    const refsPath = (kind === 'declaration' ? path : path.get('init')) as NodePath<any>;
    addNode(name, collectRefs(refsPath, name), {
      line:    path.node.loc?.start.line ?? 0,
      endLine: path.node.loc?.end.line   ?? 0,
      chars:   (fnNode.end ?? 0) - (fnNode.start ?? 0),
    });
  });

  // Classes carry call edges too: a reachable class reaches whatever its method
  // bodies and field initializers call. Key the class by name so that
  // `new Service()` in a reachable function keeps `Service`'s callees alive.
  const addClass = (name: string | undefined, path: NodePath<any>): void => {
    if (!name) return;
    const node = path.node as t.Class;
    addNode(name, collectRefs(path, name), {
      line:    node.loc?.start.line ?? 0,
      endLine: node.loc?.end.line   ?? 0,
      chars:   (node.end ?? 0) - (node.start ?? 0),
    });
  };

  traverse(ast, {
    ClassDeclaration(path) {
      addClass(path.node.id?.name, path);
    },
    ClassExpression(path) {
      let name = path.node.id?.name;
      const parent = path.parentPath;
      if (!name && parent?.isVariableDeclarator() && t.isIdentifier(parent.node.id)) {
        name = parent.node.id.name;
      }
      addClass(name, path);
    },
  });

  return { graph, meta, moduleRefs: collectModuleRefs(ast) };
}
