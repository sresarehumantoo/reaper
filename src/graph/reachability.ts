/**
 * Reachability analysis over a call graph.
 *
 * Given a set of entry-point function names and a call graph, performs BFS
 * to determine which functions are reachable.  Everything not reachable is
 * considered dead from the entry-point perspective.
 */
import type { CallGraph, FnMeta } from './callgraph';

export interface ReachabilityResult {
  reachable:    Set<string>;
  dead:         Set<string>;
  /** Entry points that were not found in the call graph (likely external) */
  missingRoots: Set<string>;
}

export function computeReachability(
  graph:        CallGraph,
  entryPoints:  string[],
): ReachabilityResult {
  const reachable    = new Set<string>();
  const missingRoots = new Set<string>();
  const queue: string[] = [];

  for (const ep of entryPoints) {
    if (graph.has(ep)) {
      queue.push(ep);
    } else {
      missingRoots.add(ep);
      // Still treat it as reachable — it's external, not dead
      reachable.add(ep);
    }
  }

  while (queue.length > 0) {
    const fn = queue.shift()!;
    if (reachable.has(fn)) continue;
    reachable.add(fn);

    const calls = graph.get(fn) ?? new Set<string>();
    for (const callee of calls) {
      if (!reachable.has(callee)) {
        queue.push(callee);
      }
    }
  }

  const dead = new Set<string>();
  for (const fn of graph.keys()) {
    if (!reachable.has(fn)) dead.add(fn);
  }

  return { reachable, dead, missingRoots };
}

/**
 * Auto-detect entry points: the functions referenced by top-level executed
 * code (module scope and IIFE bodies). These are the real roots — whatever
 * runs at load. A function that is defined but never referenced from executed
 * code is NOT a root; it is dead (see `findUncalledFns`).
 */
export function detectEntryPoints(graph: CallGraph, moduleRefs: Set<string>): string[] {
  const roots: string[] = [];
  for (const name of moduleRefs) {
    if (graph.has(name)) roots.push(name);
  }
  return roots;
}

/**
 * Functions that are defined but never referenced: not called by any function
 * body and not referenced from top-level executed code. These are the natural
 * dead-code candidates — the opposite of entry points.
 */
export function findUncalledFns(graph: CallGraph, moduleRefs: Set<string>): string[] {
  const referenced = new Set<string>(moduleRefs);
  for (const refs of graph.values()) {
    for (const r of refs) referenced.add(r);
  }

  const uncalled: string[] = [];
  for (const fn of graph.keys()) {
    if (!referenced.has(fn)) uncalled.push(fn);
  }
  return uncalled;
}
