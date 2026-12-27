import { traverse, collectTypeReferencedNames } from '../util';
import type { File } from '@babel/types';
import type { Confidence, Finding } from '../types';

// Kinds that indicate a binding came from an import — handled by imports analyzer
const IMPORT_KINDS = new Set(['module']);

export function analyzeUnusedReferences(ast: File, filePath: string): Finding[] {
  const findings: Finding[] = [];
  // Dedupe by binding identity, not by line+name: two distinct bindings can
  // share a line (e.g. `f(x)` and `g(x)`), and keying on the line collapsed
  // them into a single finding.
  const reported = new Set<string>();
  // Names used only in TS type positions have no value reference under
  // @babel/traverse 8; without this a type-only binding looks dead.
  const typeUsed = collectTypeReferencedNames(ast);

  traverse(ast, {
    Scope(path) {
      for (const [name, binding] of Object.entries(path.scope.bindings)) {
        // Skip intentionally-unused convention
        if (name.startsWith('_')) continue;
        // Skip imports (separate analyzer handles them)
        if (IMPORT_KINDS.has(binding.kind)) continue;
        if (
          binding.path.isImportSpecifier() ||
          binding.path.isImportDefaultSpecifier() ||
          binding.path.isImportNamespaceSpecifier()
        ) continue;
        // The internal name of a named function expression (`x = function f(){}`)
        // is only in scope inside its own body — it is not dead code.
        if (binding.path.isFunctionExpression() || binding.path.isClassExpression()) continue;
        // Used only as a type (interface field, generic, annotation, heritage)
        if (typeUsed.has(name)) continue;

        // Skip already-reported (parent scopes can re-expose the same binding)
        const id = binding.identifier;
        const key = `${filePath}:${id.start ?? id.loc?.start.line}:${id.end ?? id.loc?.start.column}:${name}`;
        if (reported.has(key)) continue;
        if (binding.referenced) continue;

        reported.add(key);

        const isFunction = binding.path.isFunctionDeclaration();

        // Unused parameters and catch bindings dominate real-world output and
        // are rarely actionable dead code: report them at low confidence so
        // SARIF marks them `note`, not `error`.
        const isCatch = binding.path.isCatchClause();
        const confidence: Confidence =
          !isFunction && (binding.kind === 'param' || isCatch) ? 'low' : 'high';

        findings.push({
          type: isFunction ? 'unused-function' : 'unused-variable',
          file: filePath,
          line: id.loc?.start.line ?? 0,
          column: id.loc?.start.column ?? 0,
          message: isFunction
            ? `Unused function: '${name}'`
            : `Unused variable: '${name}'`,
          confidence,
        });
      }
    },
  });

  return findings;
}
