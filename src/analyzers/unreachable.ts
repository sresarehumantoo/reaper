import { traverse } from '../util';
import * as t from '@babel/types';
import type { File } from '@babel/types';
import type { Finding } from '../types';

const TERMINATING = [
  'ReturnStatement',
  'ThrowStatement',
  'BreakStatement',
  'ContinueStatement',
] as const;

type TerminatingType = (typeof TERMINATING)[number];

function isTerminating(node: t.Node): node is t.Statement {
  return TERMINATING.includes(node.type as TerminatingType);
}

export function analyzeUnreachable(ast: File, filePath: string): Finding[] {
  const findings: Finding[] = [];

  // Scan a statement list for code following an unconditional terminator.
  // Used for both block bodies and switch-case consequents (a Statement[],
  // not a BlockStatement — so it needs its own visitor).
  function scan(body: t.Statement[]): void {
    let termIdx = -1;
    for (let i = 0; i < body.length - 1; i++) {
      if (isTerminating(body[i])) { termIdx = i; break; }
    }
    if (termIdx === -1) return;

    const termType = body[termIdx].type.replace('Statement', '').toLowerCase();

    // Flush a contiguous run of genuinely-unreachable statements as one finding.
    let runStart: t.Statement | null = null;
    let runEnd: t.Statement | null = null;
    const flush = (): void => {
      if (!runStart || !runEnd) return;
      findings.push({
        type: 'unreachable',
        file: filePath,
        line: runStart.loc?.start.line ?? 0,
        column: runStart.loc?.start.column ?? 0,
        endLine: runEnd.loc?.end.line,
        message: `Unreachable code after ${termType} statement`,
        confidence: 'high',
      });
      runStart = runEnd = null;
    };

    for (let j = termIdx + 1; j < body.length; j++) {
      const stmt = body[j];

      // Hoisted function declarations are reachable regardless of position.
      if (t.isFunctionDeclaration(stmt)) { flush(); continue; }

      // `var` bindings hoist, so the declaration itself is reachable; only an
      // initializer that follows the terminator is dead. Flag that at low
      // confidence and never the declaration.
      if (t.isVariableDeclaration(stmt) && stmt.kind === 'var') {
        flush();
        const withInit = stmt.declarations.find(d => d.init);
        if (withInit) {
          const at = withInit.init ?? stmt;
          findings.push({
            type: 'unreachable',
            file: filePath,
            line: at.loc?.start.line ?? 0,
            column: at.loc?.start.column ?? 0,
            endLine: at.loc?.end.line,
            message: `Unreachable initializer after ${termType} statement (var binding is hoisted)`,
            confidence: 'low',
          });
        }
        continue;
      }

      if (!runStart) runStart = stmt;
      runEnd = stmt;
    }
    flush();
  }

  traverse(ast, {
    BlockStatement(path) {
      scan(path.node.body);
    },
    SwitchCase(path) {
      // Skip the last statement being a nested block etc. — the flat scan on
      // the consequent list is enough to catch `case x: return; foo();`.
      scan(path.node.consequent);
    },
  });

  return findings;
}
