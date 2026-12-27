/**
 * Unified one-shot triage.
 *
 * Runs the whole static pipeline over a single (already HTML-expanded) source:
 *   string-array rewrite → constant-fold → obfuscation/encoded findings →
 *   IOC extraction, then scores a coarse verdict.
 *
 * The deobfuscated form is what gets scanned for findings and IOCs, so
 * indicators hidden behind a decoder or an atob() are surfaced. Optionally
 * writes the recovered .deobf.js artifact when an output dir is supplied.
 */

import crypto from 'crypto';
import * as t from '@babel/types';
import type { File } from '@babel/types';
import { parseCode } from './parser';
import { traverse, shannonEntropy } from './util';
import { detectAndRewriteStringArray } from './analyzers/stringarray';
import { foldConstants } from './analyzers/constfold';
import { analyzeObfuscation } from './analyzers/obfuscation';
import { analyzeEncoded } from './analyzers/encoded';
import { detectPacker } from './analyzers/packer';
import { extractIocs, extractIocsFromText } from './analyzers/iocs';
import type { Finding } from './types';
import type { Ioc } from './analyzers/iocs';

// 'unknown': analysis failed and nothing scored high enough to convict, so the
// input must not be reported as clean.
export type Verdict = 'clean' | 'unknown' | 'suspicious' | 'malicious';

export interface TriageReport {
  file:        string;     // user-facing source name
  sha256:      string;     // hash of the analysed (expanded) source bytes
  bytes:       number;
  deobfuscated: boolean;   // true if string-array rewrite and/or folding changed the source
  stringArray: { detected: boolean; substitutions: number; attempted: number; wrappers: number; aliases: number } | null;
  folds:       number;
  findings:    Finding[];
  iocs:        Ioc[];
  score:       number;
  verdict:     Verdict;
  reasons:     string[];
  error?:      string;
}

// Indicator types that are inherently high-signal for "this is malicious".
// 'suspicious-command' is scored separately (below) with a lower weight, since
// it is now context-gated in iocs.ts but still less conclusive than a leaked
// secret or an exfil webhook.
const HIGH_SIGNAL_IOCS = new Set<Ioc['type']>([
  'discord-webhook', 'telegram-bot-token', 'aws-key', 'private-key',
]);
const NETWORK_IOCS = new Set<Ioc['type']>(['url', 'domain', 'ipv4', 'ipv6']);

function emptyReport(code: string, displayName: string): TriageReport {
  return {
    file: displayName, sha256: crypto.createHash('sha256').update(code).digest('hex'),
    bytes: Buffer.byteLength(code), deobfuscated: false, stringArray: null, folds: 0,
    findings: [], iocs: [], score: 0, verdict: 'clean', reasons: [],
  };
}

/**
 * Unit for the remote scripts/frames an HTML page pulls in. Listed for the
 * analyst but not scored: nearly every benign page loads CDN scripts, and
 * nothing behind the URL was analyzed.
 */
export function triageReferences(html: string, displayName: string, iocs: Ioc[]): TriageReport {
  const report = emptyReport(html, displayName);
  report.iocs = iocs;
  report.reasons = ['external references, not fetched or scored'];
  return report;
}

export function triageSource(code: string, filePath: string, displayName: string, fold = true): TriageReport {
  const report = emptyReport(code, displayName);
  const errors: string[] = [];

  // ── 1. Deobfuscate: string-array rewrite then constant-fold ──────────────
  // `raw` is the source before constant-folding; `folded` is after. Folding is
  // a recovery aid, not a detector: it collapses atob()/fromCharCode()/bracket
  // sinks into plain literals, which erases the very constructs the analyzers
  // match on. So we keep both forms and scan each (see step 2).
  let raw = code;
  const sa = detectAndRewriteStringArray(code, filePath);
  if (sa.detected && sa.rewritten) {
    raw = sa.rewritten;
    report.stringArray = {
      detected: true, substitutions: sa.substitutions, attempted: sa.attempted,
      wrappers: sa.wrappers.length, aliases: sa.aliases.length,
    };
  }
  if (sa.error) errors.push(`string-array decode: ${sa.error}`);

  let folded = raw;
  if (fold) {
    const f = foldConstants(raw, filePath);
    folded = f.code;
    report.folds = f.changes;
    if (f.error) errors.push(`constant-fold: ${f.error}`);
  }
  report.deobfuscated = (sa.detected && !!sa.rewritten) || report.folds > 0;

  // ── 2. Findings, IOCs and signals over BOTH the raw and folded forms ─────
  const rawAst    = tryParse(raw, filePath);
  const foldedAst = folded === raw ? rawAst : tryParse(folded, filePath);

  const findings: Finding[] = [];
  if (rawAst) findings.push(...analyzeObfuscation(rawAst, displayName), ...analyzeEncoded(rawAst, displayName));
  if (foldedAst && foldedAst !== rawAst) {
    findings.push(...analyzeObfuscation(foldedAst, displayName), ...analyzeEncoded(foldedAst, displayName));
  }
  report.findings = dedupeFindings(findings).sort((a, b) => a.line - b.line);

  // IOCs come from the folded form when available: a decoded atob() exposes the
  // URL/key hidden behind it. Fall back to the raw AST, then a raw-text scan.
  if (foldedAst)   report.iocs = extractIocs(foldedAst);
  else if (rawAst) report.iocs = extractIocs(rawAst);
  else             report.iocs = extractIocsFromText(folded);

  if (!rawAst && !foldedAst) errors.push('parse failed; IOCs from raw-text scan, no findings');
  else if (!foldedAst)       errors.push('parse of deobfuscated form failed; used raw form');

  const packed  = (!!rawAst && detectPacker(rawAst).length > 0) ||
                  (!!foldedAst && foldedAst !== rawAst && detectPacker(foldedAst).length > 0);
  const signals = mergeSignals(collectSignals(rawAst), collectSignals(foldedAst));

  if (errors.length) report.error = errors.join('; ');

  // ── 3. Score a coarse verdict ────────────────────────────────────────────
  scoreVerdict(report, signals, packed, errors.length > 0);
  return report;
}

function tryParse(code: string, filePath: string): File | null {
  try { return parseCode(code, filePath); } catch { return null; }
}

function dedupeFindings(findings: Finding[]): Finding[] {
  // Raw and folded forms have different line/column numbers for the same
  // construct, so dedupe on (type, message), keeping the first (raw) sighting.
  const seen = new Set<string>();
  return findings.filter(f => {
    const key = `${f.type}|${f.message}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export function verdictRank(v: Verdict): number {
  return v === 'malicious' ? 3 : v === 'suspicious' ? 2 : v === 'unknown' ? 1 : 0;
}

// Static evidence gathered from an AST, independent of the Finding list (whose
// positions differ between the raw and folded forms). These flags drive the
// correlated scoring in scoreVerdict.
interface Signals {
  exec:       number;   // code-execution sinks: eval, Function, string timer, window['eval']
  decode:     boolean;  // a real decode/transform construct (not merely a long string)
  entropyObf: number;   // long high-entropy string literal(s) — weak, minified bundles trip it
}

// Computed-member access to these is an indirect route to code execution.
const EXEC_BRACKET = new Set(['eval', 'Function', 'constructor', 'execScript']);
// Decode/transform calls. A decode is evidence only as an actual construct — a
// long string literal on its own is NOT decode evidence (it made d3/vue convict).
const DECODE_CALLS = new Set(['atob', 'unescape', 'decodeURI', 'decodeURIComponent']);

function memberPropName(m: t.MemberExpression): string | null {
  if (!m.computed && t.isIdentifier(m.property)) return m.property.name;
  if (m.computed && t.isStringLiteral(m.property)) return m.property.value;
  return null;
}

function collectSignals(ast: File | null): Signals {
  const sig: Signals = { exec: 0, decode: false, entropyObf: 0 };
  if (!ast) return sig;
  traverse(ast, {
    CallExpression(path) {
      const { callee, arguments: args } = path.node;
      if (t.isIdentifier(callee)) {
        if (callee.name === 'eval' || callee.name === 'Function') sig.exec++;
        else if ((callee.name === 'setTimeout' || callee.name === 'setInterval') &&
                 args.length > 0 && t.isStringLiteral(args[0])) sig.exec++;
        else if (DECODE_CALLS.has(callee.name)) sig.decode = true;
      } else if (t.isMemberExpression(callee)) {
        const prop = memberPropName(callee);
        if (prop === 'fromCharCode' && args.length > 3) sig.decode = true;
        else if (prop === 'decode') sig.decode = true;   // TextDecoder().decode(bytes)
      }
    },
    NewExpression(path) {
      if (t.isIdentifier(path.node.callee, { name: 'Function' })) sig.exec++;
    },
    MemberExpression(path) {
      const prop = path.node.property;
      if (path.node.computed && t.isStringLiteral(prop) && EXEC_BRACKET.has(prop.value)) sig.exec++;
    },
    StringLiteral(path) {
      const v = path.node.value;
      if (v.length > 500 && shannonEntropy(v) > 5.5) sig.entropyObf++;
    },
  });
  return sig;
}

// Merge raw/folded signals with max (not sum): folding erases some constructs
// (atob folds to a literal) while preserving others, so taking the larger count
// keeps raw evidence without double-counting the same sink seen in both forms.
function mergeSignals(a: Signals, b: Signals): Signals {
  return {
    exec:       Math.max(a.exec, b.exec),
    decode:     a.decode || b.decode,
    entropyObf: Math.max(a.entropyObf, b.entropyObf),
  };
}

function scoreVerdict(r: TriageReport, sig: Signals, packed: boolean, degraded: boolean): void {
  let score = 0;
  const reasons: string[] = [];

  if (r.stringArray?.detected) {
    score += 2;
    reasons.push(`string-array obfuscation (${r.stringArray.substitutions} substitutions)`);
  }

  const hasXor = r.findings.some(f => f.message.startsWith('XOR decoder'));
  const hasAA  = r.findings.some(f => f.message.includes('AAEncode'));

  const execCount = sig.exec + (hasAA ? 1 : 0);
  if (execCount) { score += Math.min(3, execCount); reasons.push(`${execCount} dynamic-execution sink(s)`); }

  if (packed) { score += 3; reasons.push('p,a,c,k,e,d packer payload'); }

  const viaB64 = r.iocs.filter(i => (i.context ?? '').includes('base64')).length;

  // The signal that separates a real loader from code that merely mentions a
  // URL: a decode result flowing into code execution.
  const decodePresent = sig.decode || hasXor || hasAA || viaB64 > 0;
  const execPresent   = execCount > 0;
  if (decodePresent && execPresent) {
    score += 3;
    reasons.push('decode result flows into code execution (loader pattern)');
  }

  if (sig.entropyObf) { score += 1; reasons.push('high-entropy string literal(s) (possible packed payload)'); }

  const cmdIocs = r.iocs.filter(i => i.type === 'suspicious-command');
  if (cmdIocs.length) { score += 3 * cmdIocs.length; reasons.push(`${cmdIocs.length} suspicious-command line(s)`); }

  const highIocs = r.iocs.filter(i => HIGH_SIGNAL_IOCS.has(i.type));
  for (const i of highIocs) { score += 4; reasons.push(`${i.type}`); }

  if (viaB64) { score += 2; reasons.push(`${viaB64} indicator(s) recovered from base64`); }

  // Network IOCs count toward the verdict only alongside another signal: a file
  // whose only indicators are URLs/domains must not reach suspicious on that
  // basis (it flagged 14 benign libraries that merely contained links).
  const otherSignal = execPresent || decodePresent || packed || sig.entropyObf > 0 ||
    !!r.stringArray?.detected || highIocs.length > 0 || cmdIocs.length > 0;
  const netCount = r.iocs.filter(i => NETWORK_IOCS.has(i.type)).length;
  if (netCount && otherSignal) { score += Math.min(2, netCount); reasons.push(`${netCount} network indicator(s)`); }
  else if (netCount) reasons.push(`${netCount} network indicator(s) (unscored: no corroborating signal)`);

  if (degraded) reasons.push('analysis degraded (decode/fold step failed); verdict floored at unknown');

  r.score = score;
  let verdict: Verdict = score >= 6 ? 'malicious' : score >= 2 ? 'suspicious' : 'clean';
  // A failed decode/fold or a missing worker must not read as "safe": floor a
  // would-be-clean verdict at unknown so nothing passes silently.
  if (verdict === 'clean' && degraded) verdict = 'unknown';
  r.verdict = verdict;
  r.reasons = [...new Set(reasons)];
}
