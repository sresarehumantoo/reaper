#!/usr/bin/env node
import { Command } from 'commander';
import glob from 'fast-glob';
import path from 'path';
import fs from 'fs';
import os from 'os';
import { analyzeFile } from './analyzers';
import { printFindings } from './reporter/console';
import { formatJson } from './reporter/json';
import { analyzeFileInventory, printAnalysis } from './reporter/analysis';
import { analyzeReachability } from './analyzers/reachability';
import { printReachability } from './reporter/reachability';
import { scanHtml, isHtmlPath, type HtmlReference } from './parser/html';
import { detectAndRewriteStringArray } from './analyzers/stringarray';
import { foldConstants } from './analyzers/constfold';
import { triageSource, triageReferences, verdictRank } from './triage';
import { printTriage, formatTriageJson } from './reporter/triage';
import { extractIocs, extractIocsFromText, extractIocsFromReferences } from './analyzers/iocs';
import { printIocs, formatIocsJson } from './reporter/iocs';
import { formatSarif } from './reporter/sarif';
import { parseCode, readSourceCapped } from './parser';
import type { Finding, ReaperResult, AnalyzerOptions } from './types';
import type { IocReport } from './reporter/iocs';

// Resolve version from package.json at runtime (works for both tsx-from-src and
// compiled dist/cli.js — package.json sits one dir above either location).
function packageVersion(): string {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf-8'));
    return pkg.version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
}

// Expand .html inputs into virtual JS sub-files on disk so every analyzer
// can treat them as normal inputs. Non-html paths pass through unchanged.
// Returns a parallel map of expanded-path → origin so callers (e.g. --rewrite)
// can name outputs after the original .html, not the temp file.
export interface ExpandedFile {
  path:        string;             // path the analyzer reads from
  originPath:  string;             // user-facing source (.html for extracted scripts, same as path for plain JS)
  originTag:   string | null;      // e.g. "data-uri-0", "script-3", or null for plain JS
  lineOffset:  number;             // add to a finding's line to map it back to the origin HTML line
}

interface PageReferences {
  originPath: string;
  references: HtmlReference[];
}

export interface ExpandFailure { path: string; message: string }

function expandHtmlInputs(files: string[]): {
  all: ExpandedFile[]; pages: PageReferences[]; tempDir: string | null; failures: ExpandFailure[];
} {
  const hasHtml = files.some(isHtmlPath);
  if (!hasHtml) return {
    all: files.map(p => ({ path: p, originPath: p, originTag: null, lineOffset: 0 })),
    pages: [],
    tempDir: null,
    failures: [],
  };

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'reaper-'));
  const all: ExpandedFile[] = [];
  const pages: PageReferences[] = [];
  const failures: ExpandFailure[] = [];
  // Each HTML page gets its own temp subdirectory, keyed by input index, so two
  // inputs with the same basename (a/index.html, b/index.html) can't clobber
  // each other's extracted scripts.
  for (let fi = 0; fi < files.length; fi++) {
    const f = files[fi];
    if (!isHtmlPath(f)) {
      all.push({ path: f, originPath: f, originTag: null, lineOffset: 0 });
      continue;
    }
    // One oversized/throwing page must not abort the whole batch (and leak the
    // temp dir before the cleanup hook is registered).
    try {
      const { scripts, references } = scanHtml(f);
      if (references.length) pages.push({ originPath: f, references });
      if (scripts.length) {
        const sub = path.join(tempDir, `page-${fi}`);
        fs.mkdirSync(sub, { recursive: true });
        for (const s of scripts) {
          const tag     = s.virtualPath.split('#').pop()!.replace(/\.js$/, '');
          const outPath = path.join(sub, `${path.basename(f, path.extname(f))}.${tag}.js`);
          fs.writeFileSync(outPath, s.source, 'utf-8');
          all.push({ path: outPath, originPath: f, originTag: tag, lineOffset: Math.max(0, s.line - 1) });
        }
      }
    } catch (err: any) {
      failures.push({ path: f, message: err.message });
    }
  }
  return { all, pages, tempDir, failures };
}

function displayPath(cwd: string, ef: ExpandedFile): string {
  if (ef.originTag) return `${path.relative(cwd, ef.originPath)}#${ef.originTag}`;
  return path.relative(cwd, ef.path);
}

const program = new Command();

// ── Default scan command ──────────────────────────────────────────────────────
program
  .name('reaper')
  .description('Dead code & obfuscation analyzer for JavaScript and TypeScript')
  .version(packageVersion())
  .argument('<pattern>', 'Glob pattern of files to analyze (e.g. "src/**/*.ts" or "malware.js")')
  .option('-f, --format <format>',    'Output format: console | json | sarif', 'console')
  .option('-o, --output <file>',      'Write output to file instead of stdout')
  .option('-a, --analyze',            'Show full function inventory + reduction report')
  .option('-r, --reachability',       'Cross-scope reachability analysis (eval-aware)')
  .option('-e, --entry <functions>',  'Comma-separated entry point(s) for reachability (e.g. sendCode,init)')
  .option('-w, --rewrite <dir>',      'Statically deobfuscate (HTML→b64→string-array→constant-fold) and write .deobf.js to <dir>')
  .option('--no-fold',                'Skip the constant-folding pass during --rewrite')
  .option('-t, --triage',             'One-shot triage: deobfuscate → findings → IOCs → verdict, in one report')
  .option('-i, --iocs',               'Extract indicators (URLs, domains, IPs, EVM addresses, base64 blobs) and emit a report')
  .option('--defang',                 'Defang network indicators in IOC output (hxxp[://], evil[.]com)')
  .option('--no-unused-imports',      'Skip unused import analysis')
  .option('--no-unused-vars',         'Skip unused variable/function analysis')
  .option('--no-unreachable',         'Skip unreachable code analysis')
  .option('--no-dead-branches',       'Skip dead branch detection')
  .option('--no-obfuscation',         'Skip obfuscation pattern detection')
  .option('--cwd <dir>',              'Working directory for resolving paths', process.cwd())
  .action(async (pattern: string, opts) => {
    const cwd: string = path.resolve(opts.cwd);

    const modes = ['rewrite', 'triage', 'iocs', 'reachability', 'analyze'].filter(m => opts[m]);
    if (modes.length > 1) program.error(`reaper: ${modes.map(m => `--${m}`).join(', ')} are separate modes; pick one`);
    if (!['console', 'json', 'sarif'].includes(opts.format)) {
      program.error(`reaper: unknown --format '${opts.format}' (expected console, json or sarif)`);
    }
    if (opts.format === 'sarif' && modes.length) program.error('reaper: --format sarif is only available for the default scan');
    if (opts.format !== 'console' && opts.rewrite) program.error('reaper: --rewrite writes files; --format does not apply');

    // An explicitly named existing file is used as-is: it is not a glob (so a
    // literal `payload (1).js` works), and the ignore list does not apply (so a
    // deliberately triaged `build/evil.js` or a path under node_modules is not
    // silently dropped).
    const explicit = path.resolve(cwd, pattern);
    let matched: string[];
    if (fs.existsSync(explicit) && fs.statSync(explicit).isFile()) {
      matched = [explicit];
    } else {
      matched = await glob(pattern, {
        cwd,
        absolute: true,
        ignore: ['**/node_modules/**', '**/dist/**', '**/build/**', '**/*.d.ts'],
      });
    }

    if (matched.length === 0) {
      console.error(`reaper: no files matched pattern '${pattern}'`);
      process.exit(1);
    }

    const { all: files, pages, tempDir, failures: expandFailures } = expandHtmlInputs(matched);
    if (tempDir) {
      // The temp dir holds decoded sample payloads. Every mode ends in
      // process.exit, so 'exit' is the one hook that always runs.
      process.on('exit', () => fs.rmSync(tempDir, { recursive: true, force: true }));
      for (const sig of ['SIGINT', 'SIGTERM'] as const) process.on(sig, () => process.exit(130));
    }
    for (const fail of expandFailures) {
      console.error(`  error — ${path.relative(cwd, fail.path)}: ${fail.message}`);
    }
    // A page that only loads remote scripts still has something to report.
    if (files.length === 0 && !(pages.length && (opts.iocs || opts.triage))) {
      console.error(`reaper: no JS/TS sources found (matched files contained no analysable scripts)`);
      process.exit(1);
    }

    // ── Rewrite mode (--rewrite <dir>) ───────────────────────────────────────
    if (opts.rewrite) {
      const outDir = path.resolve(opts.rewrite);
      fs.mkdirSync(outDir, { recursive: true });

      let detected = 0;
      let failed = expandFailures.length;
      // Output stems can collide once path separators are flattened (a2/f.js,
      // a2/f.ts and a2__f.js all map to "a2__f"); keep names unique per source.
      const usedStems = new Set<string>();
      const uniqueStem = (stem: string): string => {
        let candidate = stem;
        for (let n = 1; usedStems.has(candidate); n++) candidate = `${stem}-${n}`;
        usedStems.add(candidate);
        return candidate;
      };
      for (const ef of files) {
        let src: string;
        try {
          src = readSourceCapped(ef.path);
        } catch (err: any) {
          console.error(`  error — ${displayPath(cwd, ef)}: ${err.message}`);
          failed++;
          continue;
        }
        const info = detectAndRewriteStringArray(src, ef.path);

        // Output name: derived from origin so HTML-extracted scripts get a
        // sane name like `sample.data-uri-0.deobf.js`, not the temp-dir mangle.
        // If the input lives outside cwd (path.relative returns ../../…),
        // fall back to the basename — flatter and readable.
        const rel = path.relative(cwd, ef.originPath);
        const baseRel = rel.startsWith('..')
          ? path.basename(ef.originPath)
          : rel;
        const noExt = baseRel.replace(/\.[jt]sx?$|\.html?$/i, '');
        const safe  = noExt.replace(/[\\/]/g, '__');
        const stem  = uniqueStem(ef.originTag ? `${safe}.${ef.originTag}` : safe);

        // Start from the string-array rewrite when it fired, else the raw
        // source; then run the generic constant-folder over the result
        // (unless --no-fold) so atob/fromCharCode/concat/arithmetic collapse too.
        const base = (info.detected && info.rewritten) ? info.rewritten : src;
        let fold: { code: string; changes: number };
        try {
          fold = opts.fold !== false ? foldConstants(base, ef.path) : { code: base, changes: 0 };
        } catch (err: any) {
          // A base that doesn't re-parse (e.g. the source never parsed) can't be
          // folded; emit it verbatim and record the failure.
          fold = { code: base, changes: 0 };
          if (!info.error) console.error(`  error — ${displayPath(cwd, ef)}: ${err.message}`);
        }
        const finalCode = fold.code;
        const recovered = (info.detected && info.rewritten) || fold.changes > 0;
        if (info.error) failed++;

        if (recovered) {
          detected++;
          const out = path.join(outDir, `${stem}.deobf.js`);
          fs.writeFileSync(out, finalCode, 'utf-8');
          const bits: string[] = [];
          if (info.detected && info.rewritten) {
            bits.push(`${info.substitutions}/${info.attempted} substitutions`);
            bits.push(`${info.wrappers.length} wrapper${info.wrappers.length === 1 ? '' : 's'}`);
          }
          if (fold.changes > 0) bits.push(`${fold.changes} folded`);
          console.log(`${displayPath(cwd, ef)}  →  ${path.relative(cwd, out)}  (${bits.join(', ')})`);
        } else {
          const out = path.join(outDir, `${stem}.js`);
          fs.writeFileSync(out, finalCode, 'utf-8');
          const reason = info.error ? `(${info.error})` : '(no obfuscator.io string-array pattern, nothing to fold)';
          console.log(`${displayPath(cwd, ef)}  →  ${path.relative(cwd, out)}  ${reason}`);
        }
      }
      console.log(`\nRewrote ${detected}/${files.length} file(s) to ${path.relative(cwd, outDir)}/`);
      process.exit(failed > 0 ? 1 : 0);
    }

    // ── Triage mode (--triage) ───────────────────────────────────────────────
    if (opts.triage) {
      const reports = [];
      let failed = expandFailures.length;
      for (const ef of files) {
        try {
          const src = readSourceCapped(ef.path);
          reports.push(triageSource(src, ef.path, displayPath(cwd, ef), opts.fold !== false));
        } catch (err: any) {
          failed++;
          console.error(`  error — ${displayPath(cwd, ef)}: ${err.message}`);
        }
      }
      for (const p of pages) {
        try {
          const html = readSourceCapped(p.originPath);
          reports.push(triageReferences(html, `${path.relative(cwd, p.originPath)}#external-refs`,
            extractIocsFromReferences(p.references)));
        } catch (err: any) {
          failed++;
          console.error(`  error — ${path.relative(cwd, p.originPath)}: ${err.message}`);
        }
      }
      const triageOpts = { defang: !!opts.defang };
      if (opts.format === 'json') {
        const out = formatTriageJson(reports, triageOpts);
        if (opts.output) fs.writeFileSync(opts.output, out, 'utf-8');
        else console.log(out);
      } else {
        printTriage(reports, cwd, triageOpts);
        if (opts.output) fs.writeFileSync(opts.output, formatTriageJson(reports, triageOpts), 'utf-8');
      }
      // Exit codes: 0 clean, 2 malicious, 1 otherwise — suspicious, unknown
      // (analysis degraded, not safe), or a unit that failed to read. Only
      // clean+no-failures exits 0, so `unknown` never reads as a pass.
      const worst = Math.max(0, ...reports.map(r => verdictRank(r.verdict)));
      process.exit(worst === 3 ? 2 : worst > 0 || failed > 0 ? 1 : 0);
    }

    // ── IOC extraction mode (--iocs) ─────────────────────────────────────────
    if (opts.iocs) {
      const reports: IocReport[] = [];
      let failed = expandFailures.length;
      for (const ef of files) {
        const file = ef.originPath + (ef.originTag ? `#${ef.originTag}` : '');
        let src: string;
        try {
          src = readSourceCapped(ef.path);
        } catch (err: any) {
          failed++;
          console.error(`  error — ${displayPath(cwd, ef)}: ${err.message}`);
          continue;
        }
        try {
          reports.push({ file, iocs: extractIocs(parseCode(src, ef.path)) });
        } catch (err: any) {
          // A parse failure is still a failure for the exit code; the raw-text
          // scan is a best-effort fallback, not a clean result.
          failed++;
          reports.push({ file, iocs: extractIocsFromText(src), parseError: err.message });
        }
      }
      for (const p of pages) {
        reports.push({ file: `${p.originPath}#external-refs`, iocs: extractIocsFromReferences(p.references) });
      }
      const iocOpts = { defang: !!opts.defang };
      if (opts.format === 'json') {
        const out = formatIocsJson(reports, iocOpts);
        if (opts.output) fs.writeFileSync(opts.output, out, 'utf-8');
        else console.log(out);
      } else {
        printIocs(reports, cwd, iocOpts);
        if (opts.output) fs.writeFileSync(opts.output, formatIocsJson(reports, iocOpts), 'utf-8');
      }
      const total = reports.reduce((s, r) => s + r.iocs.length, 0);
      process.exit(total > 0 || failed > 0 ? 1 : 0);
    }

    // ── Reachability mode (--reachability) ───────────────────────────────────
    if (opts.reachability) {
      const entryPoints = opts.entry
        ? String(opts.entry).split(',').map((s: string) => s.trim()).filter(Boolean)
        : undefined;

      const reports: ReturnType<typeof analyzeReachability>[] = [];
      for (const ef of files) {
        try {
          reports.push(analyzeReachability(ef.path, entryPoints));
        } catch (err: any) {
          console.error(`  error — ${displayPath(cwd, ef)}: ${err.message}`);
        }
      }
      emitReport(opts, JSON.stringify(reports, null, 2), () => printReachability(reports, cwd), 'Reachability report');

      const hasDead  = reports.some(r => r.deadFns.length > 0);
      const anyError = reports.some(r => r.error);
      const missing  = reports.length < files.length || expandFailures.length > 0;
      process.exit(hasDead || anyError || missing ? 1 : 0);
    }

    // ── Analysis mode (--analyze) ─────────────────────────────────────────────
    if (opts.analyze) {
      const analyses: ReturnType<typeof analyzeFileInventory>[] = [];
      for (const ef of files) {
        try {
          analyses.push(analyzeFileInventory(ef.path));
        } catch (err: any) {
          console.error(`  parse error — ${displayPath(cwd, ef)}: ${err.message}`);
        }
      }
      emitReport(opts, JSON.stringify(analyses, null, 2), () => printAnalysis(analyses, cwd), 'Analysis');

      const hasDeadCode = analyses.some(a => a.deadFunctions.length > 0);
      process.exit(hasDeadCode || analyses.length < files.length || expandFailures.length > 0 ? 1 : 0);
    }

    // ── Standard scan mode ────────────────────────────────────────────────────
    const options: AnalyzerOptions = {
      unusedImports: opts.unusedImports !== false,
      unusedVars:    opts.unusedVars    !== false,
      unreachable:   opts.unreachable   !== false,
      deadBranches:  opts.deadBranches  !== false,
      obfuscation:   opts.obfuscation   !== false,
    };

    const start = Date.now();
    const findings: Finding[] = [];
    const errors: string[] = [];

    for (const ef of files) {
      try {
        for (const f of analyzeFile(ef.path, options)) {
          // Point findings at the origin page, not the deleted temp file, and
          // shift the line from script-relative back to page-relative.
          f.file = ef.originPath;
          f.line += ef.lineOffset;
          if (f.endLine !== undefined) f.endLine += ef.lineOffset;
          if (ef.originTag) f.originTag = ef.originTag;
          findings.push(f);
        }
      } catch (err: any) {
        errors.push(`${displayPath(cwd, ef)}: ${err.message}`);
      }
    }

    const result: ReaperResult = {
      findings,
      filesScanned: files.length,
      duration: Date.now() - start,
    };

    for (const e of errors) {
      console.error(`  parse error — ${e}`);
    }

    const sarifFailures = [
      ...errors,
      ...expandFailures.map(f => `${path.relative(cwd, f.path)}: ${f.message}`),
    ];

    if (opts.format === 'json' || opts.format === 'sarif') {
      const output = opts.format === 'sarif'
        ? formatSarif(result, cwd, packageVersion(), sarifFailures)
        : formatJson(result);
      if (opts.output) {
        fs.writeFileSync(opts.output, output, 'utf-8');
      } else {
        console.log(output);
      }
    } else {
      printFindings(result, cwd);
      if (opts.output) {
        fs.writeFileSync(opts.output, formatJson(result), 'utf-8');
        console.log(`Results written to ${opts.output}`);
      }
    }

    process.exit(findings.length > 0 || sarifFailures.length > 0 ? 1 : 0);
  });

// --format json prints JSON; console prints the human report and, with
// --output, also writes the JSON to that file.
function emitReport(opts: { format: string; output?: string }, json: string, printConsole: () => void, label: string): void {
  if (opts.format === 'json') {
    if (opts.output) fs.writeFileSync(opts.output, json, 'utf-8');
    else console.log(json);
    return;
  }
  printConsole();
  if (opts.output) {
    fs.writeFileSync(opts.output, json, 'utf-8');
    console.log(`${label} written to ${opts.output}`);
  }
}

program.parse();
