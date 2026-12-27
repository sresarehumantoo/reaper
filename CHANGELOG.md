# Changelog

All notable changes to reaper are recorded here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.2] - 2026-12-27

### Security

- **Eval-scope worker can no longer reach the host process.** `console.log.constructor('return process')()` returned the real host `process` object; the fix defines all helpers inside the VM realm via `vm.runInContext` over a bare `Object.create(null)` context, so every constructor chain resolves to the realm's own `Function`. Node's `--permission` model is now applied to worker spawns as defense in depth.

### Fixed

- **String-array rewriter is now scope-aware and correct on several classes of input it used to mangle.** Matching of decoders, wrappers and aliases keys on Babel bindings (binding identity) instead of names, so a same-named identifier in an unrelated scope is no longer mistaken for scaffolding: `function B(e){return e(2)}` is no longer deleted because `e` is a decoder alias elsewhere, and `var w = document.title` keeps its declaration even when a wrapper is also named `w`. Specifically:
  - Direct calls to the root decoder are substituted (obfuscator.io `stringArrayWrappersCount: 0` emits only direct calls); previously the array and decoder were stripped while the calls were left dangling, losing every string and reporting `0/0 substitutions`.
  - Scaffolding (array fn, decoder, rotator IIFE, wrappers) is stripped only when nothing still references it, so an unresolved call keeps its decoder alive instead of leaving broken references.
  - A reassigned index binding (`var i = 0; i = 3; dec(i)`) is no longer treated as a constant and mis-decoded as index 0; inlining requires a constant binding.
  - All array/decoder pairs are detected and booted, so mixed `none`+`base64` output (one array, two decoders) and multi-pair files recover every string, not just the first pair's.
  - Wrappers with a leading local `const` (object or alias) before the single `return` are recognized.
  - A benign string array plus an index helper is not treated as a decoder: detection now requires the self-rewriting array-function signature.

  The committed EtherHiding and PropellerAds `.deobf.js` artifacts are byte-identical (28/28 and 2355/2355 substitutions preserved); the oracle did not drift.
- **Dead-code analyzers no longer drown real findings in false positives.** On a 34-file library sample the noise was overwhelming; the confirmed causes are now fixed:
  - **Type-only usage.** @babel/traverse 8 creates no value reference for an identifier that appears only in a type position (`const v: T = x`, params, returns, class fields, generics, `typeof` queries), so imports and local bindings used only as types were reported unused. A new `collectTypeReferencedNames` walk (TSTypeReference / TSTypeQuery) marks those names used in both the unused-import and unused-variable analyzers.
  - **Named function expressions.** The internal name of `x = function name(){}` is only in scope inside its own body; it was reported as an unused function. It is now skipped.
  - **Hoisting and unreachable code.** Hoisted `function` declarations are reachable regardless of position and are no longer flagged after a `return`/`throw`. A `var` binding hoists too, so a bare `var` is not flagged and a `var` with an initializer flags only the initializer, at low confidence.
  - **Nullish coalescing.** `??` was folded like `||`, so `if (false ?? true)` marked the wrong branch dead. It now uses nullish semantics, and a shadowed `undefined` is no longer treated as the constant.
  - **Self-recursion.** A function that only calls itself is now reported dead in the inventory, matching the module's own definition of "referenced from outside its own body".
  - **Dedupe by binding.** Unused-variable findings were keyed by line+name, collapsing two distinct bindings that share a line (`f(x)` and `g(x)`) into one. They are now keyed per binding.
  - **Confidence calibration.** Unused parameters and catch bindings are emitted at low confidence (SARIF `note`), not high (`error`); ordinary unused `let`/`const`/`var` are unchanged.
- **`--triage` verdicts are trustworthy again.** The scorer had three failure modes, all now fixed.
  - **Real loaders scored CLEAN.** Constant folding ran before detection, so `atob`, `String.fromCharCode` and bracket sinks (`window["eval"]`, `["constructor"]["constructor"]`) were collapsed to plain source before the analyzers saw them (`window["ev"+"al"]()` → `window.eval()`, matching no rule). Findings and the new static signals are now collected from both the raw (un-folded) and folded forms and merged, so folding stays a recovery aid instead of erasing evidence. `detectPacker` now runs as part of triage (p,a,c,k,e,d payloads previously scored 0), and a decode result flowing into a code-execution sink (`atob`/`fromCharCode`/decoder → `eval`/`Function`/string timer) is scored as a correlated loader pattern. The committed ClickFix sample moves from CLEAN to SUSPICIOUS.
  - **Benign code scored MALICIOUS.** Network indicators (URL/domain/IP) now count toward the verdict only alongside another signal, so a file whose only indicators are links no longer reaches suspicious. Command signatures (`curl -`, `IEX`, `-nop`, `reg add`) require a corroborating interpreter/encoded invocation, a two-plus LOLBin chain, or an execution context, so they no longer fire on prose or help text, and their standalone weight is lower. A long or high-entropy string literal is no longer treated as decode evidence on its own.
  - **Decode/fold failures were swallowed as clean.** The string-array worker error (including a decoder that times out, and a missing `.cjs` worker) and constant-fold errors are copied into the report, and a would-be-clean verdict is floored at `unknown` (not `clean`, which reads as safe) whenever a decode or fold step failed.
- **Constant folding no longer mishandles shadowed builtins, side effects, or invalid input.** `atob` and `parseInt` with a locally shadowed name are left unfolded. Invalid base64 (`atob("@@@@")`) and non-literal or out-of-range radix (`parseInt("11", radix)`) survive instead of silently producing wrong values. Calls with side-effecting extra arguments keep the side effect. `![]` and `!![]` still fold correctly.
- **IOC extraction: better precision and recall.** New patterns: compressed IPv6, Telegram bot URLs, UNC paths, `wss://`/`ftp://` schemes, `iex(irm ...)` download cradles, `-enc` with UTF-16LE base64, short padded base64, `github.io` subdomains, `storage.googleapis.com`. Precision: `12:34:56` and MAC addresses no longer match as IPv6, `0xffffffff` is not an EVM selector, PropellerAds placement keys pass base58check and are not BTC addresses. All new regexes verified linear on 1-5 MB pathological input.
- **Reachability analysis seeds from actual entry points.** Auto-mode detects which functions top-level code calls and walks from there, instead of treating every function with no in-edges as a root (which inverted the analysis). Mutual recursion, shadowed names, and class method/field edges are handled correctly.
- **HTML files are analyzed.** `<script>` tags (inline and external `src=`), `data:` URIs (including multiline base64), and legacy `<!-- ... //-->` commented scripts are extracted. Findings map back to the origin page and line. Same-basename files in different directories no longer collide.
- **Reporter output is safe and `--defang` is complete.** ANSI escape sequences from sample content are stripped before console output. `--defang` brackets dots and rewrites schemes in all reporter formats.
- **CLI exit codes are consistent.** Exit 1 on findings or parse failure across all modes. SARIF reports `executionSuccessful: false` on failure. Unparseable files no longer silently exit 0. `--rewrite` output names are unique when inputs share a basename.
- **Sandbox pipeline: timeout kills, colon-safe filenames, relative `--output-dir`.** `--init` plus named containers plus a cleanup trap ensure no orphaned Docker containers on timeout or host-side kill. Samples with colons in the filename are copied to a safe path before mounting. `--output-dir` is resolved to an absolute path before `cd`. Static-scan exit codes propagate correctly (0 and 1 tolerated, 2+ fatal).

### Changed

- **Docs and CI housekeeping.** Dead code removed (`deobf.mjs`, `BTC_LEGACY_RE`, unused imports). `noUnusedLocals` and `noUnusedParameters` enforced in tsconfig. GitHub Actions pinned to SHA. README and CONTRIBUTING updated for accuracy.
- **Dependencies:** commander 15.0.0 → 15.1.0, tldts 7.4.19 → 7.6.9, tsx 4.23.15 → 4.23.16, Babel group patch update, `@types/node` 22.20.5 → 22.20.7.

## [0.4.1] - 2026-10-24

### Security

- **Docker base image refreshed.** Both images move to the current `node:24-alpine` digest (Node 24.21.0 → 24.22.1), picking up the zlib fix for CVE-2026-85091 (heap buffer overflow, MEDIUM).
- **npm, yarn and corepack removed from both runtime images.** Neither image uses them after the build, and the npm bundled with the base image carried 14 known CVEs (5 HIGH) in `undici`, `brace-expansion`, `ip-address`, `http-cache-semantics` and `postcss-selector-parser`. This also takes a package manager out of reach of samples running in the dynamic sandbox. Trivy now reports no findings for either image.

### Changed

- **Dependencies:** in-range patch updates to `@babel/parser`, `@babel/traverse`, `@babel/types` (8.0.6 → 8.0.7/8.0.8), `tldts` (7.4.16 → 7.4.19, refreshed Public Suffix List data) and `@types/node`. `npm audit` reports no vulnerabilities.

## [0.4.0] - 2026-09-27

### Changed

- **Breaking: Node.js 22.18+ (or 24.11+) is now required.** Node 20 is past end of life, and the new floor matches Babel 8's `engines` range. The build stays CommonJS: Node 22.12+ can `require()` the ESM-only dependencies directly. CI now tests Node 22 and 24.
- **Dependencies:** Babel 7 → 8 and commander 14 → 15. Babel 8 ships its own types, so `@types/babel__generator` and `@types/babel__traverse` are gone, and the parser plugins it enables by default (`classProperties`, `optionalChaining`, etc.) are no longer listed.

### Fixed

- **Constant folding reaches a fixpoint.** Folding `-N` produced a negative `NumericLiteral`, which regenerated as `-N`, reparsed as `-(N)` and folded again, so every file with a negative number ran all six passes and inflated the reported fold count (`md5.min.js`: 278 → 2). Negative numbers are now emitted and matched as `-<literal>`, which Babel 8 also requires (it rejects negative `NumericLiteral`s, which made the folder silently return its input unchanged). Negative hex operands now keep their hex spelling instead of being rewritten to decimal as a side effect of the extra passes.

## [0.3.2] - 2026-09-27

### Added

- **Static-analyzer Docker image** (top-level `Dockerfile`, `make image`). Runs the full reaper CLI without a local Node install, as a non-root user with production dependencies only, and is the recommended way to analyze an untrusted sample: the README's `docker run` flags (no network, read-only root, dropped capabilities, input mounted read-only) put a real isolation boundary around the string-array decoder and eval capture, which run sample code. A `.dockerignore` allowlist keeps `examples/` (live malware) out of the build context, and a new CI job builds the image and checks its `--rewrite --no-fold` output against the committed EtherHiding artifact.

### Changed

- `SECURITY.md` and the isolation comments pointed users at `docker/Dockerfile` for running reaper itself, which that image (the dynamic sandbox) cannot do, and still described `--reachability` as running in-process. Both now describe the child-process containment accurately and point at the static-analyzer image.

## [0.3.1] - 2026-09-27

### Added

- **HTML: event handlers and remote references.** Inline `on*=` handler attributes (entity-decoded) are extracted as `#handler-N` script units, so every mode analyzes them. Remote `<script src>` and `<iframe>`/`<frame>` URLs, which were silently dropped, are reported by `--iocs` and `--triage` as an unscored `#external-refs` unit, and a page that only loads remote scripts no longer fails with "no JS/TS sources found".

### Changed

- **Consistent CLI exit codes and option checks.** Every mode now exits `1` when it finds something or an input fails to read/parse, and `0` otherwise; `--iocs` previously did the reverse (exit `1` when *no* IOCs were found), and a default scan where every file failed to parse exited `0`. `--triage` exits `2` when a unit is `malicious`. `--format json` is honored by `--reachability` and `--analyze`, and an unknown `--format`, `--format sarif` outside the default scan, or two mode flags at once (previously one silently won) are now errors.
- **Sandbox image moves to `node:24-alpine`** (digest-pinned), since Node 20 is past end of life. The reaper CLI itself still supports Node 20+.
- `package.json` `bin` path normalized (`dist/cli.js`), silencing npm's "script name was cleaned" publish warning. README brought up to date: isolated-worker wording, npm install, exit codes, and the full project layout.

### Fixed

- **Unparseable input no longer triages as clean.** When Babel can't parse a unit (PowerShell/batch stages, text dumps, truncated fragments), `--triage` and `--iocs` now fall back to a line-by-line raw-text IOC scan instead of reporting nothing, and a triage that failed analysis without enough signal to convict gets the new `unknown` verdict. Previously a syntax error meant `CLEAN`, score 0, exit 0.
- **HTML runs no longer leave decoded payloads in `/tmp`.** Scripts extracted from `.html` inputs were written to a `reaper-*` temp dir that was never removed; it is now deleted on exit, including Ctrl-C.
- **Sandbox shim now sees `[].constructor.constructor(...)`.** `docker/runner.js` replaced `global.Function` but not `Function.prototype.constructor`, so the usual obfuscator route to `Function`, and every `AsyncFunction`/`GeneratorFunction`/`AsyncGeneratorFunction` construction, ran unlogged and slipped past `--block-eval`. All four prototypes' `constructor` now point at the logging wrapper.
- **`--reachability` eval capture misses.** The capture worker had no `atob` (browser payloads died with a ReferenceError before the first layer), recorded `Function` only when called with `new`, never saw `.constructor.constructor` or the async/generator constructors, and dropped `setTimeout("string")`. It now hooks the vm realm's own constructors (so constructed functions also stay inside the context instead of running in the worker's realm), provides `atob`/`btoa`, and captures string timers as layers.
- **HTML ingestion ReDoS.** The `<script>` and comment regexes rescanned to EOF from every unterminated `<script`/`<!--`, so 40k repetitions (~320 KB) took 15 s and a file at the 16 MB cap would run for hours. The HTML scan is now a single forward pass.

## [0.3.0] - 2026-09-27

### Added

- **`examples/clickfix-xloader/`** — new reverse-engineering walkthrough of an in-the-wild **ClearFake / ClickFix** campaign that stages its C2 on **Polygon mainnet** (EtherHiding) and ends in a **XLoader / Formbook** infostealer. Captured 2026-07-28 from the compromised WordPress site `cocobproductions.com`. Ships every JavaScript and PowerShell stage as inert data — the injected `atob`+XOR-12+`new Function` loader and its plaintext decode, the `eth_call` reply that yields the C2 hostname (contract `0xB6bC9e1D…C1f2`, selector `0xb68d1809` → `enter-code-cdn.info`), the 44 KB fake-Cloudflare "verify you are human" overlay (`atob`+XOR-177) with its AES-GCM victim beacon and the clipboard PowerShell lure, and the three-layer PowerShell chain (XOR-42 downloader → XOR-77/base64 stager → 7-Zip dropper). The terminal `xloader.exe` is recorded as hashes + PE metadata only (not committed): a packed PE32+ bloated to 819 MB (~250 KB real) to defeat AV/sandbox size caps. Includes step-by-step `README.md`, analysis `REPORT.md`, and a verifying `SHA256SUMS`. A good contrast to `examples/etherhiding/` (Polygon vs BSC testnet, PowerShell vs rundll32/WebDAV, native payload retrieved vs not) and the first non-BSC use of `fetch-evm-payload.mjs`.
- **`make verify-examples` now checks every example** that ships a `SHA256SUMS` (previously only `examples/etherhiding/`), so `clickfix-xloader` and `propellerads-sfp` artifacts are integrity-verified too.

### Changed

- **Shared reporter/AST helpers in `src/util.ts`** remove several copies of the same logic: `renderIocValue` + `DEFANGABLE_IOC_TYPES` (the defang gate was duplicated in the IOC and triage reporters), `locLabel` (the `line:column` format was inlined in the console, IOC, and triage reporters), and `forEachNamedFunction` (the "declaration + `var f = fn/arrow`" walk was duplicated between the function inventory and the call-graph builder — now one skeleton, each caller keeps its own per-function work).
- **`encoded.ts` XOR-decoder detection walks the AST directly** instead of `JSON.stringify`-ing each function subtree and running freshly-compiled regexes over the text (O(subtree) allocation + 2 regex compiles per function → a single bounded traversal); the `%`-modulus key detection is also more precise (it matches `key.length` as the modulus operand rather than any `.length` token).
- **Every analyzer now imports the shared `traverse` from `src/util.ts`** instead of repeating the `@babel/traverse` CJS/ESM interop dance (`(_traverse as any).default`) — removed from 11 files (branches, encoded, functions, imports, obfuscation, packer, reachability, references, strfold, unreachable, callgraph).
- **Removed dead exports:** `loadSource`, `sourceFromString`, `SourceUnit` (parser), `foldStringsInFunction` (strfold), `printableRatio` (util) — none had callers.
- Docker sandbox shim (`docker/runner.js`) normalises the `node:` module prefix, so `require('node:child_process')` is blocked the same as the bare name; `fetch-evm-payload.mjs` now rejects the link-local/cloud-metadata range (169.254.0.0/16) as its comment always claimed, while still allowing loopback/private RPC hosts for local dev nodes.
- `strfold` folds `+` chains via an iterative left-spine walk and `path.skip()`s consumed initializers (avoids re-descending folded subtrees; pathologically deep inputs remain bounded by Babel and are caught by callers).
- **Dependencies:** `tldts` 6 → 7 (6.x stopped receiving public suffix list updates in April 2025, which affected registrable-domain IOC filtering), in-range `@babel/*`, `tsx` and `@types/node` updates, and `actions/checkout` + `actions/setup-node` v7. Babel 8 and commander 15 are held back because both require Node 22+.

### Fixed

- **Reachability no longer misattributes reconstructed strings.** `collectFolded` filtered on `f.line >= 0` (always true), so every dead function was credited with every folded string in the layer. `FoldedString` now carries source char offsets and each fold attaches only to the function whose range encloses it. Folding also runs over the static outer AST, not only eval layers, so dead functions in plain (non-packed) obfuscated files get their constants reconstructed too.
- **Constant-folding no longer silently no-ops on JSX / decorators / Flow.** `foldConstants` re-parsed with only the `typescript` plugin, so any input using other syntax threw and returned the source unfolded; it now uses the shared `parseCode` options. `decodeURI(...)` is folded with real `decodeURI` semantics (was conflated with `decodeURIComponent`, over-decoding reserved chars like `%2F`).
- **Unreachable-code analysis now scans `switch` cases** (`case x: return; foo();`), not just block bodies.
- **SARIF output** reports the real tool version (was hardcoded `0.1.0`) and no longer drops findings at column 0.

### Security

- **String-array deobfuscation no longer executes sample code in-process.** `detectAndRewriteStringArray` (reached by `--rewrite` and `--triage`) previously booted the sample's array-fn, decoder, and rotator IIFE via an in-process `node:vm`, whose `timeout` only interrupts *synchronous* script — so a crafted sample could OOM reaper's heap or schedule a microtask that hangs the process after `runInContext` returns. All execution now happens in a hardened child process (`src/analyzers/isolate.ts` + `stringarray-worker.cjs`): `--frozen-intrinsics`, `--max-old-space-size=128`, stripped env, and a hard wall-clock kill. Verified against synchronous-loop, unbounded-allocation, and infinite-microtask samples — the analyzer now returns an error instead of hanging/OOMing. All AST work stays in-process; rewrite output is byte-identical to before (existing reproducibility tests still pass). The eval-scope capture path was moved onto the same shared `runIsolated` helper.
- **Packer `count` is clamped to defuse a decompression bomb.** `detectPacker` trusted the attacker-controlled `count` numeric literal that drives `staticUnpack`'s build loop; `eval((function(){})('',99,1e9,[]))` would spin a billion iterations into a multi-GB object. `count` is now clamped to the dictionary size (loss-free: indices past `keys.length` map a token to itself) and `base` is range-checked to 2–62.
- **IOC scanner ReDoS + decode-bomb fixes.** `DOMAIN_RE`'s unbounded `(?:label\.)+` was O(n²) on single-char-label runs (`a.`×N took ~15 s; now bounded to ≤10 labels, ~20 ms) and `EMAIL_RE`'s unbounded local/domain parts re-scanned the whole no-`@` tail at every offset — both quantifier sets are now bounded to RFC-realistic maxima. Base64 blobs above 1 MiB are still recorded as IOCs but no longer decoded-and-rescanned, bounding the decode→rescan→decode amplification.
- **Input-size cap before read + parse.** `readSourceCapped` refuses files above 16 MB (override `REAPER_MAX_SOURCE_MB`) so a file-bloat sample can't OOM the analyzer before analysis starts; wired into the parser, HTML ingester, reachability, and the `--rewrite`/`--triage`/inventory read paths. The HTML ingester's per-tag line counting is now O(n) instead of O(n²).

## [0.2.0] - 2026-06-29

### Added

- **Generic constant-folding deobfuscation pass (`src/analyzers/constfold.ts`).** A fixpoint partial-evaluator that collapses the mechanical transforms obfuscators rely on beyond the string-array: `atob`/`unescape`/`decodeURIComponent`, `String.fromCharCode`, `parseInt`/`Number`, string concatenation and `Array.join`, pure-literal arithmetic (`^ & | << >> + - * / % **`), `!0`/`![]`/`!![]`/`void` truthiness, and `obj["ident"]` → `obj.ident`. Only pure, literal-operand expressions are evaluated (no identifiers, calls to unknown functions, or side effects). Hex/unicode/numeric-literal obfuscation normalises for free via AST re-generation. Wired into `--rewrite` after the string-array rewrite (disable with `--no-fold`); on the PropellerAds sample it collapses ~2.8k expressions on top of the 2355 string substitutions.
- **`reaper --triage` — one-shot triage.** Runs the whole static chain over each input — HTML extraction → string-array rewrite → constant-fold → obfuscation/encoded findings → IOC extraction — and emits a unified per-unit report (SHA-256, deobfuscation stats, findings, IOCs) plus a coarse `clean`/`suspicious`/`malicious` verdict with the contributing reasons. JSON via `--format json`; non-zero exit when anything scores above clean.
- **Expanded IOC engine.** New indicator families: IPv6, BTC/XMR addresses, Telegram bot tokens, Discord webhooks, AWS access keys, JWTs, PEM private keys, Windows paths, registry keys, and suspicious LOLBin/PowerShell command lines. Base64 blobs — and `atob()`/`Buffer.from` arguments of any length — are decoded and re-scanned so one-layer-nested indicators surface (tagged `via:base64`). Registrable-domain handling now uses the public-suffix list (`tldts`), fixing multi-label TLDs like `co.uk`. New `--defang` flag renders network indicators safely (`hxxp[://]`, `evil[.]com`, `a[@]b[.]com`) for reports and tickets.
- **Packaging/robustness:** `@babel/generator` is now a declared dependency (was only transitively present, so `--rewrite` could break on a strict/global install); `--version` reads from `package.json` instead of a stale constant. Shared helpers consolidated in `src/util.ts`; `parser` gains `loadSource()`/`sourceFromString()` for parse-once `{path, code, ast}` units.
- **String-array rewriter now handles IIFE-nested + identifier-alias variants.** Previously the detector only fired when the array fn, root decoder, and rotator IIFE all lived at program-body level and call sites went through *function* wrappers. The discovery helpers (`findArrayFnDecl`, `findRootDecoderDecl`, `findIifeShuffleCall`) now traverse the full AST, so the trio can be nested inside outer `(function(){...})()` wrappers. The decoder recognises a second shape — simple-subtract `function(o,k){ o = o - K; var n = arrayFn(); var z = n[o]; return z; }` (no self-rewrite) — used by older obfuscator.io builds and commercial packers such as the PropellerAds/Adsterra `sfp.js` family. A new alias-resolution pass walks every `var X = decoder` (transitively `var Y = X`) anywhere in the AST so identifier aliases — the typical per-function alias the obfuscator scatters — are inlined alongside wrapper-fn calls. `StringArrayInfo` gains an `aliases: string[]` field. Verified on a 97 KB PropellerAds `sfp.js` sample: 2355/2355 substitutions, 378 aliases resolved, byte-identical to a hand-written one-off rewriter.
- **`examples/propellerads-sfp/`** — new reverse-engineering walkthrough covering the PropellerAds-family `sfp.js` smart popunder / click-hijack tag (build `2026.5.0`). Ships the original obfuscated 97 KB payload, reaper's plaintext rewrite, the extracted publisher/network bootstrap config (`placement-config.json`), the network IOC list, the step-by-step `README.md` walkthrough, the analysis `REPORT.md`, and a verifying `SHA256SUMS`. The sample is the motivating case for the rewriter extensions above.

## [0.1.1] - 2026-05-15

Maintenance release. Verifies the release pipeline end-to-end (npm publish + GitHub Release auto-creation) and brings in a round of safe dependency updates.

### Changed

- `commander` 12.x → 14.x. Tests pass; CLI surface unchanged.
- `@babel/parser` 7.29.2 → 7.29.3 (patch).
- `actions/checkout` 4 → 6 and `actions/setup-node` 4 → 6 in CI and release workflows (silences the upcoming Node-20-action deprecation warnings).

### Fixed

- Release workflow now creates the corresponding GitHub Release page with notes extracted from the matching `CHANGELOG.md` section. Previously the workflow only published to npm and the repo's Releases tab stayed empty.

### Security

- `.github/dependabot.yml` now holds back major-version bumps that conflict with reaper's current compatibility constraints (`chalk` 5+ is ESM-only, `@types/node` must match the `engines.node` floor of 20, `typescript`/`tsx` major bumps require updating `tsconfig.json`'s `moduleResolution`). These will be revisited as deliberate, focused PRs when reaper migrates each constraint.

## [0.1.0] - 2026-05-15

Initial public release.

### Added

- **Static analyzers.** Unused imports, unused variables, unused functions, unreachable code after `return` / `throw`, dead branches via constant folding, obfuscation patterns (`eval`, `new Function`, `setTimeout("...")`, `atob`, `String.fromCharCode`, bracket access to dangerous identifiers, high-entropy literals, hex/unicode escape density).
- **Cross-scope reachability.** Call-graph BFS from auto-detected or user-supplied entry points, eval-aware scope capture, `p,a,c,k,e,r` static unpack, string folding inside dead function bodies.
- **obfuscator.io string-array rewriter.** Detects the array-fn + decoder + IIFE-shuffle + wrapper-fn pattern (including nested wrappers), boots the decoder in a vm, inlines enclosing-scope const lookups, substitutes every wrapper call with its plaintext string, and emits a fully rewritten `.deobf.js`.
- **XOR-loop decoder recovery.** Detects the canonical XOR decode loop and, when callers pass string-literal arguments, statically recovers the plaintext into the finding message.
- **AAEncode / JJEncode detection.** Flags the katakana-heavy ASCII-art encoding family.
- **HTML / data-URI ingestion.** `.html` inputs are scanned for inline `<script>` blocks and `data:text/javascript;base64,...` URIs; each script becomes a virtual sub-file the analyzers process independently.
- **IOC extraction** (`--iocs`). Walks string and template literals and classifies URLs, bare domains, IPv4, EVM addresses, EVM function selectors, long base64 blobs, high-entropy strings, and emails. Each indicator carries a context hint such as `prop:data`, `arg-of:fetch`, or `init:varName`.
- **SARIF 2.1.0 output** via `--format sarif`. Plugs into GitHub Code Scanning and standard SAST aggregators. Confidence maps to SARIF level (low → note, medium → warning, high → error).
- **Hardened Docker sandbox** (`docker/Dockerfile` + `scripts/analyze.sh`). `node:20-alpine` pinned to a digest, non-root uid 1001, `--network none`, `--ipc none`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--pids-limit 64`, file-descriptor / process / file-size ulimits, `--oom-score-adj 1000`, read-only rootfs with a `noexec,nosuid,nodev` tmpfs, Node `--frozen-intrinsics`, 256 MB memory cap, 0.5 CPU.
- **Sandbox runtime modes.** `--observe-network` installs stub `fetch` / `http` / `https` responders so the script proceeds past network calls and you see the URL/method/body it would have used; `--block-eval` makes `eval` and `Function` throw after logging; `--block-fs` makes filesystem writes throw after logging.
- **Eval-scope capture via child process.** `src/analyzers/evalscope.ts` runs the `vm.runInContext` invocation in a short-lived child Node process so an in-vm escape cannot affect reaper's main process. Child runs with `--frozen-intrinsics`, capped memory, stripped environment, and a 10-second hard timeout.
- **EtherHiding walkthrough.** `examples/etherhiding/` contains a real-world DOM dump, every intermediate contract-staged payload, the deobfuscated forms, both OS-specific clipboard commands, an analysis `REPORT.md`, and a step-by-step `README.md` you can follow with no network access.
- **`fetch-evm-payload.mjs`.** Reads EtherHiding-style payloads out of EVM contract storage via a single `eth_call`. Pure read, never executes. Rejects non-http(s) `--rpc` URLs (SSRF defense).
- **Test suite.** 45 tests under `test/` covering HTML extraction, the stringarray rewriter (including bit-for-bit reproducibility against the committed EtherHiding artifact), the p,a,c,k,e,r unpacker, obfuscation detection, dead-branch folding, encoded-family detection, IOC extraction, and SARIF output. Wired into `make test`, `npm test`, `make ci`, and the GitHub Actions CI workflow.
- **Build tooling.** `Makefile` with `help`, `install`, `build`, `typecheck`, `test`, `clean`, `distclean`, `sandbox`, `sandbox-rebuild`, `sandbox-clean`, `demo`, `verify-examples`, `ci` targets.
- **CI/CD.** GitHub Actions workflow (`ci.yml`) on Node 20 and 22 running typecheck, tests, build, artifact-hash verification, end-to-end smoke test of the deobfuscator, and `npm audit`. Tag-gated release workflow (`release.yml`) that publishes with `npm publish --provenance` via OIDC.
- **Dependabot.** Weekly grouped update PRs for npm dependencies and GitHub Actions.

### Security

- `package.json` `files` whitelist ensures `npm publish` ships only `dist/`, `LICENSE`, and `README.md` - the live malware samples in `examples/` are excluded.
- `SECURITY.md` documents the threat model, what is and isn't an isolation boundary in reaper, and the reporting policy.
- `prepublishOnly` script runs build + typecheck + tests before any publish.

[Unreleased]: https://github.com/sresarehumantoo/reaper/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/sresarehumantoo/reaper/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/sresarehumantoo/reaper/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/sresarehumantoo/reaper/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/sresarehumantoo/reaper/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/sresarehumantoo/reaper/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/sresarehumantoo/reaper/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/sresarehumantoo/reaper/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/sresarehumantoo/reaper/releases/tag/v0.1.0
