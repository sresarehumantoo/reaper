/**
 * Indicator-of-Compromise extractor.
 *
 * Walks every string literal and template literal in the AST and pattern-
 * matches against the IOC families most useful for malware / web-threat triage.
 * Network indicators (URL, domain, IPv4/IPv6), chain indicators (EVM/BTC/XMR),
 * credential/secret indicators (AWS keys, JWTs, Telegram bot tokens, Discord
 * webhooks, PEM private keys), host indicators (Windows paths, registry keys),
 * and staging indicators (base64 blobs, high-entropy strings, suspicious
 * commands) all flow through one scanner.
 *
 * Base64 blobs that decode to mostly-printable text are decoded and the plain
 * text is re-scanned, so IOCs nested one base64 layer deep surface too. Each
 * derived indicator records the chain it came from in `context` (`via:base64`).
 *
 * Deduplicates by (type, value).
 *
 * Important: this runs against the AST it is given. The caller should feed it
 * the deobfuscated form when possible (see `--rewrite` / `triage`), otherwise
 * IOCs hidden behind a string-array decoder will not be visible here.
 */

import { createHash } from 'crypto';
import * as t from '@babel/types';
import type { File } from '@babel/types';
import { parse as parseDomain } from 'tldts';
import { traverse, shannonEntropy } from '../util';

export type IocType =
  | 'url'
  | 'domain'
  | 'ipv4'
  | 'ipv6'
  | 'evm-address'
  | 'evm-selector'
  | 'btc-address'
  | 'xmr-address'
  | 'base64'
  | 'high-entropy'
  | 'email'
  | 'telegram-bot-token'
  | 'discord-webhook'
  | 'aws-key'
  | 'jwt'
  | 'private-key'
  | 'windows-path'
  | 'registry-key'
  | 'suspicious-command';

export interface Ioc {
  type:   IocType;
  value:  string;
  line:   number;
  column: number;
  context?: string;     // "what kind of API was this passed to", or a derivation chain
}

// Non-global variants are used for membership tests; global ones for matchAll.
// Scheme set is a bounded alternation; the host/path tail is a greedy negated
// class (single linear pass, no overlap) terminated by whitespace or a quote.
const URL_RE        = /\b(?:https?|wss?|ftps?):\/\/[^\s"'<>`)]+/gi;
// Label repetition is bounded ({1,10}) so the engine can't match a huge run of
// single-char labels and then backtrack it at every start position — the
// unbounded `(?:label\.)+` form is O(n²) on inputs like `a.`×N (real domains
// never approach 10 labels, and parseDomain reduces to the registrable domain
// anyway).
const DOMAIN_RE     = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,10}(?:[a-z]{2,24})\b/gi;
const IPV4_RE       = /\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}\b/g;
// Real IPv6 structure: 8 hextets, or a single `::` zero-run compression, or an
// embedded IPv4 tail. Every quantifier is bounded ({1,7} hextet groups, no
// nested unbounded repetition) so it stays linear on a long hex/colon run. The
// zero-width lookarounds keep a match from starting or ending mid-token. This
// also rejects clock strings like `12:34:56` (no `::`, fewer than 8 groups).
const IPV6_RE       = /(?<![0-9A-Fa-f:])(?:::(?:ffff(?::0{1,4})?:)?(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)|(?:[0-9A-Fa-f]{1,4}:){1,4}:(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:))(?![0-9A-Fa-f:])/g;
const EVM_ADDR_RE   = /\b0x[0-9a-fA-F]{40}\b/g;
// Every quantifier is bounded (RFC-realistic caps) so the engine can't scan an
// unbounded run at each start position: the old unbounded local part
// `[a-z0-9._%+-]+` re-scanned the whole no-`@` tail at every offset (O(n²) on
// `x@` + `a.`×N + `!`), and putting `.` inside a `+` in the domain overlapped
// the required `\.` + TLD. Dot-separated labels + fixed maxima keep it linear.
const EMAIL_RE      = /\b[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,10}\.[a-z]{2,24}\b/gi;
const BASE64_RE     = /\b[A-Za-z0-9+/]{80,}={0,2}/g;
// Shorter base64 outside a decode call, but only when it carries real base64
// structure: explicit `=` padding on a length-24+ body. Padding never appears
// in hex/identifier tokens, so this avoids flooding on random strings. Body is
// bounded ({24,79}), so it stays linear and does not overlap BASE64_RE's 80+.
const SHORT_BASE64_RE = /\b[A-Za-z0-9+/]{24,79}={1,2}/g;
// PowerShell `-enc <b64>` payload. The encoded command is UTF-16LE, so the
// generic utf-8 decode yields garbage; capture the blob to decode it as UTF-16.
// The blob length is bounded so the scan stays linear.
const ENC_B64_RE    = /-e(?:nc(?:odedcommand)?)?\s{1,4}([A-Za-z0-9+/]{16,200000}={0,2})/gi;
const TELEGRAM_RE   = /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g;
// Same token embedded in a Bot API URL path (`/bot<id>:<secret>/sendMessage`),
// where the leading `bot` defeats the `\b` before the digits. Capture group 1
// is the bare token. Lengths are the fixed Bot API shape, so it stays linear.
const TELEGRAM_URL_RE = /\/bot(\d{8,10}:[A-Za-z0-9_-]{35})\b/g;
const DISCORD_WH_RE = /\bhttps?:\/\/(?:canary\.|ptb\.)?discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/\d+\/[A-Za-z0-9_-]+/gi;
const AWS_KEY_RE    = /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[A-Z0-9]{16}\b/g;
const JWT_RE        = /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g;
const PEM_RE        = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g;
const BTC_BECH32_RE = /\bbc1[a-z0-9]{25,87}\b/g;
const XMR_RE        = /\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b/g;
const WIN_PATH_RE   = /\b[A-Za-z]:\\(?:[^\\\/:*?"<>|\r\n]+\\)*[^\\\/:*?"<>|\r\n]+/g;
// UNC path: \\server\share\optional\segments. Server label and each path
// segment are bounded, and the segment repetition is capped ({0,64}), so a long
// backslash run can't be rescanned at every offset. Segments exclude backslash,
// so they can't overlap.
const UNC_PATH_RE   = /\\\\[A-Za-z0-9._$-]{1,63}\\[^\\\/:*?"<>|\r\n]{1,255}(?:\\[^\\\/:*?"<>|\r\n]{1,255}){0,64}/g;
const REG_KEY_RE    = /\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU)\\[^\r\n"']{3,}/g;

// Distinctive substrings of living-off-the-land / dropper command lines.
const COMMAND_SIGNATURES = [
  /Invoke-Expression\b/i, /\bIEX\b/, /-enc(?:odedcommand)?\s/i,
  /FromBase64String/i, /DownloadString/i, /Invoke-WebRequest/i, /\bcurl\s+-/i,
  /certutil\s+(?:-urlcache|-decode)/i, /bitsadmin\s+\/transfer/i,
  /reg\s+add\b/i, /schtasks\s+\/create/i, /\brundll32\b/i, /\bmshta\b/i,
  /wscript\.shell/i, /-WindowStyle\s+Hidden/i, /-nop\b/i,
  // iex(irm ...) / iex (iwr ...) download cradle. Bounded whitespace.
  /\biex\s{0,4}\(\s{0,4}(?:irm|iwr|invoke-restmethod|invoke-webrequest|curl|wget|new-object)\b/i,
];

// A command signature alone is noisy: help text, READMEs and prose mention
// `curl -...`, `reg add` and `IEX`. Treat a match as an IOC only when there is
// a corroborating interpreter/encoding context, OR the string is used through
// an execution sink (or was recovered from a decode). STRONG_COMMAND_SIGNATURE
// is a direct interpreter/LOLBin invocation or an encoded command line, which
// does not occur incidentally in benign documentation.
const STRONG_COMMAND_SIGNATURE =
  /\b(?:powershell(?:\.exe)?|pwsh|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|iex)\b|-enc(?:odedcommand)?\b|FromBase64String/i;

function isExecContext(context: string | undefined): boolean {
  if (!context) return false;
  if (context.includes('base64')) return true;   // recovered from a decode chain
  if (/^arg-of:(?:eval|Function|exec|execSync|execFile|spawn|spawnSync|system|popen|run|shellExecute|write|writeText)$/i.test(context)) return true;
  return /^(?:prop|init):.*(?:cmd|command|script|payload|shell|exec|powershell|psh)/i.test(context);
}

// Common analyst-host noise (browsers, public-good infra) we treat as
// registrable domains to suppress. Matched against tldts' registrable domain.
const DOMAIN_DENYLIST = new Set([
  'w3.org', 'gmpg.org', 'wordpress.org',
  'fontawesome.com', 'jquery.com', 'jquery.org',
  'github.com', 'githubusercontent.com',
  'json-schema.org', 'schema.org', 'googleapis.com', 'gstatic.com',
]);

// Full hostnames that must surface even when their registrable domain is
// denylisted (shared-hosting providers routinely abused for payload staging).
// Matched against the host itself and any subdomain of it.
const DOMAIN_ALLOWLIST = [
  'storage.googleapis.com',
];

// Public suffixes that are also ordinary file extensions / identifier tails, so
// a bare `foo.sh` / `README.md` / `user.name` token is far more likely a path
// or property than a C2 host. These are only suppressed as *bare domains*; the
// same string inside a URL is still captured as a `url`.
const FILE_EXT_SUFFIXES = new Set([
  'sh', 'md', 'name', 'log',
]);

const MAX_DECODE_DEPTH = 2;

// Cap on a base64 blob we're willing to decode-and-rescan. The blob is still
// recorded as a `base64` IOC regardless; this only bounds the decode +
// recursive re-scan so a multi-MB blob can't blow up memory/CPU (decode →
// re-scan → decode again). 1 MiB of base64 → ~768 KiB of text, plenty for a
// nested URL/key/config; anything larger is almost always padding or binary.
const MAX_DECODE_BASE64_LEN = 1 << 20;

export function extractIocs(ast: File): Ioc[] {
  const scanner = createScanner();
  traverse(ast, {
    StringLiteral(path) {
      scanner.scanString(path.node.value, path.node.loc, inferContext(path));
    },
    TemplateLiteral(path) {
      for (const q of path.node.quasis) scanner.scanString(q.value.cooked ?? '', q.loc);
    },
  });
  return scanner.results();
}

/**
 * Fallback for input Babel can't parse (PowerShell/batch stages, text dumps,
 * truncated fragments): scan every line of the raw text instead of string
 * literals. Noisier than the AST path, but a parse failure must not hide IOCs.
 */
export function extractIocsFromText(text: string): Ioc[] {
  const scanner = createScanner();
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const loc = { start: { line: i + 1, column: 0 } } as t.SourceLocation;
    scanner.scanString(lines[i].replace(/\r$/, ''), loc);
  }
  return scanner.results();
}

/** IOCs for remote URLs an HTML page references but reaper doesn't fetch. */
export function extractIocsFromReferences(refs: { url: string; line: number; context: string }[]): Ioc[] {
  const scanner = createScanner();
  for (const r of refs) {
    scanner.scanString(r.url, { start: { line: r.line, column: 0 } } as t.SourceLocation, r.context);
  }
  return scanner.results();
}

function createScanner() {
  const found = new Map<string, Ioc>(); // key = type|value
  const classified = new Set<string>(); // exact values matched to a specific type

  function add(type: IocType, value: string, loc: t.SourceLocation | null | undefined, context?: string) {
    if (type !== 'high-entropy' && type !== 'base64') classified.add(value);
    const key = `${type}|${value}`;
    const existing = found.get(key);
    if (existing) {
      // Keep the original sighting but prefer a concrete context over none.
      if (!existing.context && context) existing.context = context;
      return;
    }
    found.set(key, {
      type, value,
      line:   loc?.start.line   ?? 0,
      column: loc?.start.column ?? 0,
      context,
    });
  }

  function scanString(value: string, loc: t.SourceLocation | null | undefined, context?: string, depth = 0) {
    if (typeof value !== 'string' || value.length === 0) return;

    // ── URLs (collect first so URL-substring noise is suppressed below) ────
    const urlHosts = new Set<string>();
    for (const m of value.matchAll(URL_RE)) {
      const url = m[0].replace(/[.,;:)\]>]+$/, '');
      add('url', url, loc, context);
      try { urlHosts.add(new URL(url).hostname.toLowerCase()); } catch { /* still useful as a string */ }
    }

    // ── Discord webhooks (a URL, but high-signal — promote to its own type) ─
    for (const m of value.matchAll(DISCORD_WH_RE)) add('discord-webhook', m[0], loc, context ?? 'exfil/c2');

    // ── Bare domains (skip URL hosts + denylisted registrable domains) ─────
    for (const m of value.matchAll(DOMAIN_RE)) {
      const d = m[0].toLowerCase();
      if (urlHosts.has(d)) continue;
      const parsed = parseDomain(d);
      const registrable = parsed.domain;
      // Needs a real public suffix. ICANN suffixes are real domains; PSL private
      // suffixes (github.io, blogspot.com, …) are abused hosting, so keep those.
      if (!registrable || !(parsed.isIcann || parsed.isPrivate)) continue;
      // Abused shared-hosting hosts win over the registrable-domain denylist.
      if (isAllowlistedHost(d)) { add('domain', d, loc, context); continue; }
      // `foo.sh` / `README.md` / `user.name` look like paths/identifiers.
      if (parsed.publicSuffix && FILE_EXT_SUFFIXES.has(parsed.publicSuffix)) continue;
      if (DOMAIN_DENYLIST.has(registrable)) continue;
      if (urlHosts.has(registrable)) continue;
      add('domain', d, loc, context);
    }

    // ── IP addresses ───────────────────────────────────────────────────────
    for (const m of value.matchAll(IPV4_RE)) add('ipv4', m[0], loc, context);
    for (const m of value.matchAll(IPV6_RE)) {
      const v = m[0];
      if ((v.match(/:/g) ?? []).length >= 2 && /[0-9a-fA-F]/.test(v)) add('ipv6', v, loc, context);
    }

    // ── Blockchain ─────────────────────────────────────────────────────────
    for (const m of value.matchAll(EVM_ADDR_RE)) add('evm-address', m[0], loc, context);
    for (const m of value.matchAll(BTC_BECH32_RE)) add('btc-address', m[0], loc, context);
    for (const m of value.matchAll(XMR_RE))        add('xmr-address', m[0], loc, context);
    // Legacy base58 BTC: shape check is cheap, then require a valid base58check
    // payload so a base58-ish non-address (e.g. a 32-char hex placement key)
    // can't match.
    if (/^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$/.test(value) && isBase58CheckAddress(value)) {
      add('btc-address', value, loc, context);
    }

    // ── EVM function selector: only when the string IS exactly the selector ─
    // A keccak selector is high-variety hex; reject round numbers like
    // 0xffffffff / 0x00000000 and zero-padded small integers.
    if (isEvmSelector(value)) add('evm-selector', value, loc, context);

    // ── Secrets / credentials ──────────────────────────────────────────────
    for (const m of value.matchAll(TELEGRAM_RE))     add('telegram-bot-token', m[0], loc, context ?? 'exfil/c2');
    for (const m of value.matchAll(TELEGRAM_URL_RE)) add('telegram-bot-token', m[1], loc, context ?? 'exfil/c2');
    for (const m of value.matchAll(AWS_KEY_RE))  add('aws-key', m[0], loc, context);
    for (const m of value.matchAll(JWT_RE))      add('jwt', m[0], loc, context);
    if (PEM_RE.test(value)) { PEM_RE.lastIndex = 0; add('private-key', value.slice(0, 64) + '…', loc, context); }

    // ── Host indicators ─────────────────────────────────────────────────────
    for (const m of value.matchAll(REG_KEY_RE))  add('registry-key', m[0], loc, context);
    for (const m of value.matchAll(WIN_PATH_RE)) {
      if (m[0].length >= 6) add('windows-path', m[0], loc, context);
    }
    for (const m of value.matchAll(UNC_PATH_RE)) {
      if (m[0].length >= 6) add('windows-path', m[0], loc, context);
    }

    // ── Email ────────────────────────────────────────────────────────────────
    for (const m of value.matchAll(EMAIL_RE)) add('email', m[0].toLowerCase(), loc, context);

    // ── Suspicious command lines ───────────────────────────────────────────
    // Fire only with corroboration: a direct interpreter/encoded invocation, a
    // chain of two-plus distinct LOLBin tokens (not prose), or an execution/
    // decode usage context. A lone `curl -` or `reg add` in help text does not.
    if (value.length <= 4096) {
      const sigHits = COMMAND_SIGNATURES.reduce((n, re) => n + (re.test(value) ? 1 : 0), 0);
      if (sigHits > 0 && (STRONG_COMMAND_SIGNATURE.test(value) || sigHits >= 2 || isExecContext(context))) {
        add('suspicious-command', value.length > 200 ? value.slice(0, 199) + '…' : value, loc, context ?? 'loader');
      }
    }

    // ── PowerShell -enc payloads decode as UTF-16LE, not utf-8 ──────────────
    if (depth < MAX_DECODE_DEPTH) {
      for (const m of value.matchAll(ENC_B64_RE)) {
        const decoded = tryDecodeBase64Utf16(m[1]);
        if (decoded) {
          const chain = context ? `${context}>enc-utf16` : 'via:enc-utf16';
          scanString(decoded, loc, chain, depth + 1);
        }
      }
    }

    // ── Base64 blobs → record, and decode-and-recurse one layer deeper ─────
    for (const m of value.matchAll(BASE64_RE)) {
      const blob = m[0];
      add('base64', blob, loc, context ? `${context} length=${blob.length}` : `length=${blob.length}`);
      if (depth < MAX_DECODE_DEPTH) {
        const decoded = tryDecodeBase64(blob);
        if (decoded) {
          const chain = context ? `${context}>base64` : 'via:base64';
          scanString(decoded, loc, chain, depth + 1);
        }
      }
    }

    // ── Shorter padded base64 blobs (structure required, so no flooding) ───
    for (const m of value.matchAll(SHORT_BASE64_RE)) {
      const blob = m[0];
      if (blob.length % 4 !== 0) continue;        // real base64 with padding is a multiple of 4
      add('base64', blob, loc, context ? `${context} length=${blob.length}` : `length=${blob.length}`);
      if (depth < MAX_DECODE_DEPTH) {
        const decoded = tryDecodeBase64(blob);
        if (decoded) {
          const chain = context ? `${context}>base64` : 'via:base64';
          scanString(decoded, loc, chain, depth + 1);
        }
      }
    }

    // ── atob()/base64-decode arguments: decode regardless of length, since
    //    the call itself is the signal (short blobs hide URLs/keys too) ─────
    if (depth < MAX_DECODE_DEPTH && /^(?:arg-of:atob|arg-of:from)/.test(context ?? '') &&
        value.length >= 8 && /^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
      const decoded = tryDecodeBase64(value);
      if (decoded && decoded !== value) scanString(decoded, loc, 'via:base64', depth + 1);
    }

    // ── High-entropy fallback (only at the top layer, to limit noise) ──────
    if (depth === 0 && value.length >= 32 && value.length <= 2048 && !/\s/.test(value)) {
      const e = shannonEntropy(value);
      if (e > 5.0) {
        const alreadyClassified = classified.has(value) ||
          /\bhttps?:\/\//i.test(value) || /^[A-Za-z0-9+/]{80,}={0,2}$/.test(value) || /\b0x[0-9a-fA-F]{40}\b/.test(value);
        if (!alreadyClassified) {
          add('high-entropy', value, loc, `length=${value.length} entropy=${e.toFixed(2)}`);
        }
      }
    }
  }

  const results = (): Ioc[] => [...found.values()].sort((a, b) =>
    a.type !== b.type ? a.type.localeCompare(b.type) : a.value.localeCompare(b.value)
  );

  return { scanString, results };
}

// Decode a base64 blob if it yields mostly-printable text (i.e. a nested
// payload/config worth re-scanning, not raw binary).
function tryDecodeBase64(blob: string): string | null {
  if (blob.length > MAX_DECODE_BASE64_LEN) return null;   // too big to decode+rescan safely
  let decoded: string;
  try {
    decoded = Buffer.from(blob, 'base64').toString('utf-8');
  } catch { return null; }
  if (decoded.length < 4) return null;
  let printable = 0;
  for (let i = 0; i < decoded.length; i++) {
    const c = decoded.charCodeAt(i);
    if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13) printable++;
  }
  return printable / decoded.length > 0.85 ? decoded : null;
}

// A full hostname equal to, or a subdomain of, an allowlisted host.
function isAllowlistedHost(host: string): boolean {
  for (const h of DOMAIN_ALLOWLIST) {
    if (host === h || host.endsWith('.' + h)) return true;
  }
  return false;
}

// Decode a base64 blob as UTF-16LE (the PowerShell `-enc` encoding) if it
// yields mostly-printable text. Separate from tryDecodeBase64 so the utf-8 path
// is unchanged.
function tryDecodeBase64Utf16(blob: string): string | null {
  if (blob.length > MAX_DECODE_BASE64_LEN) return null;
  let decoded: string;
  try {
    decoded = Buffer.from(blob, 'base64').toString('utf16le');
  } catch { return null; }
  if (decoded.length < 2) return null;
  let printable = 0;
  for (let i = 0; i < decoded.length; i++) {
    const c = decoded.charCodeAt(i);
    if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13) printable++;
  }
  return printable / decoded.length > 0.85 ? decoded : null;
}

// A keccak function selector is 4 random-looking bytes. Reject degenerate hex
// (round numbers, zero-padded small integers) that happen to be 8 hex digits.
function isEvmSelector(value: string): boolean {
  const m = /^0x([0-9a-f]{8})$/i.exec(value);
  if (!m) return false;
  const hex = m[1].toLowerCase();
  if (hex.startsWith('0000')) return false;         // zero-padded integer, not a selector
  return new Set(hex).size >= 4;                     // selectors carry high digit variety
}

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

// Validate a legacy base58check BTC address: decode base58, require a version
// byte of 0x00 (P2PKH) or 0x05 (P2SH) over a 20-byte hash, and a matching
// double-SHA256 checksum. The input is already shape-bounded (≤35 chars) by the
// caller, so the O(len²) base58 decode is constant-bounded here.
function isBase58CheckAddress(value: string): boolean {
  const bytes: number[] = [0];
  for (let i = 0; i < value.length; i++) {
    const v = BASE58_ALPHABET.indexOf(value[i]);
    if (v < 0) return false;
    let carry = v;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) { bytes.push(carry & 0xff); carry >>= 8; }
  }
  for (let i = 0; i < value.length && value[i] === '1'; i++) bytes.push(0);
  bytes.reverse();
  if (bytes.length !== 25) return false;             // 1 version + 20 hash + 4 checksum
  if (bytes[0] !== 0x00 && bytes[0] !== 0x05) return false;
  const payload = Buffer.from(bytes.slice(0, 21));
  const check = bytes.slice(21);
  const hash = createHash('sha256').update(createHash('sha256').update(payload).digest()).digest();
  return hash[0] === check[0] && hash[1] === check[1] && hash[2] === check[2] && hash[3] === check[3];
}

// Hint about WHERE this string is used — property name, call it's an argument
// to, or the variable it initialises.
function inferContext(path: any): string | undefined {
  if (t.isObjectProperty(path.parent)) {
    const key = path.parent.key;
    if (t.isIdentifier(key)) return `prop:${key.name}`;
    if (t.isStringLiteral(key)) return `prop:${key.value}`;
  }
  if (t.isCallExpression(path.parent)) {
    const callee = path.parent.callee;
    if (t.isIdentifier(callee)) return `arg-of:${callee.name}`;
    if (t.isMemberExpression(callee) && t.isIdentifier(callee.property)) {
      return `arg-of:${callee.property.name}`;
    }
  }
  if (t.isVariableDeclarator(path.parent) && t.isIdentifier(path.parent.id)) {
    return `init:${path.parent.id.name}`;
  }
  return undefined;
}
