import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { formatSarif } from '../src/reporter/sarif';
import type { ReaperResult } from '../src/types';

function makeResult(): ReaperResult {
  return {
    findings: [
      {
        type:       'eval-usage',
        file:       '/repo/src/malware.js',
        line:       12,
        column:     5,
        message:    'Direct eval() call',
        confidence: 'high',
      },
      {
        type:       'unused-import',
        file:       '/repo/src/lib.js',
        line:       3,
        column:     0,
        message:    "Unused import 'foo'",
        confidence: 'low',
      },
    ],
    filesScanned: 2,
    duration:     42,
  };
}

test('sarif: top-level shape is SARIF 2.1.0', () => {
  const doc = JSON.parse(formatSarif(makeResult(), '/repo'));
  assert.equal(doc.version, '2.1.0');
  assert.ok(Array.isArray(doc.runs));
  assert.equal(doc.runs.length, 1);
});

test('sarif: tool driver block is well-formed', () => {
  const doc = JSON.parse(formatSarif(makeResult(), '/repo'));
  const driver = doc.runs[0].tool.driver;
  assert.equal(driver.name, 'reaper');
  assert.ok(typeof driver.version === 'string');
  assert.match(driver.informationUri, /^https?:\/\//);
  assert.ok(Array.isArray(driver.rules));
  // Two distinct rule ids in our fixture: eval-usage and unused-import.
  const ids = driver.rules.map((r: any) => r.id).sort();
  assert.deepEqual(ids, ['eval-usage', 'unused-import']);
});

test('sarif: confidence is mapped to SARIF level', () => {
  const doc = JSON.parse(formatSarif(makeResult(), '/repo'));
  const byRule = Object.fromEntries(doc.runs[0].results.map((r: any) => [r.ruleId, r]));
  assert.equal(byRule['eval-usage'].level,    'error');     // high
  assert.equal(byRule['unused-import'].level, 'note');      // low
});

test('sarif: file uri is repo-relative and POSIX-style', () => {
  const doc = JSON.parse(formatSarif(makeResult(), '/repo'));
  const uri = doc.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
  assert.equal(uri, 'src/malware.js');
  assert.ok(!uri.includes('\\'));
  assert.ok(!uri.startsWith('/'));
});

test('sarif: column is 1-based per spec', () => {
  // Reaper internal column is 0-based; SARIF region.startColumn is 1-based.
  const doc = JSON.parse(formatSarif(makeResult(), '/repo'));
  const region = doc.runs[0].results[0].locations[0].physicalLocation.region;
  assert.equal(region.startLine,   12);
  assert.equal(region.startColumn, 6);     // reaper column 5 + 1
});

test('sarif: empty findings → valid empty results array', () => {
  const doc = JSON.parse(formatSarif({ findings: [], filesScanned: 0, duration: 0 }, '/repo'));
  assert.deepEqual(doc.runs[0].results, []);
  assert.deepEqual(doc.runs[0].tool.driver.rules, []);
});

test('sarif: executionSuccessful is true with no failures', () => {
  const doc = JSON.parse(formatSarif(makeResult(), '/repo'));
  assert.equal(doc.runs[0].invocations[0].executionSuccessful, true);
  assert.equal(doc.runs[0].invocations[0].toolExecutionNotifications, undefined);
});

test('sarif: a file that failed to parse makes executionSuccessful false', () => {
  const doc = JSON.parse(formatSarif(makeResult(), '/repo', '0.1.0', ['bad.js: parse failed']));
  assert.equal(doc.runs[0].invocations[0].executionSuccessful, false);
  assert.equal(doc.runs[0].invocations[0].toolExecutionNotifications.length, 1);
  assert.match(doc.runs[0].invocations[0].toolExecutionNotifications[0].message.text, /parse failed/);
});

test('sarif: file uri with spaces/parens is percent-encoded per segment', () => {
  const result: ReaperResult = {
    findings: [{ type: 'eval-usage', file: '/repo/a dir/payload (1).js', line: 1, column: 0, message: 'x', confidence: 'high' }],
    filesScanned: 1, duration: 0,
  };
  const doc = JSON.parse(formatSarif(result, '/repo'));
  const uri = doc.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
  assert.equal(uri, 'a%20dir/payload%20(1).js');
  assert.ok(!uri.includes(' '));
});

test('sarif: an HTML-extracted finding points at the page and records originTag', () => {
  const result: ReaperResult = {
    findings: [{ type: 'eval-usage', file: '/repo/page.html', line: 42, column: 3, message: 'x', confidence: 'high', originTag: 'script-0' }],
    filesScanned: 1, duration: 0,
  };
  const doc = JSON.parse(formatSarif(result, '/repo'));
  const loc = doc.runs[0].results[0].locations[0];
  assert.equal(loc.physicalLocation.artifactLocation.uri, 'page.html');
  assert.equal(loc.physicalLocation.region.startLine, 42);
  assert.equal(loc.logicalLocations[0].fullyQualifiedName, 'page.html#script-0');
});
