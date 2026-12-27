import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import fs from 'fs';
import path from 'path';
import { repoRoot, withTempDir } from './helpers';

const CLI = path.join(repoRoot, 'src', 'cli.ts');

// Spawn from repoRoot so `tsx` resolves, and steer the CLI at the test's
// working directory via its own --cwd flag.
function runCli(args: string[], cwd: string) {
  const r = spawnSync(process.execPath, ['--import', 'tsx', CLI, '--cwd', cwd, ...args], {
    cwd: repoRoot, encoding: 'utf-8',
  });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

test('cli --iocs: same-basename HTML pages in different dirs do not clobber each other', async () => {
  await withTempDir(dir => {
    fs.mkdirSync(path.join(dir, 'a'));
    fs.mkdirSync(path.join(dir, 'b'));
    fs.writeFileSync(path.join(dir, 'a', 'index.html'),
      '<script>var u = "http://aaa.example.com/";</script>');
    fs.writeFileSync(path.join(dir, 'b', 'index.html'),
      '<script>var u = "http://bbb.example.com/";</script>');
    const { stdout, status } = runCli(['--iocs', '**/index.html'], dir);
    assert.match(stdout, /aaa\.example\.com/, 'first page IOC missing');
    assert.match(stdout, /bbb\.example\.com/, 'second page IOC missing (clobbered)');
    assert.equal(status, 1); // indicators found
  });
});

test('cli: an explicitly named file under build/ is scanned, not ignored', async () => {
  await withTempDir(dir => {
    fs.mkdirSync(path.join(dir, 'build'));
    fs.writeFileSync(path.join(dir, 'build', 'evil.js'), 'eval("payload");');
    const { stdout, stderr, status } = runCli(['build/evil.js'], dir);
    assert.doesNotMatch(stderr, /no files matched/);
    assert.match(stdout, /EVAL/);
    assert.equal(status, 1);
  });
});

test('cli: an explicitly named file with glob metacharacters is used literally', async () => {
  await withTempDir(dir => {
    fs.writeFileSync(path.join(dir, 'payload (1).js'), 'eval("x");');
    const { stdout, stderr } = runCli(['payload (1).js'], dir);
    assert.doesNotMatch(stderr, /no files matched/);
    assert.match(stdout, /EVAL/);
  });
});

test('cli --iocs: an unparseable file exits 1', async () => {
  await withTempDir(dir => {
    fs.writeFileSync(path.join(dir, 'bad.js'), 'function (');
    const { status, stdout } = runCli(['--iocs', 'bad.js'], dir);
    assert.equal(status, 1, 'parse failure must not exit 0');
    assert.match(stdout, /parse failed/i);
  });
});

test('cli --reachability: an unparseable file exits 1', async () => {
  await withTempDir(dir => {
    fs.writeFileSync(path.join(dir, 'bad.js'), 'function (');
    const { status } = runCli(['--reachability', 'bad.js'], dir);
    assert.equal(status, 1);
  });
});

test('cli --rewrite: f.js and f.ts produce two distinct outputs, not one', async () => {
  await withTempDir(dir => {
    fs.writeFileSync(path.join(dir, 'f.js'), 'var x = 1;');
    fs.writeFileSync(path.join(dir, 'f.ts'), 'const y: number = 2;');
    const out = path.join(dir, 'out');
    const { status } = runCli(['--rewrite', out, 'f.*'], dir);
    const written = fs.readdirSync(out);
    assert.equal(written.length, 2, `expected 2 outputs, got ${written.join(', ')}`);
    assert.equal(status, 0);
  });
});

test('cli --rewrite: an unparseable input exits 1', async () => {
  await withTempDir(dir => {
    fs.writeFileSync(path.join(dir, 'bad.js'), 'function (');
    const out = path.join(dir, 'out');
    const { status } = runCli(['--rewrite', out, 'bad.js'], dir);
    assert.equal(status, 1);
  });
});
