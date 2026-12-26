import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { globMatcher, run } from '../dist/cli-run.js';

const root = mkdtempSync(path.join(tmpdir(), 'befog-cli-'));
after(() => rmSync(root, { recursive: true, force: true }));

let n = 0;
function folder(files) {
  const dir = path.join(root, `p${n++}`);
  for (const [name, content] of Object.entries(files)) {
    const file = path.join(dir, name);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, content);
  }
  return dir;
}

async function cli(args, { stdin = '', env = {} } = {}) {
  let stdout = '';
  let stderr = '';
  const code = await run(args, {
    stdout: (t) => (stdout += t),
    stderr: (t) => (stderr += t),
    env,
    readStdin: async () => stdin,
  });
  return { code, stdout, stderr };
}

describe('cli: clean', () => {
  it('prints a cleaned file', async () => {
    const dir = folder({ 'a.txt': 'mail jane@acme.com' });
    const r = await cli([path.join(dir, 'a.txt')]);
    assert.equal(r.code, 0);
    assert.equal(r.stdout, 'mail [EMAIL]');
  });

  it('reads stdin and applies mode, key from env, format', async () => {
    let r = await cli([], { stdin: 'hi jane@acme.com', env: { BEFOG_KEY: 'k' } });
    assert.equal(r.stdout, 'hi [EMAIL]');
    r = await cli(['-m', 'hash'], { stdin: 'jane@acme.com', env: { BEFOG_KEY: 'k' } });
    const viaEnv = r.stdout;
    r = await cli(['-', '--mode', 'hash', '--key', 'k'], { stdin: 'jane@acme.com' });
    assert.equal(r.stdout, viaEnv);
    r = await cli(['-f', 'csv'], { stdin: 'email\njane@acme.com' });
    assert.equal(r.stdout, 'email\n[EMAIL]');
  });

  it('writes to --output', async () => {
    const dir = folder({
      's.har': JSON.stringify({
        log: { entries: [{ request: { url: 'https://x.io/?token=abc12345', headers: [] } }] },
      }),
    });
    const out = path.join(dir, 'clean.har');
    const r = await cli([path.join(dir, 's.har'), '-o', out]);
    assert.equal(r.code, 0);
    assert.ok(readFileSync(out, 'utf8').includes('token=%5BSECRET%5D'));
    const viaStdin = path.join(dir, 'stdin.txt');
    await cli(['-o', viaStdin], { stdin: 'a@b.io' });
    assert.equal(readFileSync(viaStdin, 'utf8'), '[EMAIL]');
  });

  it('cleans files in place with --write and skips binary files and ignored folders', async () => {
    const dir = folder({
      'users.csv': 'email\njane@acme.com\n',
      'clean.txt': 'nothing here',
      'bin.dat': Buffer.from([1, 0, 2]),
      'node_modules/x.txt': 'jane@acme.com',
      'package-lock.json': '{"author":"jane@acme.com"}',
    });
    const r = await cli(['--write', dir]);
    assert.equal(r.code, 0);
    assert.equal(readFileSync(path.join(dir, 'users.csv'), 'utf8'), 'email\n[EMAIL]\n');
    assert.equal(readFileSync(path.join(dir, 'node_modules/x.txt'), 'utf8'), 'jane@acme.com');
    assert.equal(readFileSync(path.join(dir, 'package-lock.json'), 'utf8'), '{"author":"jane@acme.com"}');
    assert.match(r.stderr, /1 file changed, 2 files already clean/);
  });

  it('reads UTF-16 files written by PowerShell', async () => {
    const dir = folder({ 'u.txt': Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('hi a@b.io', 'utf16le')]) });
    assert.equal((await cli([path.join(dir, 'u.txt')])).stdout, 'hi [EMAIL]');
    const bom = folder({ 'b.txt': '﻿hi a@b.io' });
    assert.equal((await cli([path.join(bom, 'b.txt')])).stdout, 'hi [EMAIL]');
  });
});

describe('cli: check', () => {
  it('reports findings with locations and never prints full values', async () => {
    const dir = folder({
      'app.log': 'ok\nuser=jane@acme.com token=ghp_' + 'aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789\n',
      'data.json': '{"user":{"password":"hunter2"}}',
      'clean.md': 'nothing',
    });
    const r = await cli(['--check', dir]);
    assert.equal(r.code, 1);
    assert.match(r.stdout, /app\.log:2 {2}email {7}j\*\*\*@acme\.com/);
    assert.match(r.stdout, /data\.json user\.password {2}password {4}\[PASSWORD\]/);
    assert.match(r.stdout, /found 3 items in 2 files \(/);
    assert.ok(!r.stdout.includes('hunter2') && !r.stdout.includes('aBcDeF'));
  });

  it('exit 0 when clean, JSON report, stdin, options', async () => {
    const dir = folder({ 'a.txt': 'nothing to see' });
    let r = await cli(['-c', dir]);
    assert.equal(r.code, 0);
    assert.match(r.stdout, /no personal data or secrets found in 1 file\./);

    r = await cli(['--check', '--json'], { stdin: 'a@b.io and 10.0.0.1' });
    assert.equal(r.code, 1);
    const report = JSON.parse(r.stdout);
    assert.equal(report.total, 2);
    assert.equal(report.files[0].file, '<stdin>');
    assert.equal(report.files[0].findings[0].preview, 'a***@b.io');
    assert.equal(report.files[0].findings[0].value, undefined);

    r = await cli(['--check', '--json', dir]);
    assert.equal(JSON.parse(r.stdout).total, 0);

    r = await cli(['--check', '--no-private-ips', '--only', 'ip,email', '--skip', 'email'], {
      stdin: 'a@b.io 10.0.0.1',
    });
    assert.equal(r.code, 0);
    r = await cli(['--check', '--allow', 'a@b.io', '--no-keys'], { stdin: '{"password":"p"} a@b.io' });
    assert.equal(r.code, 0);
  });

  it('falls back to text when a file is not valid in its format', async () => {
    const dir = folder({ 'broken.json': '{ "email": jane@acme.com' });
    const r = await cli(['--check', path.join(dir, 'broken.json')]);
    assert.equal(r.code, 1);
    assert.match(r.stdout, /broken\.json:1 {2}email/);
  });
});

describe('cli: usage', () => {
  it('help and version', async () => {
    assert.match((await cli(['--help'])).stdout, /Usage/);
    assert.match((await cli(['-v'])).stdout, /^\d+\.\d+\.\d+\n$/);
  });

  it('usage errors exit 2', async () => {
    const dir = folder({ 'a.txt': 'x', 'b.txt': 'y', 'bin.dat': Buffer.from([0, 1]) });
    const cases = [
      [['--mode', 'nope'], /--mode must be/],
      [['--format', 'xml'], /--format must be/],
      [['--mode', 'hash', '--key', ''], /--key needs a value/],
      [['-o', 'x', '-w', 'y'], /either --output or --write/],
      [[path.join(dir, 'a.txt'), path.join(dir, 'b.txt')], /add --write/],
      [[path.join(dir, 'missing.txt')], /Cannot read/],
      [['--check', path.join(dir, 'missing')], /Cannot read/],
      [[path.join(dir, 'bin.dat')], /looks binary/],
      [['--bogus'], /Unknown option/],
    ];
    for (const [args, message] of cases) {
      const r = await cli(args);
      assert.equal(r.code, 2, args.join(' '));
      assert.match(r.stderr, message);
    }
  });

  it('invalid JSON content is a clear error when cleaning', async () => {
    const r = await cli(['-f', 'json'], { stdin: '{oops' });
    assert.equal(r.code, 2);
    assert.match(r.stderr, /^befog: /);
  });
});

describe('cli: --exclude', () => {
  it('matches globs like .gitignore does', () => {
    const t = (glob, p) => globMatcher(glob)(p);
    assert.ok(t('test/fixtures/**', 'test/fixtures/a/b.json'));
    assert.ok(t('**/*.snap', 'src/__snapshots__/x.snap'));
    assert.ok(t('*.snap', 'deep/dir/x.snap'), 'no slash: any name');
    assert.ok(t('docs', 'docs'));
    assert.ok(t('./docs/', 'docs'));
    assert.ok(t('fixture?.txt', 'a/fixture1.txt'));
    assert.ok(!t('src/*.js', 'src/a/b.js'), '* stays in one folder');
    assert.ok(!t('a.txt', 'ba.txt'));
  });

  it('skips excluded files and folders in --check and --write, including files named directly', async () => {
    const dir = folder({
      'src/app.txt': 'jane@acme.com',
      'test/fixtures/users.json': '{"email":"bob@acme.io"}',
      'notes.snap': 'carl@acme.io',
    });
    const r = await cli(['--check', dir, '--exclude', 'test/fixtures/**', '--exclude', '*.snap']);
    assert.equal(r.code, 1);
    assert.match(r.stdout, /app\.txt/);
    assert.doesNotMatch(r.stdout, /users\.json|notes\.snap/);
    assert.match(r.stdout, /found 1 item in 1 file/);

    const direct = await cli(['--check', path.join(dir, 'notes.snap'), '--exclude', '*.snap']);
    assert.equal(direct.code, 0);

    await cli(['--write', dir, '--exclude', 'test']);
    assert.equal(readFileSync(path.join(dir, 'test/fixtures/users.json'), 'utf8'), '{"email":"bob@acme.io"}');
    assert.equal(readFileSync(path.join(dir, 'src/app.txt'), 'utf8'), '[EMAIL]');
  });
});
