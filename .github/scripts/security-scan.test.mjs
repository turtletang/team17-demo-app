import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { test } from 'node:test';
import { run } from './security-scan.mjs';

const exec = promisify(execFile);
const CLIENT = fileURLToPath(new URL('./security-scan.mjs', import.meta.url));
const ID = 'scan-00000000-0000-0000-0000-000000000001';
const KEY = 'test-only-api-key';
const REPO = 'team17/demo-app';
const SHA = 'a'.repeat(40);

async function git(cwd, ...args) {
  return exec('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'commit.gpgsign=false', ...args], { cwd });
}

async function fixture(t, options = {}) {
  const cwd = await mkdtemp(path.join(os.tmpdir(), 'sast-client-'));
  t.after(() => rm(cwd, { recursive: true, force: true }));
  for (const dir of ['src', '.github/scripts', 'node_modules', 'empty']) await mkdir(path.join(cwd, dir), { recursive: true });
  await writeFile(path.join(cwd, 'src/app.js'), 'export const add = (a, b) => a + b;\n');
  await writeFile(path.join(cwd, '.github/scripts/helper.js'), 'excluded tooling');
  await writeFile(path.join(cwd, 'node_modules/dependency.js'), 'excluded dependency');
  await git(cwd, 'init', '--quiet');
  await git(cwd, 'add', '--all');
  await git(cwd, '-c', 'user.name=CI Test', '-c', 'user.email=ci@example.invalid', 'commit', '--quiet', '-m', 'Fixture');
  await writeFile(path.join(cwd, 'untracked.js'), 'must not be submitted');

  const requests = [];
  let polls = 0;
  const counts = options.counts || { high: options.fail ? 1 : 0, medium: 0, low: 0 };
  const findings = options.findings || (options.fail ? [{ severity: 'high', ruleId: 'INSECURE_FUNCTION', path: 'src/app.js', line: 1, evidence: `source must stay private ${KEY}` }] : []);
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString();
    requests.push({ method: req.method, path: req.url, key: req.headers['x-api-key'], body: body ? JSON.parse(body) : null });
    const send = (value, status = 200) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(value));
    };
    if (options.respond?.(req, res, send)) return;
    if (req.method === 'POST') {
      send({ scanId: ID, status: 'QUEUED' }, 202);
    } else if (req.url.endsWith('/report')) {
      send(options.report || { scanId: ID, repoId: REPO, severityCounts: counts, findings });
    } else {
      const states = options.states || ['QUEUED', 'RUNNING', 'COMPLETED'];
      const status = states[Math.min(polls++, states.length - 1)];
      send({ scanId: ID, repoId: REPO, commitSha: SHA, status,
        securityCheck: options.fail ? 'FAIL' : 'PASS', severityCounts: counts,
        reportUrl: 'https://untrusted.example/never-follow-this', ...options.scan });
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { server.close(resolve); server.closeAllConnections(); }));
  const env = {
    SCANNER_API_URL: `http://127.0.0.1:${server.address().port}/api/`,
    SCANNER_API_KEY: KEY, SCANNER_REPO_ID: REPO, SCANNER_COMMIT_SHA: SHA,
    SCANNER_TRIGGER: 'pull_request', SCANNER_POLL_INTERVAL_MS: '1',
    SCANNER_SLOW_POLL_INTERVAL_MS: '1', SCANNER_TIMEOUT_MS: '3000',
    SCANNER_REQUEST_TIMEOUT_MS: '1000', GITHUB_STEP_SUMMARY: path.join(cwd, 'summary.md'),
  };
  const logs = [];
  return { cwd, env, logs, requests, execute: () => run({ cwd, env, log: (line) => logs.push(line) }) };
}

test('submits only tracked source, keeps /api prefix and PR metadata, polls, and writes a passing summary', async (t) => {
  const f = await fixture(t);
  assert.equal(await f.execute(), 0);
  assert.deepEqual(f.requests.map((r) => r.path), ['/api/scans', `/api/scans/${ID}`, `/api/scans/${ID}`, `/api/scans/${ID}`, `/api/scans/${ID}/report`]);
  assert.ok(f.requests.every((r) => r.key === KEY));
  assert.deepEqual(f.requests[0].body, { repoId: REPO, trigger: 'pull_request', commitSha: SHA,
    files: [{ path: 'src/app.js', content: 'export const add = (a, b) => a + b;\n' }] });
  const summary = await readFile(f.env.GITHUB_STEP_SUMMARY, 'utf8');
  assert.match(summary, /PASS/);
  assert.ok(!f.logs.join('').includes(KEY));
});

test('high findings return exit 1, show file/rule/line, and never print source evidence or the key', async (t) => {
  const f = await fixture(t, { fail: true });
  assert.equal(await f.execute(), 1);
  const summary = await readFile(f.env.GITHUB_STEP_SUMMARY, 'utf8');
  assert.match(summary, /FAIL/);
  assert.match(summary, /INSECURE/);
  assert.ok(!`${summary}${f.logs.join('')}`.includes(KEY));
  assert.ok(!`${summary}${f.logs.join('')}`.includes('source must stay private'));
});

test('the command-line entry point returns actual process exit codes 0 and 1', async (t) => {
  for (const fail of [false, true]) {
    const f = await fixture(t, { fail });
    const code = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [CLIENT], { cwd: f.cwd, env: { ...process.env, ...f.env }, stdio: 'ignore' });
      child.once('error', reject);
      child.once('exit', resolve);
    });
    assert.equal(code, fail ? 1 : 0);
  }
});

test('medium findings alone still pass the agreed high-severity gate', async (t) => {
  const f = await fixture(t, { counts: { high: 0, medium: 1, low: 0 },
    findings: [{ severity: 'medium', ruleId: 'TEST_RULE', path: 'src/app.js', line: 1 }] });
  assert.equal(await f.execute(), 0);
});

test('FAILED and TIMED_OUT are execution failures, not security passes', async (t) => {
  for (const status of ['FAILED', 'TIMED_OUT']) {
    const f = await fixture(t, { states: [status] });
    assert.equal(await f.execute(), 2);
    assert.ok(f.logs.join('').includes(status));
    assert.equal(f.requests.length, 2);
  }
});

test('HTTP errors fail closed without echoing the server response or retrying POST', async (t) => {
  for (const status of [401, 413, 500]) {
    const f = await fixture(t, { respond: (_req, _res, send) => { send({ error: KEY }, status); return true; } });
    assert.equal(await f.execute(), 2);
    assert.match(f.logs.join(''), new RegExp(`HTTP ${status}`));
    assert.ok(!f.logs.join('').includes(KEY));
    assert.equal(f.requests.length, 1);
  }
});

test('invalid JSON and redirects do not pass or forward the API key', async (t) => {
  for (const status of [202, 302]) {
    const f = await fixture(t, { respond: (_req, res) => {
      res.writeHead(status, { location: 'https://untrusted.example/steal-key' });
      res.end('not json'); return true;
    } });
    assert.equal(await f.execute(), 2);
    assert.equal(f.requests.length, 1);
  }
});

test('malformed, mismatched, or contradictory terminal results cannot pass', async (t) => {
  for (const scan of [
    { status: 'UNKNOWN' }, { scanId: 'scan-other' }, { repoId: 'other/repo' },
    { commitSha: 'b'.repeat(40) }, { securityCheck: null }, { severityCounts: null },
    { severityCounts: { high: 1, medium: 0, low: 0 } },
  ]) {
    const f = await fixture(t, { states: ['COMPLETED'], scan });
    assert.equal(await f.execute(), 2);
  }
});

test('a missing or malformed report cannot produce a green check', async (t) => {
  for (const report of [
    { scanId: ID, repoId: REPO, findings: null },
    { scanId: ID, repoId: 'wrong/repo', findings: [] },
    { scanId: ID, repoId: REPO, findings: [{ severity: 'high', ruleId: 'INSECURE_FUNCTION', path: 'src/app.js', line: 1 }] },
  ]) {
    const f = await fixture(t, { report });
    assert.equal(await f.execute(), 2);
  }
});

test('a stuck RUNNING scan reaches the overall deadline', async (t) => {
  const f = await fixture(t, { states: ['RUNNING'] });
  f.env.SCANNER_TIMEOUT_MS = '120';
  f.env.SCANNER_POLL_INTERVAL_MS = '20';
  assert.equal(await f.execute(), 2);
  assert.match(f.logs.join(''), /deadline|timed out/);
  assert.ok(f.requests.filter((r) => r.method === 'POST').length <= 1);
});

test('a hanging HTTP request reaches the per-request timeout', async (t) => {
  const f = await fixture(t, { respond: () => true });
  f.env.SCANNER_REQUEST_TIMEOUT_MS = '80';
  assert.equal(await f.execute(), 2);
  assert.match(f.logs.join(''), /timed out/);
});

test('missing credentials fail before sending source (including fork PRs)', async (t) => {
  const f = await fixture(t);
  delete f.env.SCANNER_API_KEY;
  assert.equal(await f.execute(), 2);
  assert.equal(f.requests.length, 0);
});

test('empty or out-of-repository scope cannot pass without a scan', async (t) => {
  const f = await fixture(t);
  for (const dir of ['empty', '..']) {
    f.env.SCANNER_SCAN_DIR = dir;
    assert.equal(await f.execute(), 2);
  }
  assert.equal(f.requests.length, 0);
});

test('tracked symlinks are rejected instead of uploading their destination', async (t) => {
  const f = await fixture(t);
  await symlink('app.js', path.join(f.cwd, 'src/link.js'));
  await git(f.cwd, 'add', 'src/link.js');
  assert.equal(await f.execute(), 2);
  assert.equal(f.requests.length, 0);
});

test('more than 200 source files are rejected instead of silently truncating coverage', async (t) => {
  const f = await fixture(t);
  await Promise.all(Array.from({ length: 200 }, (_, i) => writeFile(path.join(f.cwd, `src/file-${i}.js`), '')));
  await git(f.cwd, 'add', 'src');
  assert.equal(await f.execute(), 2);
  assert.equal(f.requests.length, 0);
});

test('source and JSON body size limits are enforced before HTTP submission', async (t) => {
  const f = await fixture(t);
  for (const content of ['x'.repeat(1024 * 1024 + 1), '\0'.repeat(400_000)]) {
    await writeFile(path.join(f.cwd, 'src/app.js'), content);
    assert.equal(await f.execute(), 2);
  }
  assert.equal(f.requests.length, 0);
});
