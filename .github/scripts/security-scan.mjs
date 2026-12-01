#!/usr/bin/env node
import { execFile } from 'node:child_process';
import { appendFile, lstat, readFile, realpath } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { setTimeout as sleep } from 'node:timers/promises';

const exec = promisify(execFile);
const STATUSES = new Set(['QUEUED', 'RUNNING', 'COMPLETED', 'FAILED', 'TIMED_OUT']);
const TERMINAL = new Set(['COMPLETED', 'FAILED', 'TIMED_OUT']);
const SCAN_ID = /^scan-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const MAX_BYTES = 1024 * 1024;

async function git(cwd, ...args) {
  try {
    return (await exec('git', args, { cwd, maxBuffer: 4 * MAX_BYTES })).stdout;
  } catch {
    throw new Error('Cannot read Git metadata; run the client inside a checked-out repository.');
  }
}

function inside(root, filename) {
  const relative = path.relative(root, filename);
  return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative));
}

async function collectFiles(cwd, directory) {
  const root = await realpath((await git(cwd, 'rev-parse', '--show-toplevel')).trim());
  const scope = await realpath(path.resolve(root, directory));
  if (!inside(root, scope) || !(await lstat(scope)).isDirectory()) {
    throw new Error('SCANNER_SCAN_DIR must be a directory inside the repository.');
  }
  const tracked = (await git(root, 'ls-files', '--cached', '-z')).split('\0').filter(Boolean);
  const selected = [...new Set(tracked)].filter((name) =>
    /\.(js|mjs|cjs|jsx)$/i.test(name) &&
    !name.split('/').some((part) => ['.github', 'node_modules'].includes(part)) &&
    inside(scope, path.resolve(root, name))
  ).sort();
  if (selected.length === 0 || selected.length > 200) {
    throw new Error('Scan scope must contain 1–200 Git-tracked JavaScript files; nothing was submitted.');
  }
  const files = [];
  let totalBytes = 0;
  for (const name of selected) {
    if (name.length > 300 || /[\\\x00-\x1f\x7f]/.test(name) || name.split('/').some((p) => !p || p === '.' || p === '..')) {
      throw new Error('A tracked filename is not a safe relative API path.');
    }
    const filename = path.join(root, name);
    const stat = await lstat(filename);
    if (!stat.isFile() || !inside(root, await realpath(filename))) {
      throw new Error('Scan inputs must be regular files inside the repository; symlinks are not supported.');
    }
    if (stat.size + totalBytes > MAX_BYTES) throw new Error('Total source content exceeds the API limit of 1 MiB.');
    const content = await readFile(filename, 'utf8');
    totalBytes += Buffer.byteLength(content, 'utf8');
    if (totalBytes > MAX_BYTES) throw new Error('Total source content exceeds the API limit of 1 MiB.');
    files.push({ path: name, content });
  }
  return files;
}

function milliseconds(env, name, fallback) {
  const value = Number(env[name] ?? fallback);
  if (!Number.isSafeInteger(value) || value < 1 || value > 600_000) {
    throw new Error(`${name} must be an integer between 1 and 600000 milliseconds.`);
  }
  return value;
}

async function configuration(cwd, env) {
  if (!env.SCANNER_API_URL || !env.SCANNER_API_KEY) {
    throw new Error('Set both SCANNER_API_URL and SCANNER_API_KEY. Fork PRs do not receive repository secrets.');
  }
  let url;
  try { url = new URL(env.SCANNER_API_URL); } catch { throw new Error('SCANNER_API_URL must be an HTTP(S) base URL.'); }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
    throw new Error('Use an HTTP(S) base URL without credentials, a query string, or a fragment.');
  }
  const repoId = env.SCANNER_REPO_ID || env.GITHUB_REPOSITORY || 'team17/local-test';
  const trigger = env.SCANNER_TRIGGER || env.GITHUB_EVENT_NAME || 'push';
  const commitSha = env.SCANNER_COMMIT_SHA || (await git(cwd, 'rev-parse', 'HEAD')).trim();
  if (!/^[A-Za-z0-9._-]{1,100}(\/[A-Za-z0-9._-]{1,100})?$/.test(repoId)) throw new Error('Invalid repository ID.');
  if (!['push', 'pull_request'].includes(trigger)) throw new Error('SCANNER_TRIGGER must be push or pull_request.');
  if (!/^[a-f0-9]{7,40}$/i.test(commitSha)) throw new Error('Invalid commit SHA.');
  return {
    baseUrl: url.href.replace(/\/+$/, ''), key: env.SCANNER_API_KEY, repoId, trigger, commitSha,
    timeoutMs: milliseconds(env, 'SCANNER_TIMEOUT_MS', 180_000),
    requestTimeoutMs: milliseconds(env, 'SCANNER_REQUEST_TIMEOUT_MS', 10_000),
    pollMs: milliseconds(env, 'SCANNER_POLL_INTERVAL_MS', 2000),
    slowPollMs: milliseconds(env, 'SCANNER_SLOW_POLL_INTERVAL_MS', 5000),
  };
}

function remaining(deadline) {
  const ms = deadline - Date.now();
  if (ms <= 0) throw new Error('Overall scan deadline exceeded; the security check did not pass.');
  return ms;
}

async function request(config, deadline, route, { method = 'GET', body } = {}) {
  const signal = AbortSignal.timeout(Math.min(config.requestTimeoutMs, remaining(deadline)));
  let response;
  let result;
  try {
    response = await fetch(`${config.baseUrl}${route}`, {
      method, signal, redirect: 'error',
      headers: { 'content-type': 'application/json', 'x-api-key': config.key },
      body,
    });
    if (response.status !== (method === 'POST' ? 202 : 200)) {
      await response.body?.cancel();
      throw new Error(`HTTP ${response.status}`);
    }
    result = await response.json();
  } catch (error) {
    if (signal.aborted) throw new Error(`${method} ${route} timed out.`);
    // Do not echo the URL, response body, or fetch error: they can contain secrets or source code.
    if (response && response.status !== (method === 'POST' ? 202 : 200)) {
      throw new Error(`${method} ${route} returned HTTP ${response.status}.`);
    }
    if (error instanceof SyntaxError) throw new Error(`${method} ${route} returned invalid JSON.`);
    throw new Error(`${method} ${route} failed; check API availability and connectivity.`);
  }
  if (!result || typeof result !== 'object' || Array.isArray(result)) throw new Error('API response must be a JSON object.');
  return result;
}

function validateCompleted(scan) {
  if (!['PASS', 'FAIL'].includes(scan.securityCheck) ||
      !['high', 'medium', 'low'].every((level) => Number.isSafeInteger(scan.severityCounts?.[level]) && scan.severityCounts[level] >= 0)) {
    throw new Error('Completed scan has an invalid security result or severity counts.');
  }
  if ((scan.securityCheck === 'PASS') !== (scan.severityCounts.high === 0)) {
    throw new Error('Security result contradicts the high-severity finding count.');
  }
}

function markdown(value) {
  return String(value).replace(/[\r\n\x00-\x1f\x7f]/g, ' ')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/[\\`*_{}\[\]()#+.!|]/g, '\\$&');
}

async function writeSummary(filename, result) {
  if (!filename) return;
  const lines = ['## SAST security check', '', `**${markdown(result.message)}**`, ''];
  for (const field of ['repoId', 'commitSha', 'scanId', 'status', 'securityCheck', 'fileCount']) {
    if (result[field] !== undefined) lines.push(`- ${field}: ${markdown(result[field])}`);
  }
  if (result.severityCounts) lines.push(`- Findings: high=${result.severityCounts.high}, medium=${result.severityCounts.medium}, low=${result.severityCounts.low}`);
  if (result.findings?.length) {
    lines.push('', '| Severity | Rule | File | Line |', '| --- | --- | --- | --- |');
    for (const f of result.findings.slice(0, 20)) {
      lines.push(`| ${markdown(f.severity)} | ${markdown(f.ruleId)} | ${markdown(f.path)} | ${markdown(f.line)} |`);
    }
    if (result.findings.length > 20) lines.push('', 'Showing the first 20 findings. Retrieve the full report through the authenticated API.');
  }
  lines.push('', 'Source snippets and API credentials are omitted.', '');
  await appendFile(filename, lines.join('\n'));
}

// Exit 0: passed; 1: completed with high-severity findings; 2: configuration/API/execution failure.
export async function run({ cwd = process.cwd(), env = process.env, log = console.log } = {}) {
  const result = {};
  let exitCode = 2;
  try {
    const config = await configuration(cwd, env);
    const files = await collectFiles(cwd, env.SCANNER_SCAN_DIR || '.');
    Object.assign(result, { repoId: config.repoId, commitSha: config.commitSha, fileCount: files.length });
    const body = JSON.stringify({ repoId: config.repoId, trigger: config.trigger, commitSha: config.commitSha, files });
    if (Buffer.byteLength(body, 'utf8') > 2 * MAX_BYTES) throw new Error('Serialized request exceeds the API body limit of 2 MiB.');
    const startedAt = Date.now();
    const deadline = startedAt + config.timeoutMs;
    const submitted = await request(config, deadline, '/scans', { method: 'POST', body });
    if (!SCAN_ID.test(submitted.scanId) || !STATUSES.has(submitted.status)) throw new Error('Invalid scan submission response.');
    result.scanId = submitted.scanId;
    log(JSON.stringify({ event: 'submitted', ...result }));

    let scan;
    for (;;) {
      scan = await request(config, deadline, `/scans/${result.scanId}`);
      if (scan.scanId !== result.scanId || scan.repoId !== config.repoId || scan.commitSha !== config.commitSha || !STATUSES.has(scan.status)) {
        throw new Error('Scan response has an invalid status or does not match the submitted repository and commit.');
      }
      result.status = scan.status;
      log(JSON.stringify({ scanId: result.scanId, status: scan.status }));
      if (TERMINAL.has(scan.status)) break;
      await sleep(Math.min(Date.now() - startedAt < 30_000 ? config.pollMs : config.slowPollMs, remaining(deadline)));
    }
    if (scan.status !== 'COMPLETED') throw new Error(`Scanner execution ended with ${scan.status}; the security check did not pass.`);
    validateCompleted(scan);
    Object.assign(result, { securityCheck: scan.securityCheck, severityCounts: scan.severityCounts });
    // Construct the report path locally so a server-provided URL cannot redirect the API key elsewhere.
    const report = await request(config, deadline, `/scans/${result.scanId}/report`);
    if (report.scanId !== result.scanId || report.repoId !== result.repoId || !Array.isArray(report.findings)) throw new Error('Invalid scan report.');
    result.findings = report.findings.map((f) => {
      if (!f || !['high', 'medium', 'low'].includes(f.severity) || typeof f.ruleId !== 'string' || typeof f.path !== 'string' || !Number.isSafeInteger(f.line) || f.line < 1) {
        throw new Error('Invalid finding in scan report.');
      }
      return { severity: f.severity, ruleId: f.ruleId, path: f.path, line: f.line };
    });
    const reportCounts = { high: 0, medium: 0, low: 0 };
    for (const finding of result.findings) reportCounts[finding.severity] += 1;
    if (Object.keys(reportCounts).some((level) => reportCounts[level] !== scan.severityCounts[level])) {
      throw new Error('Report findings do not match the scan severity counts.');
    }
    exitCode = scan.securityCheck === 'PASS' ? 0 : 1;
    result.message = exitCode === 0 ? 'PASS: scan completed with no high-severity findings.' : 'FAIL: scan completed with high-severity findings.';
  } catch (error) {
    const message = env.SCANNER_API_KEY ? error.message.replaceAll(env.SCANNER_API_KEY, '[REDACTED]') : error.message;
    result.message = `ERROR: ${message}`;
  }
  log(JSON.stringify(result));
  try { await writeSummary(env.GITHUB_STEP_SUMMARY, result); }
  catch { log('Could not write the GitHub job summary.'); return 2; }
  return exitCode;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await run();
}
