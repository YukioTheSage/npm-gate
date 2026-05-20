import { createWriteStream } from 'node:fs';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';

const checks = [
  ['pnpm', ['typecheck']],
  ['pnpm', ['lint']],
  ['pnpm', ['test']],
  ['pnpm', ['build']],
  ['pnpm', ['smoke:pack']]
];

const releaseAuditEnvBlocklist = [
  /^CI$/i,
  /^GITHUB_ACTIONS$/i,
  /^GITHUB_TOKEN$/i,
  /^GITHUB_.*TOKEN$/i,
  /^GH_TOKEN$/i,
  /^NPM_TOKEN$/i,
  /^NODE_AUTH_TOKEN$/i,
  /^CI_JOB_TOKEN$/i,
  /^SSH_AUTH_SOCK$/i,
  /^AWS_ACCESS_KEY_ID$/i,
  /^AWS_SECRET_ACCESS_KEY$/i,
  /^GOOGLE_APPLICATION_CREDENTIALS$/i,
  /^AZURE_CLIENT_SECRET$/i
];

function createReleaseAuditEnv(env) {
  const sanitized = { ...env };
  for (const key of Object.keys(sanitized)) {
    if (releaseAuditEnvBlocklist.some((pattern) => pattern.test(key))) {
      delete sanitized[key];
    }
  }
  return sanitized;
}

function commandText(command, args) {
  return [command, ...args].join(' ');
}

function run(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd: process.cwd(),
      env: options.env ?? process.env,
      shell: process.platform === 'win32',
      stdio: options.stdout ? ['ignore', 'pipe', 'inherit'] : 'inherit'
    });
    if (options.stdout && child.stdout) {
      child.stdout.pipe(options.stdout);
    }
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) {
        resolve();
        return;
      }
      reject(new Error(`${commandText(command, args)} exited with code ${code ?? 'unknown'}`));
    });
  });
}

for (const [command, args] of checks) {
  await run(command, args);
}

const reportDir = await mkdtemp(join(tmpdir(), 'npm-gate-beta-release-'));
const reportPath = join(reportDir, 'release-audit.json');
const report = createWriteStream(reportPath);
process.stderr.write(`Writing release audit report to ${reportPath}\n`);
try {
  await run(
    'node',
    [
      'dist/index.js',
      'ci',
      '--release-audit',
      '--json',
      '--audit-timeout-ms',
      process.env.NPM_GATE_AUDIT_TIMEOUT_MS ?? '300000'
    ],
    { stdout: report, env: createReleaseAuditEnv(process.env) }
  );
} finally {
  report.end();
  process.stderr.write(`Release audit report written to ${reportPath}\n`);
}
