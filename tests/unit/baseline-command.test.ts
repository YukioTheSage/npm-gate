import { Command } from 'commander';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mkdtemp } from 'node:fs/promises';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import type { PackageFinding, ScanReport } from '../../src/core/types.js';

const { registerBaselineCommand } = await import('../../src/cli/commands/baseline.js');

const originalCwd = process.cwd();

function makeProgram(): Command {
  const program = new Command();
  program.exitOverride();
  registerBaselineCommand(program);
  return program;
}

function finding(overrides: Partial<PackageFinding> = {}): PackageFinding {
  return {
    id: 'obfuscated-code-pattern:commander@14.0.3',
    package: 'commander',
    version: '14.0.3',
    decision: 'block',
    severity: 'critical',
    score: 100,
    reasons: ['reviewed artifact risk'],
    evidence: [{ type: 'sha256', message: 'Package tarball hash', value: 'sha256-fixture' }],
    remediation: ['review'],
    canOverride: false,
    matchedSignals: ['new-package-name-ci', 'obfuscated-code-pattern'],
    tarballSha256: 'sha256-fixture',
    ...overrides
  };
}

function report(findings: PackageFinding[]): ScanReport {
  return {
    startedAt: '2026-05-19T00:00:00.000Z',
    toolVersion: '0.1.0',
    mode: 'ci',
    policyMode: 'strict',
    configSource: 'default',
    findings,
    summary: { allow: 0, warn: 0, block: findings.length, suppressed: 0 }
  };
}

describe('baseline command', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-05-19T00:00:00.000Z'));
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    process.chdir(originalCwd);
  });

  test('creates default release baseline with a 30 day expiry', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-baseline-command-'));
    const reportPath = join(cwd, 'release-audit.json');
    await writeFile(reportPath, JSON.stringify(report([finding()])));
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    process.chdir(cwd);

    await makeProgram().parseAsync(
      ['baseline', 'create', '--from-report', reportPath, '--reason', 'BETA-2026 reviewed'],
      { from: 'user' }
    );

    const baseline = JSON.parse(
      await readFile(join(cwd, '.npm-gate', 'release-baseline.json'), 'utf8')
    );
    expect(baseline.entries).toEqual([
      expect.objectContaining({
        package: 'commander',
        version: '14.0.3',
        findingId: 'obfuscated-code-pattern:commander@14.0.3',
        tarballSha256: 'sha256-fixture',
        matchedSignals: ['new-package-name-ci', 'obfuscated-code-pattern'],
        reason: 'BETA-2026 reviewed',
        reviewedAt: '2026-05-19T00:00:00.000Z',
        expiresAt: '2026-06-18T00:00:00.000Z'
      })
    ]);
    expect(process.stdout.write).toHaveBeenCalledWith(
      expect.stringContaining('.npm-gate')
    );
  });

  test('supports explicit expiry and output path', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-baseline-command-output-'));
    const reportPath = join(cwd, 'release-audit.json');
    const outputPath = join(cwd, 'security', 'release-baseline.json');
    await mkdir(join(cwd, 'security'), { recursive: true });
    await writeFile(reportPath, JSON.stringify(report([finding()])));
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    await makeProgram().parseAsync(
      [
        'baseline',
        'create',
        '--from-report',
        reportPath,
        '--reason',
        'BETA-2026 reviewed',
        '--expires-at',
        '2026-07-01T00:00:00.000Z',
        '--output',
        outputPath
      ],
      { from: 'user' }
    );

    const baseline = JSON.parse(await readFile(outputPath, 'utf8'));
    expect(baseline.entries[0].expiresAt).toBe('2026-07-01T00:00:00.000Z');
  });

  test('rejects invalid expiry values and non-baselineable reports', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-baseline-command-reject-'));
    const reportPath = join(cwd, 'release-audit.json');
    await writeFile(
      reportPath,
      JSON.stringify(
        report([
          finding({
            id: 'project-cdn-latest:project:runtime-sources@unknown',
            package: 'project:runtime-sources',
            version: undefined,
            tarballSha256: undefined,
            matchedSignals: ['project-cdn-latest']
          })
        ])
      )
    );

    await expect(
      makeProgram().parseAsync(
        ['baseline', 'create', '--from-report', reportPath, '--reason', 'reviewed'],
        { from: 'user' }
      )
    ).rejects.toThrow(/not baselineable/i);

    await expect(
      makeProgram().parseAsync(
        [
          'baseline',
          'create',
          '--from-report',
          reportPath,
          '--reason',
          'reviewed',
          '--expires-at',
          'not-a-date'
        ],
        { from: 'user' }
      )
    ).rejects.toThrow(/expires-at must be a valid ISO date/i);
  });
});
