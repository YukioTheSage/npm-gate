import { Command } from 'commander';
import { afterEach, describe, expect, test, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  scanProject: vi.fn(),
  renderConsoleReport: vi.fn(() => 'console report\n')
}));

vi.mock('../../src/core/engine.js', () => ({
  scanProject: mocks.scanProject
}));

vi.mock('../../src/reporting/console-reporter.js', () => ({
  renderConsoleReport: mocks.renderConsoleReport
}));

const { registerCiCommand } = await import('../../src/cli/commands/ci.js');

function makeProgram(): Command {
  const program = new Command();
  program.exitOverride();
  registerCiCommand(program);
  return program;
}

describe('ci command', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    mocks.scanProject.mockReset();
    mocks.renderConsoleReport.mockClear();
    process.exitCode = undefined;
    delete process.env.NPM_GATE_MODE;
  });

  test('runs production-grade scan without delegating to npm ci', async () => {
    mocks.scanProject.mockResolvedValue({
      startedAt: '2026-05-14T00:00:00.000Z',
      toolVersion: '0.1.0',
      mode: 'ci',
      configSource: 'default',
      findings: [
        {
          id: 'clean:fixture@1.0.0',
          package: 'fixture',
          version: '1.0.0',
          decision: 'allow',
          severity: 'info',
          score: 0,
          reasons: ['No policy issues detected'],
          evidence: [],
          remediation: [],
          canOverride: false
        }
      ],
      summary: { allow: 1, warn: 0, block: 0, suppressed: 0 }
    });
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    await makeProgram().parseAsync(['ci', '--json'], { from: 'user' });

    expect(mocks.scanProject).toHaveBeenCalledWith(
      expect.objectContaining({
        env: expect.objectContaining({ NPM_GATE_MODE: 'ci' }),
        strict: true,
        production: true,
        policyMode: 'strict'
      })
    );
    expect(process.exitCode).toBe(0);
  });

  test('release audit enables deep transitive tarball inspection', async () => {
    mocks.scanProject.mockResolvedValue({
      startedAt: '2026-05-14T00:00:00.000Z',
      toolVersion: '0.1.0',
      mode: 'ci',
      policyMode: 'strict',
      configSource: 'default',
      findings: [],
      summary: { allow: 0, warn: 0, block: 0, suppressed: 0 }
    });
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    await makeProgram().parseAsync(['ci', '--release-audit', '--json'], { from: 'user' });

    expect(mocks.scanProject).toHaveBeenCalledWith(
      expect.objectContaining({
        analyzeTarballs: true,
        deepTarballInspection: true,
        production: true,
        policyMode: 'strict'
      })
    );
    expect(process.exitCode).toBe(0);
  });

  test('release audit forwards CLI audit timeout and progress reporter', async () => {
    mocks.scanProject.mockResolvedValue({
      startedAt: '2026-05-14T00:00:00.000Z',
      toolVersion: '0.1.0',
      mode: 'ci',
      policyMode: 'strict',
      configSource: 'default',
      findings: [],
      summary: { allow: 0, warn: 0, block: 0, suppressed: 0 }
    });
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);

    await makeProgram().parseAsync(
      ['ci', '--release-audit', '--json', '--audit-timeout-ms', '1234', '--progress'],
      { from: 'user' }
    );

    const scanOptions = mocks.scanProject.mock.calls[0]?.[0];
    expect(scanOptions).toEqual(
      expect.objectContaining({
        auditTimeoutMs: 1234,
        onProgress: expect.any(Function)
      })
    );

    scanOptions.onProgress({
      stage: 'registry-metadata',
      packageName: 'fixture',
      version: '1.0.0',
      elapsedMs: 42
    });

    expect(stderr).toHaveBeenCalledWith(
      expect.stringContaining('registry-metadata fixture@1.0.0 42ms')
    );
  });

  test('release audit uses env audit timeout fallback and default release budget', async () => {
    mocks.scanProject.mockResolvedValue({
      startedAt: '2026-05-14T00:00:00.000Z',
      toolVersion: '0.1.0',
      mode: 'ci',
      policyMode: 'strict',
      configSource: 'default',
      findings: [],
      summary: { allow: 0, warn: 0, block: 0, suppressed: 0 }
    });
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    process.env.NPM_GATE_AUDIT_TIMEOUT_MS = '5678';
    await makeProgram().parseAsync(['ci', '--json'], { from: 'user' });
    expect(mocks.scanProject.mock.calls[0]?.[0].auditTimeoutMs).toBe(5678);

    delete process.env.NPM_GATE_AUDIT_TIMEOUT_MS;
    mocks.scanProject.mockClear();
    await makeProgram().parseAsync(['ci', '--release-audit', '--json'], { from: 'user' });
    expect(mocks.scanProject.mock.calls[0]?.[0].auditTimeoutMs).toBe(300_000);
  });

  test('rejects invalid audit timeout values before scanning', async () => {
    mocks.scanProject.mockResolvedValue({
      startedAt: '2026-05-14T00:00:00.000Z',
      toolVersion: '0.1.0',
      mode: 'ci',
      configSource: 'default',
      findings: [],
      summary: { allow: 0, warn: 0, block: 0, suppressed: 0 }
    });

    await expect(
      makeProgram().parseAsync(['ci', '--audit-timeout-ms', '0'], { from: 'user' })
    ).rejects.toThrow(/audit-timeout-ms must be a positive integer/i);
    expect(mocks.scanProject).not.toHaveBeenCalled();
  });

  test('passes pnpm and yarn lockfile baselines into project scan', async () => {
    mocks.scanProject.mockResolvedValue({
      startedAt: '2026-05-14T00:00:00.000Z',
      toolVersion: '0.1.0',
      mode: 'ci',
      policyMode: 'strict',
      configSource: 'default',
      findings: [],
      summary: { allow: 0, warn: 0, block: 0, suppressed: 0 }
    });
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    await makeProgram().parseAsync(
      [
        'ci',
        '--previous-pnpm-lock',
        '../baseline/pnpm-lock.yaml',
        '--previous-yarn-lock',
        '../baseline/yarn.lock',
        '--json'
      ],
      { from: 'user' }
    );

    expect(mocks.scanProject).toHaveBeenCalledWith(
      expect.objectContaining({
        previousPnpmLockPath: '../baseline/pnpm-lock.yaml',
        previousYarnLockPath: '../baseline/yarn.lock'
      })
    );
  });
});
