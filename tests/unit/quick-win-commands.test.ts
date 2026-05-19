import { Command } from 'commander';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  defaultConfigJson: vi.fn(() => '{\n  "mode": "warn"\n}\n'),
  evaluatePackages: vi.fn(),
  loadConfig: vi.fn(),
  pathExists: vi.fn(),
  renderConsoleReport: vi.fn(() => 'console report\n'),
  scanProject: vi.fn(),
  createSarifReport: vi.fn(() => ({ version: '2.1.0', runs: [] })),
  writeAllowlistEntry: vi.fn(),
  writeFile: vi.fn()
}));

vi.mock('node:fs/promises', () => ({
  writeFile: mocks.writeFile
}));

vi.mock('../../src/config/config-loader.js', () => ({
  defaultConfigJson: mocks.defaultConfigJson,
  loadConfig: mocks.loadConfig
}));

vi.mock('../../src/core/engine.js', () => ({
  evaluatePackages: mocks.evaluatePackages,
  scanProject: mocks.scanProject
}));

vi.mock('../../src/policy/allowlist.js', () => ({
  writeAllowlistEntry: mocks.writeAllowlistEntry
}));

vi.mock('../../src/reporting/console-reporter.js', () => ({
  renderConsoleReport: mocks.renderConsoleReport
}));

vi.mock('../../src/reporting/sarif-reporter.js', () => ({
  createSarifReport: mocks.createSarifReport
}));

vi.mock('../../src/utils/fs.js', () => ({
  pathExists: mocks.pathExists
}));

const { registerAllowCommand } = await import('../../src/cli/commands/allow.js');
const { registerDoctorCommand } = await import('../../src/cli/commands/doctor.js');
const { registerConfigCommand, registerPolicyCommand } =
  await import('../../src/cli/commands/policy.js');
const { registerScanCommand } = await import('../../src/cli/commands/scan.js');

function makeProgram(register: (program: Command) => void): Command {
  const program = new Command();
  program.exitOverride();
  register(program);
  return program;
}

function makeReport(findings: unknown[] = []) {
  return {
    startedAt: '2026-05-14T00:00:00.000Z',
    toolVersion: '0.1.0',
    mode: 'warn',
    policyMode: 'balanced',
    configSource: 'default',
    findings,
    summary: { allow: 0, warn: 0, block: 0, suppressed: 0 }
  };
}

describe('quick-win CLI command coverage', () => {
  beforeEach(() => {
    mocks.defaultConfigJson.mockClear();
    mocks.evaluatePackages.mockReset();
    mocks.loadConfig.mockReset();
    mocks.pathExists.mockReset();
    mocks.renderConsoleReport.mockClear();
    mocks.scanProject.mockReset();
    mocks.createSarifReport.mockClear();
    mocks.writeAllowlistEntry.mockReset();
    mocks.writeFile.mockReset();
    process.exitCode = undefined;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    process.exitCode = undefined;
  });

  test('allow command writes a justified registry allowlist entry', async () => {
    mocks.writeAllowlistEntry.mockResolvedValue(undefined);
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    await makeProgram(registerAllowCommand).parseAsync(
      ['allow', 'left-pad@1.3.0', '--reason', 'SEC-123'],
      { from: 'user' }
    );

    expect(mocks.writeAllowlistEntry).toHaveBeenCalledWith(
      process.cwd(),
      expect.objectContaining({
        package: 'left-pad',
        version: '1.3.0',
        reason: 'SEC-123',
        addedBy: expect.any(String),
        addedAt: expect.any(String)
      })
    );
    expect(process.stdout.write).toHaveBeenCalledWith('Allowlisted left-pad@1.3.0\n');
  });

  test('allow command rejects non-registry package references', async () => {
    await expect(
      makeProgram(registerAllowCommand).parseAsync(
        ['allow', './fixture.tgz', '--reason', 'SEC-123'],
        {
          from: 'user'
        }
      )
    ).rejects.toThrow('allow expects a registry package reference');
    expect(mocks.writeAllowlistEntry).not.toHaveBeenCalled();
  });

  test('doctor command prints resolved environment status without credentials', async () => {
    mocks.loadConfig.mockResolvedValue({
      mode: 'warn',
      source: 'project',
      path: 'npm-gate.config.json'
    });
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    await makeProgram(registerDoctorCommand).parseAsync(['doctor'], { from: 'user' });

    expect(mocks.loadConfig).toHaveBeenCalledWith({ cwd: process.cwd(), env: process.env });
    expect(process.stdout.write).toHaveBeenCalledWith(
      expect.stringContaining('Credential logging: redacted')
    );
    expect(process.stdout.write).toHaveBeenCalledWith(expect.stringContaining('Mode: warn'));
  });

  test('policy init creates a default config when none exists', async () => {
    mocks.pathExists.mockResolvedValue(false);
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    await makeProgram(registerPolicyCommand).parseAsync(['policy', 'init'], { from: 'user' });

    const configPath = join(process.cwd(), 'npm-gate.config.json');
    expect(mocks.pathExists).toHaveBeenCalledWith(configPath);
    expect(mocks.writeFile).toHaveBeenCalledWith(configPath, '{\n  "mode": "warn"\n}\n', 'utf8');
    expect(process.stdout.write).toHaveBeenCalledWith(`Created ${configPath}\n`);
  });

  test('policy init fails closed when a config already exists', async () => {
    mocks.pathExists.mockResolvedValue(true);

    await expect(
      makeProgram(registerPolicyCommand).parseAsync(['policy', 'init'], { from: 'user' })
    ).rejects.toThrow('already exists');
    expect(mocks.writeFile).not.toHaveBeenCalled();
  });

  test('policy explain can render JSON or console output for registry packages', async () => {
    mocks.evaluatePackages.mockResolvedValue(makeReport());
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    await makeProgram(registerPolicyCommand).parseAsync(
      ['policy', 'explain', 'left-pad@1.3.0', '--json'],
      {
        from: 'user'
      }
    );

    expect(mocks.evaluatePackages).toHaveBeenCalledWith(
      expect.objectContaining({
        cwd: process.cwd(),
        env: process.env,
        candidates: [
          expect.objectContaining({
            name: 'left-pad',
            requested: 'left-pad@1.3.0',
            spec: '1.3.0',
            source: 'cli'
          })
        ]
      })
    );
    expect(process.stdout.write).toHaveBeenCalledWith(expect.stringContaining('"findings": []'));

    await makeProgram(registerPolicyCommand).parseAsync(['policy', 'explain', 'left-pad@1.3.0'], {
      from: 'user'
    });

    expect(mocks.renderConsoleReport).toHaveBeenCalledWith(makeReport());
    expect(process.stdout.write).toHaveBeenCalledWith('console report\n');
  });

  test('config show prints the resolved configuration as JSON', async () => {
    mocks.loadConfig.mockResolvedValue({ mode: 'strict', source: 'default' });
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    await makeProgram((program) => registerConfigCommand(program)).parseAsync(['config', 'show'], {
      from: 'user'
    });

    expect(mocks.loadConfig).toHaveBeenCalledWith({ cwd: process.cwd(), env: process.env });
    expect(process.stdout.write).toHaveBeenCalledWith(expect.stringContaining('"mode": "strict"'));
  });

  test('scan command passes hardening options and emits JSON', async () => {
    mocks.scanProject.mockResolvedValue(makeReport());
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    await makeProgram(registerScanCommand).parseAsync(
      ['scan', '--json', '--strict', '--deep-tarballs', '--production', '--policy-mode', 'strict'],
      { from: 'user' }
    );

    expect(mocks.scanProject).toHaveBeenCalledWith(
      expect.objectContaining({
        cwd: process.cwd(),
        env: process.env,
        strict: true,
        policyMode: 'strict',
        production: true,
        analyzeTarballs: true,
        deepTarballInspection: true
      })
    );
    expect(process.stdout.write).toHaveBeenCalledWith(expect.stringContaining('"summary"'));
    expect(process.exitCode).toBe(0);
  });

  test('report command renders sarif, json, and console formats', async () => {
    mocks.scanProject.mockResolvedValue(makeReport());
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    await makeProgram(registerScanCommand).parseAsync(['report', '--format', 'sarif'], {
      from: 'user'
    });

    expect(mocks.createSarifReport).toHaveBeenCalledWith(makeReport());
    expect(process.stdout.write).toHaveBeenCalledWith(
      expect.stringContaining('"version": "2.1.0"')
    );

    await makeProgram(registerScanCommand).parseAsync(['report', '--format', 'json'], {
      from: 'user'
    });
    expect(process.stdout.write).toHaveBeenCalledWith(expect.stringContaining('"findings": []'));

    await makeProgram(registerScanCommand).parseAsync(['report'], { from: 'user' });
    expect(mocks.renderConsoleReport).toHaveBeenCalledWith(makeReport());
    expect(process.stdout.write).toHaveBeenCalledWith('console report\n');
  });
});
