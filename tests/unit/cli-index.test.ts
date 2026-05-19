import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  registerAllowCommand: vi.fn(),
  registerAuditCommand: vi.fn(),
  registerBaselineCommand: vi.fn(),
  registerCiCommand: vi.fn(),
  registerConfigCommand: vi.fn(),
  registerDoctorCommand: vi.fn(),
  registerEmergencyCommand: vi.fn(),
  registerExplainCommand: vi.fn(),
  registerInstallCommands: vi.fn(),
  registerPolicyCommand: vi.fn(),
  registerScanCommand: vi.fn()
}));

vi.mock('../../src/cli/commands/allow.js', () => ({
  registerAllowCommand: mocks.registerAllowCommand
}));

vi.mock('../../src/cli/commands/audit.js', () => ({
  registerAuditCommand: mocks.registerAuditCommand
}));

vi.mock('../../src/cli/commands/baseline.js', () => ({
  registerBaselineCommand: mocks.registerBaselineCommand
}));

vi.mock('../../src/cli/commands/ci.js', () => ({
  registerCiCommand: mocks.registerCiCommand
}));

vi.mock('../../src/cli/commands/doctor.js', () => ({
  registerDoctorCommand: mocks.registerDoctorCommand
}));

vi.mock('../../src/cli/commands/emergency.js', () => ({
  registerEmergencyCommand: mocks.registerEmergencyCommand
}));

vi.mock('../../src/cli/commands/explain.js', () => ({
  registerExplainCommand: mocks.registerExplainCommand
}));

vi.mock('../../src/cli/commands/install.js', () => ({
  registerInstallCommands: mocks.registerInstallCommands
}));

vi.mock('../../src/cli/commands/policy.js', () => ({
  registerConfigCommand: mocks.registerConfigCommand,
  registerPolicyCommand: mocks.registerPolicyCommand
}));

vi.mock('../../src/cli/commands/scan.js', () => ({
  registerScanCommand: mocks.registerScanCommand
}));

describe('CLI entrypoint', () => {
  const originalArgv = process.argv;

  beforeEach(() => {
    vi.resetModules();
    Object.values(mocks).forEach((mock) => mock.mockClear());
    process.exitCode = undefined;
  });

  afterEach(() => {
    process.argv = originalArgv;
    vi.restoreAllMocks();
    process.exitCode = undefined;
  });

  test('registers all commands and exits cleanly for version output', async () => {
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    process.argv = ['node', 'npm-gate', '--version'];

    await import('../../src/cli/index.js');

    expect(mocks.registerInstallCommands).toHaveBeenCalledTimes(1);
    expect(mocks.registerCiCommand).toHaveBeenCalledTimes(1);
    expect(mocks.registerScanCommand).toHaveBeenCalledTimes(1);
    expect(mocks.registerPolicyCommand).toHaveBeenCalledTimes(1);
    expect(mocks.registerAllowCommand).toHaveBeenCalledTimes(1);
    expect(mocks.registerBaselineCommand).toHaveBeenCalledTimes(1);
    expect(mocks.registerConfigCommand).toHaveBeenCalledTimes(1);
    expect(mocks.registerAuditCommand).toHaveBeenCalledTimes(1);
    expect(mocks.registerDoctorCommand).toHaveBeenCalledTimes(1);
    expect(mocks.registerExplainCommand).toHaveBeenCalledTimes(1);
    expect(mocks.registerEmergencyCommand).toHaveBeenCalledTimes(1);
    expect(process.exitCode).toBe(0);
  });

  test('maps command-line parser errors to a failing exit code', async () => {
    vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    process.argv = ['node', 'npm-gate', '--unknown'];

    await import('../../src/cli/index.js');

    expect(process.stderr.write).toHaveBeenCalledWith(expect.stringContaining('unknown option'));
    expect(process.exitCode).toBe(1);
  });
});
