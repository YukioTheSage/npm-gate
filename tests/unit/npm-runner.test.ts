import { describe, expect, test, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  runPackageManager: vi.fn()
}));

vi.mock('../../src/wrappers/package-manager-runner.js', () => ({
  runPackageManager: mocks.runPackageManager
}));

const { runNpm } = await import('../../src/wrappers/npm-runner.js');

describe('npm runner wrapper', () => {
  test('delegates to the package-manager runner with npm selected', async () => {
    mocks.runPackageManager.mockResolvedValue(0);

    await expect(runNpm(['install', 'left-pad'], process.cwd())).resolves.toBe(0);

    expect(mocks.runPackageManager).toHaveBeenCalledWith(
      'npm',
      ['install', 'left-pad'],
      process.cwd()
    );
  });
});
