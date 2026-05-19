import { describe, expect, test } from 'vitest';
import { GateError, ConfigError } from '../../src/utils/errors.js';
import { highestSeverity, severityOrder } from '../../src/policy/severity.js';
import { createSandboxPlan } from '../../src/sandbox/sandbox-plan.js';
import { renderSandboxPlan, runSandboxPlan } from '../../src/sandbox/sandbox-runner.js';

describe('quick-win helper coverage', () => {
  test('orders severities and returns the highest value', () => {
    expect(severityOrder).toEqual({
      info: 0,
      low: 1,
      medium: 2,
      high: 3,
      critical: 4
    });
    expect(highestSeverity(['low', 'critical', 'medium'])).toBe('critical');
    expect(highestSeverity([])).toBe('info');
  });

  test('creates and renders a static-only sandbox plan without execution', async () => {
    const plan = createSandboxPlan('left-pad', '1.3.0');

    expect(plan).toMatchObject({
      package: 'left-pad',
      version: '1.3.0',
      mode: 'static-only',
      willExecutePackageCode: false
    });
    expect(plan.wouldInspect).toContain('lifecycle scripts');
    expect(plan.notes.join(' ')).toContain('does not detonate package code');
    expect(renderSandboxPlan(plan)).toBe(`${JSON.stringify(plan, null, 2)}\n`);
    await expect(runSandboxPlan(plan)).resolves.toBe(plan);
  });

  test('exposes typed gate errors with stable exit codes', () => {
    const gateError = new GateError('blocked', 7);
    const configError = new ConfigError('invalid config');

    expect(gateError).toBeInstanceOf(Error);
    expect(gateError.name).toBe('GateError');
    expect(gateError.exitCode).toBe(7);
    expect(configError).toBeInstanceOf(GateError);
    expect(configError.name).toBe('ConfigError');
    expect(configError.exitCode).toBe(3);
  });
});
