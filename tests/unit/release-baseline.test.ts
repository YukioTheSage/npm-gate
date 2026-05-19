import { describe, expect, test } from 'vitest';
import type { PackageFinding, ScanReport } from '../../src/core/types.js';
import {
  applyReleaseBaseline,
  createReleaseBaselineFromReport,
  type ReleaseBaseline
} from '../../src/policy/release-baseline.js';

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

function baseline(overrides: Partial<ReleaseBaseline['entries'][number]> = {}): ReleaseBaseline {
  return {
    entries: [
      {
        package: 'commander',
        version: '14.0.3',
        findingId: 'obfuscated-code-pattern:commander@14.0.3',
        tarballSha256: 'sha256-fixture',
        matchedSignals: ['new-package-name-ci', 'obfuscated-code-pattern'],
        reason: 'BETA-2026 reviewed current dependency artifact',
        reviewedAt: '2026-05-19T00:00:00.000Z',
        reviewedBy: 'security',
        expiresAt: '2026-06-18T00:00:00.000Z',
        ...overrides
      }
    ]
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

describe('release baseline', () => {
  test('suppresses exact reviewed package artifact findings', () => {
    const [suppressed] = applyReleaseBaseline(
      [finding()],
      baseline(),
      new Date('2026-05-20T00:00:00.000Z')
    );

    expect(suppressed.suppressed).toEqual({
      reason: 'BETA-2026 reviewed current dependency artifact',
      exceptionId: 'release-baseline:obfuscated-code-pattern:commander@14.0.3',
      expiresAt: '2026-06-18T00:00:00.000Z'
    });
  });

  test('does not suppress changed or expired artifact findings', () => {
    const now = new Date('2026-05-20T00:00:00.000Z');
    const changedVersion = applyReleaseBaseline([finding({ version: '14.0.4' })], baseline(), now);
    const changedFinding = applyReleaseBaseline(
      [finding({ id: 'new-package-name-ci:commander@14.0.3' })],
      baseline(),
      now
    );
    const changedHash = applyReleaseBaseline(
      [finding({ tarballSha256: 'sha256-changed' })],
      baseline(),
      now
    );
    const extraSignal = applyReleaseBaseline(
      [finding({ matchedSignals: ['new-package-name-ci', 'obfuscated-code-pattern', 'extra'] })],
      baseline(),
      now
    );
    const expired = applyReleaseBaseline(
      [finding()],
      baseline({ expiresAt: '2026-05-01T00:00:00.000Z' }),
      now
    );

    expect(changedVersion[0].suppressed).toBeUndefined();
    expect(changedFinding[0].suppressed).toBeUndefined();
    expect(changedHash[0].suppressed).toBeUndefined();
    expect(extraSignal[0].suppressed).toBeUndefined();
    expect(expired[0].suppressed).toBeUndefined();
  });

  test('creates deterministic baseline entries from baselineable report findings', () => {
    const created = createReleaseBaselineFromReport(report([finding()]), {
      reason: 'BETA-2026 reviewed current dependency artifact',
      reviewedBy: 'security',
      now: new Date('2026-05-19T00:00:00.000Z'),
      expiresInDays: 30
    });

    expect(created).toEqual(baseline());
  });

  test('rejects non-artifact and unsuppressible block findings', () => {
    const projectFinding = finding({
      id: 'project-cdn-latest:project:runtime-sources@unknown',
      package: 'project:runtime-sources',
      version: undefined,
      tarballSha256: undefined,
      matchedSignals: ['project-cdn-latest']
    });
    const integrityFinding = finding({
      id: 'registry-tarball-integrity-mismatch:commander@14.0.3',
      matchedSignals: ['registry-tarball-integrity-mismatch']
    });

    expect(() =>
      createReleaseBaselineFromReport(report([projectFinding]), {
        reason: 'reviewed',
        reviewedBy: 'security',
        now: new Date('2026-05-19T00:00:00.000Z'),
        expiresInDays: 30
      })
    ).toThrow(/not baselineable/i);
    expect(() =>
      createReleaseBaselineFromReport(report([integrityFinding]), {
        reason: 'reviewed',
        reviewedBy: 'security',
        now: new Date('2026-05-19T00:00:00.000Z'),
        expiresInDays: 30
      })
    ).toThrow(/not baselineable/i);
  });
});
