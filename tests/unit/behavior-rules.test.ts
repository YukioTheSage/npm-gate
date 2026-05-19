import { describe, expect, test } from 'vitest';
import { manifestBehaviorSignals } from '../../src/analyzers/behavior-rules.js';

describe('manifest behavior rules', () => {
  test('flags git dependencies across manifest dependency sections', () => {
    const signals = manifestBehaviorSignals({
      name: 'fixture',
      version: '1.0.0',
      repository: { type: 'git', url: 'https://example.test/fixture.git' },
      dependencies: { direct: 'github:owner/direct#main' },
      optionalDependencies: { optional: 'git+https://github.com/owner/optional.git' }
    });

    expect(signals).toEqual([
      expect.objectContaining({
        id: 'git-dependency',
        severity: 'high',
        evidence: expect.arrayContaining([
          expect.objectContaining({
            message: 'dependencies.direct uses github:owner/direct#main'
          }),
          expect.objectContaining({
            message: 'optionalDependencies.optional uses git+https://github.com/owner/optional.git'
          })
        ])
      })
    ]);
  });

  test('flags packages without repository metadata', () => {
    const signals = manifestBehaviorSignals({
      name: 'fixture',
      version: '1.0.0'
    });

    expect(signals).toEqual([
      expect.objectContaining({
        id: 'missing-repository-metadata',
        severity: 'low',
        canOverride: true
      })
    ]);
  });

  test('does not emit behavior signals for a clean registry manifest', () => {
    expect(
      manifestBehaviorSignals({
        name: 'fixture',
        version: '1.0.0',
        repository: { type: 'git', url: 'https://example.test/fixture.git' },
        dependencies: { leftpad: '^1.0.0' }
      })
    ).toEqual([]);
  });
});
