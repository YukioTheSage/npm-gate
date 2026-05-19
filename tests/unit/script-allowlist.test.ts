import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import {
  applyScriptAllowlist,
  loadScriptAllowlist,
  ScriptAllowlist,
  hashScriptCommand
} from '../../src/policy/script-allowlist.js';
import type { RiskSignal } from '../../src/core/types.js';

describe('script allowlist', () => {
  const script = { name: 'postinstall', command: 'node build-native.js' };

  test('matches only exact package, version, script command hash, integrity, and justification', () => {
    const allowlist = new ScriptAllowlist([
      {
        package: 'native-fixture',
        version: '1.0.0',
        script: 'postinstall',
        commandSha256: hashScriptCommand(script.command),
        integrity: 'sha512-good',
        justification: 'SEC-10 reviewed native build script'
      }
    ]);

    const result = allowlist.authorize({
      packageName: 'native-fixture',
      version: '1.0.0',
      script,
      integrity: 'sha512-good',
      now: new Date('2026-05-15T00:00:00.000Z')
    });

    expect(result.allowed).toBe(true);
    expect(result.entry?.justification).toContain('SEC-10');
  });

  test('rejects broad or stale entries and explains near misses', () => {
    const allowlist = new ScriptAllowlist([
      {
        package: 'native-fixture',
        version: '*',
        script: 'postinstall',
        commandSha256: hashScriptCommand(script.command),
        justification: 'broad package allow is unsafe'
      },
      {
        package: 'native-fixture',
        version: '1.0.0',
        script: 'postinstall',
        commandSha256: hashScriptCommand('node old.js'),
        integrity: 'sha512-good',
        justification: 'old script',
        expiresAt: '2025-01-01T00:00:00.000Z'
      }
    ]);

    const result = allowlist.authorize({
      packageName: 'native-fixture',
      version: '1.0.1',
      script,
      integrity: 'sha512-changed',
      now: new Date('2026-05-15T00:00:00.000Z')
    });

    expect(result.allowed).toBe(false);
    expect(result.failures.map((failure) => failure.reason)).toEqual(
      expect.arrayContaining([
        'version must be exact',
        'version mismatch',
        'script command hash mismatch',
        'integrity mismatch',
        'entry expired'
      ])
    );
  });

  test('requires a non-empty justification', () => {
    const allowlist = new ScriptAllowlist([
      {
        package: 'native-fixture',
        version: '1.0.0',
        script: 'postinstall',
        commandSha256: hashScriptCommand(script.command),
        justification: ''
      }
    ]);

    const result = allowlist.authorize({
      packageName: 'native-fixture',
      version: '1.0.0',
      script,
      now: new Date('2026-05-15T00:00:00.000Z')
    });

    expect(result.allowed).toBe(false);
    expect(result.failures.map((failure) => failure.reason)).toContain('missing justification');
  });

  test('loads script allowlist entries from all supported file shapes', async () => {
    for (const key of ['scripts', 'allowlist', 'entries'] as const) {
      const cwd = await mkdtemp(join(tmpdir(), `npm-gate-script-allowlist-${key}-`));
      await mkdir(join(cwd, '.npm-gate'), { recursive: true });
      await writeFile(
        join(cwd, '.npm-gate', 'script-allowlist.json'),
        JSON.stringify({
          [key]: [
            {
              package: 'native-fixture',
              version: '1.0.0',
              script: 'postinstall',
              commandSha256: hashScriptCommand(script.command),
              justification: `SEC-${key} reviewed`
            }
          ]
        })
      );

      await expect(loadScriptAllowlist(cwd)).resolves.toMatchObject({
        entries: [
          expect.objectContaining({
            package: 'native-fixture',
            justification: `SEC-${key} reviewed`
          })
        ]
      });
    }
  });

  test('returns an empty script allowlist when no file exists', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-script-allowlist-empty-'));

    await expect(loadScriptAllowlist(cwd)).resolves.toMatchObject({ entries: [] });
  });

  test('applies exact script allowlist matches and records allowlist evidence', () => {
    const signal = lifecycleSignal(script);
    const entry = {
      package: 'native-fixture',
      version: '1.0.0',
      script: 'postinstall',
      commandSha256: hashScriptCommand(script.command),
      integrity: 'sha512-good',
      justification: 'SEC-10 reviewed native build script'
    };

    const result = applyScriptAllowlist({
      signals: [signal],
      allowlist: new ScriptAllowlist([entry]),
      packageName: 'native-fixture',
      version: '1.0.0',
      integrity: 'sha512-good',
      now: new Date('2026-05-15T00:00:00.000Z')
    });

    expect(result.used).toEqual([entry]);
    expect(result.signals).toEqual([
      expect.objectContaining({
        id: 'script-allowlist-match',
        evidence: [
          expect.objectContaining({
            value: expect.objectContaining({
              package: 'native-fixture',
              justification: 'SEC-10 reviewed native build script'
            })
          })
        ]
      })
    ]);
  });

  test('requires tarball SHA-256 when the allowlist entry pins it', () => {
    const entry = {
      package: 'native-fixture',
      version: '1.0.0',
      script: 'postinstall',
      commandSha256: hashScriptCommand(script.command),
      integrity: 'sha512-good',
      tarballSha256: 'tarball-good',
      justification: 'SEC-10 reviewed native build script'
    };

    const mismatched = applyScriptAllowlist({
      signals: [lifecycleSignal(script)],
      allowlist: new ScriptAllowlist([entry]),
      packageName: 'native-fixture',
      version: '1.0.0',
      integrity: 'sha512-good',
      tarballSha256: 'tarball-changed'
    });
    const matched = applyScriptAllowlist({
      signals: [lifecycleSignal(script)],
      allowlist: new ScriptAllowlist([entry]),
      packageName: 'native-fixture',
      version: '1.0.0',
      integrity: 'sha512-good',
      tarballSha256: 'tarball-good'
    });

    expect(mismatched.used).toEqual([]);
    expect(mismatched.failures.map((failure) => failure.reason)).toContain(
      'tarball hash mismatch'
    );
    expect(matched.used).toEqual([entry]);
  });

  test('keeps lifecycle signals when evidence is missing or allowlist matching fails', () => {
    const signalWithoutScript: RiskSignal = {
      ...lifecycleSignal(script),
      evidence: [{ type: 'lifecycle-script', message: 'missing structured value' }]
    };
    const mismatched = applyScriptAllowlist({
      signals: [lifecycleSignal(script)],
      allowlist: new ScriptAllowlist([
        {
          package: 'native-fixture',
          version: '1.0.0',
          script: 'postinstall',
          commandSha256: hashScriptCommand('node old.js'),
          justification: 'SEC-10 old command'
        }
      ]),
      packageName: 'native-fixture',
      version: '1.0.0',
      now: new Date('2026-05-15T00:00:00.000Z')
    });
    const missingEvidence = applyScriptAllowlist({
      signals: [signalWithoutScript],
      allowlist: new ScriptAllowlist([]),
      packageName: 'native-fixture',
      version: '1.0.0'
    });

    expect(missingEvidence.signals).toEqual([signalWithoutScript]);
    expect(mismatched.used).toEqual([]);
    expect(mismatched.failures.map((failure) => failure.reason)).toContain(
      'script command hash mismatch'
    );
    expect(mismatched.signals.map((signal) => signal.id)).toEqual([
      'lifecycle-script',
      'script-allowlist-mismatch'
    ]);
  });

  test('passes through non-lifecycle signals unchanged', () => {
    const signal: RiskSignal = {
      id: 'missing-repository-metadata',
      score: 8,
      severity: 'low',
      riskCategory: 'artifact_diff_risk',
      message: 'Package has no obvious source repository metadata'
    };

    const result = applyScriptAllowlist({
      signals: [signal],
      allowlist: new ScriptAllowlist([]),
      packageName: 'native-fixture',
      version: '1.0.0'
    });

    expect(result.signals).toEqual([signal]);
    expect(result.used).toEqual([]);
    expect(result.failures).toEqual([]);
  });
});

function lifecycleSignal(script: { name: string; command: string }): RiskSignal {
  return {
    id: 'lifecycle-script',
    score: 70,
    severity: 'high',
    riskCategory: 'lifecycle_script_risk',
    message: `Lifecycle script detected: ${script.name}`,
    evidence: [{ type: 'lifecycle-script', message: script.name, value: script }],
    remediation: ['Review script before install.'],
    canOverride: true
  };
}
