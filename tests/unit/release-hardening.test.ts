import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import { verifyPublishedDependencyTree } from '../../scripts/verify-published-dependency-tree.mjs';

describe('published dependency tree verification', () => {
  test('rejects package metadata without shrinkwrap when runtime dependencies exist', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-release-deps-'));
    await writeFile(
      join(cwd, 'package.json'),
      JSON.stringify({ dependencies: { commander: '^14.0.3' } })
    );

    await expect(verifyPublishedDependencyTree(cwd)).rejects.toThrow(/npm-shrinkwrap.json/);
  });

  test('accepts exact shrinkwrap for runtime dependencies', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-release-deps-ok-'));
    await writeFile(
      join(cwd, 'package.json'),
      JSON.stringify({ dependencies: { commander: '^14.0.3' } })
    );
    await writeFile(
      join(cwd, 'npm-shrinkwrap.json'),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { commander: '^14.0.3' } },
          'node_modules/commander': { version: '14.0.3', integrity: 'sha512-fixture' }
        }
      })
    );

    await expect(verifyPublishedDependencyTree(cwd)).resolves.toBeUndefined();
  });

  test('declares beta release verification with the full release gate', async () => {
    const packageJson = JSON.parse(await readFile(join(process.cwd(), 'package.json'), 'utf8')) as {
      scripts?: Record<string, string>;
    };
    const script = await readFile(
      join(process.cwd(), 'scripts', 'beta-release-verify.mjs'),
      'utf8'
    );

    expect(packageJson.scripts?.['release:beta:verify']).toBe(
      'node scripts/beta-release-verify.mjs'
    );
    expect(script).toContain("'typecheck'");
    expect(script).toContain("'lint'");
    expect(script).toContain("'test'");
    expect(script).toContain("'build'");
    expect(script).toContain("'smoke:pack'");
    expect(script).toContain("'ci'");
    expect(script).toContain("'--release-audit'");
    expect(script).toContain("'--json'");
    expect(script).toContain("mkdtemp(join(tmpdir(), 'npm-gate-beta-release-'))");
  });

  test('declares sanitized environment for the release audit subprocess', async () => {
    const script = await readFile(
      join(process.cwd(), 'scripts', 'beta-release-verify.mjs'),
      'utf8'
    );

    expect(script).toContain('createReleaseAuditEnv');
    expect(script).toContain('GITHUB_ACTIONS');
    expect(script).toContain('SSH_AUTH_SOCK');
    expect(script).toContain('env: createReleaseAuditEnv(process.env)');
  });
});
