import { EventEmitter } from 'node:events';
import { afterEach, describe, expect, test, vi } from 'vitest';
import {
  GitHubSourceVerifier,
  normalizeGitHubRepository,
  sourceVerificationSignals
} from '../../src/analyzers/source-verification-analyzer.js';
import type { SourceVerifier } from '../../src/core/types.js';

const verifier: SourceVerifier = {
  async resolveTagCommit(repository: string, tag: string) {
    if (repository === 'owner/pkg' && tag === 'v1.0.0') return 'abc123';
    if (repository === 'owner/pkg' && tag === 'v1.0.1') return 'def456';
    return undefined;
  },
  async hasCommit(repository: string, commit: string) {
    return repository === 'owner/pkg' && ['abc123', 'def456'].includes(commit);
  },
  async fetchFile(repository: string, ref: string, path: string) {
    if (repository !== 'owner/pkg' || ref !== 'abc123' || path !== 'package.json') {
      return undefined;
    }
    return JSON.stringify({
      name: 'pkg',
      version: '1.0.0',
      scripts: { test: 'vitest' },
      dependencies: { leftpad: '1.0.0' },
      repository: { type: 'git', url: 'https://github.com/owner/pkg.git' }
    });
  }
};

describe('source verification analyzer', () => {
  afterEach(() => {
    vi.doUnmock('node:https');
    vi.restoreAllMocks();
  });

  test('normalizes supported GitHub repository forms', () => {
    expect(normalizeGitHubRepository('owner/pkg')).toBe('owner/pkg');
    expect(normalizeGitHubRepository('https://github.com/owner/pkg')).toBe('owner/pkg');
    expect(normalizeGitHubRepository('https://github.com/owner/pkg.git')).toBe('owner/pkg');
    expect(normalizeGitHubRepository('https://gitlab.com/owner/pkg')).toBeUndefined();
    expect(normalizeGitHubRepository('not a repository')).toBeUndefined();
  });

  test('reports unsupported configured source repositories', async () => {
    const signals = await sourceVerificationSignals({
      packageName: 'pkg',
      version: '1.0.0',
      rule: {
        package: 'pkg',
        repository: 'https://gitlab.com/owner/pkg',
        required: true
      },
      verifier
    });

    expect(signals).toEqual([
      expect.objectContaining({
        id: 'source-verification-unavailable',
        canOverride: false,
        manualReview: false
      })
    ]);
  });

  test('does not emit findings when configured tag and commit match', async () => {
    await expect(
      sourceVerificationSignals({
        packageName: 'pkg',
        version: '1.0.0',
        rule: {
          package: 'pkg',
          repository: 'https://github.com/owner/pkg.git',
          tagTemplate: 'v{version}',
          commit: 'abc123',
          required: true
        },
        verifier
      })
    ).resolves.toEqual([]);
  });

  test('does not require a commit when a configured tag resolves successfully', async () => {
    await expect(
      sourceVerificationSignals({
        packageName: 'pkg',
        version: '1.0.0',
        rule: {
          package: 'pkg',
          repository: 'owner/pkg',
          tagTemplate: 'v{version}',
          required: true
        },
        verifier
      })
    ).resolves.toEqual([]);
  });

  test('flags missing tags, missing commits, and tag commit mismatches', async () => {
    const missingTag = await sourceVerificationSignals({
      packageName: 'pkg',
      version: '9.9.9',
      rule: {
        package: 'pkg',
        repository: 'owner/pkg',
        tagTemplate: 'v{version}',
        required: true
      },
      verifier
    });
    const missingCommit = await sourceVerificationSignals({
      packageName: 'pkg',
      version: '1.0.0',
      rule: {
        package: 'pkg',
        repository: 'owner/pkg',
        commit: 'missing',
        required: true
      },
      verifier
    });
    const mismatch = await sourceVerificationSignals({
      packageName: 'pkg',
      version: '1.0.1',
      rule: {
        package: 'pkg',
        repository: 'owner/pkg',
        tagTemplate: 'v{version}',
        commit: 'abc123',
        required: true
      },
      verifier
    });

    expect(missingTag.map((signal) => signal.id)).toEqual(['source-tag-missing']);
    expect(missingCommit.map((signal) => signal.id)).toEqual(['source-commit-missing']);
    expect(mismatch.map((signal) => signal.id)).toEqual(['source-tag-commit-mismatch']);
    expect(mismatch[0]?.canOverride).toBe(false);
  });

  test('marks optional verification failures for manual review', async () => {
    const signals = await sourceVerificationSignals({
      packageName: 'pkg',
      version: '9.9.9',
      rule: {
        package: 'pkg',
        repository: 'owner/pkg',
        tagTemplate: 'v{version}',
        required: false
      },
      verifier
    });

    expect(signals[0]).toMatchObject({
      id: 'source-tag-missing',
      manualReview: true,
      canOverride: true
    });
  });

  test('reports source verification client failures without leaking transport details into decisions', async () => {
    const failingVerifier: SourceVerifier = {
      async resolveTagCommit() {
        throw new Error('rate limited');
      },
      async hasCommit() {
        return false;
      }
    };

    const signals = await sourceVerificationSignals({
      packageName: 'pkg',
      version: '1.0.0',
      rule: {
        package: 'pkg',
        repository: 'owner/pkg',
        tagTemplate: 'v{version}',
        required: true
      },
      verifier: failingVerifier
    });

    expect(signals[0]).toMatchObject({
      id: 'source-verification-unavailable',
      canOverride: false
    });
  });

  test('compares published manifest against configured source manifest', async () => {
    const signals = await sourceVerificationSignals({
      packageName: 'pkg',
      version: '1.0.0',
      currentManifest: {
        name: 'pkg',
        version: '1.0.0',
        scripts: { postinstall: 'node install.js' },
        dependencies: { leftpad: '1.0.0', unexpected: '9.9.9' },
        repository: { type: 'git', url: 'https://github.com/owner/pkg.git' }
      },
      rule: {
        package: 'pkg',
        repository: 'owner/pkg',
        tagTemplate: 'v{version}',
        commit: 'abc123',
        packageJsonPath: 'package.json',
        required: true
      },
      verifier
    });

    expect(signals).toEqual([
      expect.objectContaining({
        id: 'source-manifest-mismatch',
        canOverride: false,
        matchedSignals: expect.arrayContaining(['scripts', 'dependencies'])
      })
    ]);
  });

  test('reports missing and invalid configured source manifests', async () => {
    const missingManifestVerifier: SourceVerifier = {
      async resolveTagCommit() {
        return 'abc123';
      },
      async hasCommit() {
        return true;
      },
      async fetchFile() {
        return undefined;
      }
    };
    const invalidManifestVerifier: SourceVerifier = {
      async resolveTagCommit() {
        return 'abc123';
      },
      async hasCommit() {
        return true;
      },
      async fetchFile() {
        return '{ invalid json';
      }
    };

    const missing = await sourceVerificationSignals({
      packageName: 'pkg',
      version: '1.0.0',
      currentManifest: { name: 'pkg', version: '1.0.0' },
      rule: {
        package: 'pkg',
        repository: 'owner/pkg',
        tagTemplate: 'v{version}',
        packageJsonPath: 'packages/pkg/package.json',
        required: true
      },
      verifier: missingManifestVerifier
    });
    const invalid = await sourceVerificationSignals({
      packageName: 'pkg',
      version: '1.0.0',
      currentManifest: { name: 'pkg', version: '1.0.0' },
      rule: {
        package: 'pkg',
        repository: 'owner/pkg',
        tagTemplate: 'v{version}',
        required: false
      },
      verifier: invalidManifestVerifier
    });

    expect(missing[0]).toMatchObject({
      id: 'source-manifest-unavailable',
      canOverride: false
    });
    expect(missing[0]?.evidence?.[0]?.value).toMatchObject({
      packageJsonPath: 'packages/pkg/package.json'
    });
    expect(invalid[0]).toMatchObject({
      id: 'source-manifest-unavailable',
      canOverride: true,
      manualReview: true
    });
  });

  test('does not report manifest mismatches when source and published manifests match', async () => {
    const matchingVerifier: SourceVerifier = {
      async resolveTagCommit() {
        return 'abc123';
      },
      async hasCommit() {
        return true;
      },
      async fetchFile() {
        return JSON.stringify({
          name: 'pkg',
          version: '1.0.0',
          main: 'index.js',
          repository: { type: 'git', url: 'https://github.com/owner/pkg.git' },
          dependencies: { leftpad: '1.0.0' }
        });
      }
    };

    await expect(
      sourceVerificationSignals({
        packageName: 'pkg',
        version: '1.0.0',
        currentManifest: {
          name: 'pkg',
          version: '1.0.0',
          main: 'index.js',
          repository: { type: 'git', url: 'https://github.com/owner/pkg.git' },
          dependencies: { leftpad: '1.0.0' }
        },
        rule: {
          package: 'pkg',
          repository: 'owner/pkg',
          tagTemplate: 'v{version}',
          packageJsonPath: 'package.json',
          required: true
        },
        verifier: matchingVerifier
      })
    ).resolves.toEqual([]);
  });

  test('GitHubSourceVerifier resolves tags, commits, and base64 repository files', async () => {
    const responses = [
      { object: { type: 'tag', sha: 'tag-object-sha' } },
      { object: { type: 'commit', sha: 'commit-sha' } },
      {},
      {
        type: 'file',
        encoding: 'base64',
        content: Buffer.from('{"name":"pkg"}', 'utf8').toString('base64')
      }
    ];
    const requestMock = vi.fn((_options, callback: (response: EventEmitter) => void) => {
      const response = new EventEmitter() as EventEmitter & { statusCode?: number };
      response.statusCode = 200;
      const request = new EventEmitter() as EventEmitter & { end: () => void };
      request.end = () => {
        callback(response);
        response.emit('data', Buffer.from(JSON.stringify(responses.shift())));
        response.emit('end');
      };
      return request;
    });
    vi.doMock('node:https', () => ({ request: requestMock }));
    vi.resetModules();
    const { GitHubSourceVerifier: MockedGitHubSourceVerifier } =
      await import('../../src/analyzers/source-verification-analyzer.js');
    const githubVerifier = new MockedGitHubSourceVerifier();

    await expect(githubVerifier.resolveTagCommit('owner/pkg', 'v1.0.0')).resolves.toBe(
      'commit-sha'
    );
    await expect(githubVerifier.hasCommit('owner/pkg', 'commit-sha')).resolves.toBe(true);
    await expect(githubVerifier.fetchFile('owner/pkg', 'commit-sha', 'package.json')).resolves.toBe(
      '{"name":"pkg"}'
    );

    expect(requestMock).toHaveBeenCalledTimes(4);
  });

  test('GitHubSourceVerifier returns undefined for missing commits and unsupported content', async () => {
    const responses = [
      { statusCode: 404, body: { message: 'not found' } },
      { statusCode: 200, body: { type: 'dir' } }
    ];
    const requestMock = vi.fn((_options, callback: (response: EventEmitter) => void) => {
      const next = responses.shift()!;
      const response = new EventEmitter() as EventEmitter & { statusCode?: number };
      response.statusCode = next.statusCode;
      const request = new EventEmitter() as EventEmitter & { end: () => void };
      request.end = () => {
        callback(response);
        response.emit('data', Buffer.from(JSON.stringify(next.body)));
        response.emit('end');
      };
      return request;
    });
    vi.doMock('node:https', () => ({ request: requestMock }));
    vi.resetModules();
    const { GitHubSourceVerifier: MockedGitHubSourceVerifier } =
      await import('../../src/analyzers/source-verification-analyzer.js');
    const githubVerifier: GitHubSourceVerifier = new MockedGitHubSourceVerifier();

    await expect(githubVerifier.hasCommit('owner/pkg', 'missing')).resolves.toBe(false);
    await expect(githubVerifier.fetchFile('owner/pkg', 'main', 'packages/pkg.json')).resolves.toBe(
      undefined
    );
  });
});
