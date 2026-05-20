import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { beforeEach, describe, expect, test, vi } from 'vitest';
import type { PackageMetadata } from '../../src/core/types.js';

const mocks = vi.hoisted(() => {
  const registryFetch = Object.assign(vi.fn(), { json: vi.fn() });
  return {
    registryFetch,
    registryFetchJson: registryFetch.json,
    ensureDir: vi.fn(),
    pathExists: vi.fn(),
    readFile: vi.fn(),
    writeFile: vi.fn(),
    rm: vi.fn()
  };
});

vi.mock('npm-registry-fetch', () => ({
  default: mocks.registryFetch
}));

vi.mock('node:fs/promises', () => ({
  readFile: mocks.readFile,
  writeFile: mocks.writeFile,
  rm: mocks.rm
}));

vi.mock('../../src/utils/fs.js', () => ({
  ensureDir: mocks.ensureDir,
  pathExists: mocks.pathExists
}));

const { NpmRegistryClient } = await import('../../src/registry/client.js');

const workspaceCwd = 'C:\\workspace';
const metadataCacheDir = join(workspaceCwd, '.npm-gate', 'cache', 'metadata');

function metadataCachePath(name: string): string {
  return join(metadataCacheDir, `${encodeURIComponent(name)}.json`);
}

function metadata(overrides: Partial<PackageMetadata> = {}): PackageMetadata {
  return {
    name: 'fixture',
    versions: {
      '1.0.0': { name: 'fixture', version: '1.0.0' },
      '1.2.0': { name: 'fixture', version: '1.2.0' },
      '2.0.0-beta.1': { name: 'fixture', version: '2.0.0-beta.1' }
    },
    'dist-tags': { latest: '1.2.0' },
    ...overrides
  };
}

function sri(buffer: Buffer): string {
  return `sha512-${createHash('sha512').update(buffer).digest('base64')}`;
}

describe('npm registry client', () => {
  beforeEach(() => {
    mocks.registryFetch.mockReset();
    mocks.registryFetchJson.mockReset();
    mocks.ensureDir.mockReset();
    mocks.ensureDir.mockResolvedValue(undefined);
    mocks.pathExists.mockReset();
    mocks.readFile.mockReset();
    mocks.writeFile.mockReset();
    mocks.writeFile.mockResolvedValue(undefined);
    mocks.rm.mockReset();
    mocks.rm.mockResolvedValue(undefined);
  });

  test('deduplicates concurrent metadata requests and writes successful responses to cache', async () => {
    const response = metadata();
    mocks.registryFetchJson.mockResolvedValue(response);
    const client = new NpmRegistryClient({
      cwd: workspaceCwd,
      registryUrl: 'https://registry.example/'
    });

    const [first, second] = await Promise.all([
      client.getPackageMetadata('@scope/pkg'),
      client.getPackageMetadata('@scope/pkg')
    ]);

    expect(first).toBe(response);
    expect(second).toBe(response);
    expect(mocks.registryFetchJson).toHaveBeenCalledTimes(1);
    expect(mocks.registryFetchJson).toHaveBeenCalledWith(
      '@scope%2Fpkg',
      expect.objectContaining({
        registry: 'https://registry.example/',
        retry: { retries: 2, factor: 2, minTimeout: 250, maxTimeout: 2_000 },
        timeout: 10_000
      })
    );
    expect(mocks.ensureDir).toHaveBeenCalledWith(metadataCacheDir);
    expect(mocks.writeFile).toHaveBeenCalledWith(
      metadataCachePath('@scope/pkg'),
      `${JSON.stringify(response, null, 2)}\n`,
      'utf8'
    );
  });

  test('falls back to cached metadata after registry failures', async () => {
    const cached = metadata({ name: 'cached' });
    mocks.registryFetchJson.mockRejectedValue(new Error('registry token npm_123 failed'));
    mocks.pathExists.mockResolvedValue(true);
    mocks.readFile.mockResolvedValue(JSON.stringify(cached));
    const client = new NpmRegistryClient({
      cwd: workspaceCwd,
      registryUrl: 'https://registry.example/'
    });

    await expect(client.getPackageMetadata('cached')).resolves.toEqual(cached);

    expect(mocks.pathExists).toHaveBeenCalledWith(metadataCachePath('cached'));
    expect(mocks.readFile).toHaveBeenCalledWith(metadataCachePath('cached'), 'utf8');
  });

  test('throws a redacted registry metadata error when no cache exists', async () => {
    mocks.registryFetchJson.mockRejectedValue(new Error('failed with NPM_TOKEN=secret-token'));
    mocks.pathExists.mockResolvedValue(false);
    const client = new NpmRegistryClient({
      cwd: workspaceCwd,
      registryUrl: 'https://registry.example/'
    });

    let error: Error | undefined;
    try {
      await client.getPackageMetadata('missing');
    } catch (caught) {
      error = caught as Error;
    }

    expect(error?.message).toContain('Failed to fetch npm registry metadata for missing');
    expect(error?.message).toContain('NPM_TOKEN=[redacted]');
    expect(error?.message).not.toContain('secret-token');
    expect(mocks.registryFetchJson).toHaveBeenCalledTimes(1);
  });

  test('reads metadata from cache in offline mode', async () => {
    const cached = metadata({ name: 'offline' });
    mocks.readFile.mockResolvedValue(JSON.stringify(cached));
    const client = new NpmRegistryClient({ cwd: workspaceCwd, offline: true });

    await expect(client.getPackageMetadata('offline')).resolves.toEqual(cached);

    expect(mocks.registryFetchJson).not.toHaveBeenCalled();
    expect(mocks.readFile).toHaveBeenCalledWith(metadataCachePath('offline'), 'utf8');
  });

  test('resolves latest, exact, and semver package versions', async () => {
    mocks.registryFetchJson.mockResolvedValue(metadata());
    const client = new NpmRegistryClient({ cwd: workspaceCwd });

    await expect(client.resolveVersion('fixture')).resolves.toBe('1.2.0');
    await expect(client.resolveVersion('fixture', 'latest')).resolves.toBe('1.2.0');
    await expect(client.resolveVersion('fixture', '1.0.0')).resolves.toBe('1.0.0');
    await expect(client.resolveVersion('fixture', '^1.0.0')).resolves.toBe('1.2.0');
    await expect(client.resolveVersion('fixture', '>=2.0.0-beta.1')).resolves.toBe('2.0.0-beta.1');
    await expect(client.resolveVersion('fixture', '>9.0.0')).rejects.toThrow(
      'Unable to resolve fixture@>9.0.0'
    );
  });

  test('does not resolve prerelease versions from ordinary semver ranges', async () => {
    mocks.registryFetchJson.mockResolvedValue(
      metadata({
        versions: {
          '1.0.0': { name: 'fixture', version: '1.0.0' },
          '1.2.0': { name: 'fixture', version: '1.2.0' },
          '1.3.0-alpha.1': { name: 'fixture', version: '1.3.0-alpha.1' }
        },
        'dist-tags': { latest: '1.2.0' }
      })
    );
    const client = new NpmRegistryClient({ cwd: workspaceCwd });

    await expect(client.resolveVersion('fixture', '^1.0.0')).resolves.toBe('1.2.0');
    await expect(client.resolveVersion('fixture', '1.3.0-alpha.1')).resolves.toBe(
      '1.3.0-alpha.1'
    );
  });

  test('accepts only configured or npmjs registry tarball URLs', () => {
    const client = new NpmRegistryClient({
      cwd: workspaceCwd,
      registryUrl: 'https://registry.example/npm/'
    });

    expect(client.isSupportedTarballUrl('https://registry.example/npm/pkg/-/pkg-1.0.0.tgz')).toBe(
      true
    );
    expect(client.isSupportedTarballUrl('https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz')).toBe(
      true
    );
    expect(client.isSupportedTarballUrl('https://evil.example/pkg/-/pkg-1.0.0.tgz')).toBe(false);
    expect(client.isSupportedTarballUrl('file:///tmp/pkg.tgz')).toBe(false);
    expect(client.isSupportedTarballUrl('not a url')).toBe(false);
  });

  test('fetches supported tarballs and converts registry response shapes to buffers', async () => {
    const arrayBuffer = Uint8Array.from([1, 2, 3]).buffer;
    mocks.registryFetch
      .mockResolvedValueOnce(Buffer.from('buffer response'))
      .mockResolvedValueOnce(arrayBuffer)
      .mockResolvedValueOnce(Uint8Array.from([4, 5, 6]))
      .mockResolvedValueOnce('string response')
      .mockResolvedValueOnce({
        arrayBuffer: async () => Uint8Array.from([7, 8, 9]).buffer
      });
    const client = new NpmRegistryClient({
      cwd: workspaceCwd,
      registryUrl: 'https://registry.example/'
    });
    const tarball = 'https://registry.example/pkg/-/pkg-1.0.0.tgz';

    await expect(client.fetchTarball(tarball)).resolves.toEqual(Buffer.from('buffer response'));
    await expect(client.fetchTarball(tarball)).resolves.toEqual(Buffer.from(arrayBuffer));
    await expect(client.fetchTarball(tarball)).resolves.toEqual(Buffer.from([4, 5, 6]));
    await expect(client.fetchTarball(tarball)).resolves.toEqual(Buffer.from('string response'));
    await expect(client.fetchTarball(tarball)).resolves.toEqual(Buffer.from([7, 8, 9]));

    expect(mocks.registryFetch).toHaveBeenCalledWith(
      tarball,
      expect.objectContaining({
        registry: 'https://registry.example/',
        timeout: 10_000
      })
    );
  });

  test('passes abort signal into metadata and tarball registry requests', async () => {
    const signal = new AbortController().signal;
    const buffer = Buffer.from('tarball response');
    mocks.registryFetchJson.mockResolvedValue(metadata());
    mocks.registryFetch.mockResolvedValue(buffer);
    mocks.pathExists.mockResolvedValue(false);
    const client = new NpmRegistryClient({
      cwd: workspaceCwd,
      registryUrl: 'https://registry.example/'
    });
    const tarball = 'https://registry.example/pkg/-/pkg-1.0.0.tgz';

    await client.getPackageMetadata('fixture', { signal });
    await client.fetchTarball(tarball, { signal, integrity: sri(buffer) });

    expect(mocks.registryFetchJson).toHaveBeenCalledWith(
      'fixture',
      expect.objectContaining({ signal })
    );
    expect(mocks.registryFetch).toHaveBeenCalledWith(
      tarball,
      expect.objectContaining({ signal })
    );
  });

  test('reuses cached tarball bytes when integrity matches', async () => {
    const cached = Buffer.from('cached tarball');
    mocks.pathExists.mockResolvedValue(true);
    mocks.readFile.mockResolvedValue(cached);
    const client = new NpmRegistryClient({
      cwd: workspaceCwd,
      registryUrl: 'https://registry.example/'
    });

    await expect(
      client.fetchTarball('https://registry.example/pkg/-/pkg-1.0.0.tgz', {
        integrity: sri(cached)
      })
    ).resolves.toEqual(cached);

    expect(mocks.registryFetch).not.toHaveBeenCalled();
  });

  test('refetches and replaces cached tarballs when integrity does not match', async () => {
    const cached = Buffer.from('stale tarball');
    const fresh = Buffer.from('fresh tarball');
    mocks.pathExists.mockResolvedValue(true);
    mocks.readFile.mockResolvedValue(cached);
    mocks.registryFetch.mockResolvedValue(fresh);
    const client = new NpmRegistryClient({
      cwd: workspaceCwd,
      registryUrl: 'https://registry.example/'
    });
    const tarball = 'https://registry.example/pkg/-/pkg-1.0.0.tgz';

    await expect(client.fetchTarball(tarball, { integrity: sri(fresh) })).resolves.toEqual(fresh);

    expect(mocks.rm).toHaveBeenCalledWith(expect.stringContaining('.tgz'), {
      force: true
    });
    expect(mocks.registryFetch).toHaveBeenCalledWith(
      tarball,
      expect.objectContaining({ timeout: 10_000 })
    );
    expect(mocks.writeFile).toHaveBeenCalledWith(expect.stringContaining('.tgz'), fresh);
  });

  test('refuses unsupported tarball URLs and unsupported response shapes', async () => {
    const client = new NpmRegistryClient({
      cwd: workspaceCwd,
      registryUrl: 'https://registry.example/'
    });

    await expect(client.fetchTarball('https://evil.example/pkg.tgz')).rejects.toThrow(
      'Refusing to fetch tarball outside configured npm registry'
    );

    mocks.registryFetch.mockResolvedValue({});
    await expect(client.fetchTarball('https://registry.example/pkg.tgz')).rejects.toThrow(
      'Unsupported registry tarball response type'
    );
  });
});
