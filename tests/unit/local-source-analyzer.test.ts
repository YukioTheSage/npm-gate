import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import * as tar from 'tar';
import { describe, expect, test } from 'vitest';
import { analyzeLocalSourceCandidate } from '../../src/analyzers/local-source-analyzer.js';
import type { PackageCandidate, RegistryClient } from '../../src/core/types.js';

async function writePackage(
  root: string,
  name: string,
  manifestText: string,
  files: Record<string, string | Buffer> = {}
): Promise<string> {
  const dir = join(root, name);
  await mkdir(dir, { recursive: true });
  await writeFile(join(dir, 'package.json'), manifestText, 'utf8');
  for (const [path, content] of Object.entries(files)) {
    const target = join(dir, path);
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, content);
  }
  return dir;
}

async function packDirectory(
  root: string,
  sourceDir: string,
  tarballName: string
): Promise<string> {
  const tarball = join(root, tarballName);
  await tar.c(
    {
      cwd: sourceDir,
      gzip: true,
      file: tarball,
      portable: true,
      prefix: 'package/'
    },
    ['.']
  );
  return tarball;
}

async function packDirectoryBuffer(
  root: string,
  sourceDir: string,
  tarballName: string
): Promise<Buffer> {
  return readFile(await packDirectory(root, sourceDir, tarballName));
}

function candidate(spec: string, sourceType: PackageCandidate['sourceType']): PackageCandidate {
  return {
    name: spec,
    requested: spec,
    spec,
    source: 'test',
    sourceType
  };
}

function registryWithTarball(buffer: Buffer): RegistryClient {
  return {
    async getPackageMetadata() {
      throw new Error('not used');
    },
    async resolveVersion() {
      throw new Error('not used');
    },
    async fetchTarball() {
      return buffer;
    },
    isSupportedTarballUrl() {
      return true;
    }
  };
}

describe('local source analyzer', () => {
  test('normalizes file and link directory specs before manifest inspection', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-local-source-prefix-'));
    await writePackage(
      cwd,
      'file-src',
      JSON.stringify({
        name: 'file-package',
        version: '1.0.0',
        repository: { type: 'git', url: 'https://example.test/file.git' }
      })
    );
    await writePackage(
      cwd,
      'link-src',
      JSON.stringify({
        name: 'link-package',
        version: '2.0.0',
        repository: { type: 'git', url: 'https://example.test/link.git' }
      })
    );

    const fileAnalysis = await analyzeLocalSourceCandidate(
      candidate('file:file-src', 'local-directory'),
      cwd
    );
    const linkAnalysis = await analyzeLocalSourceCandidate(
      candidate('link:link-src', 'local-directory'),
      cwd
    );

    expect(fileAnalysis?.candidate).toMatchObject({
      name: 'file-package',
      version: '1.0.0',
      resolvedPath: join(cwd, 'file-src')
    });
    expect(fileAnalysis?.signals).toEqual([]);
    expect(linkAnalysis?.candidate).toMatchObject({
      name: 'link-package',
      version: '2.0.0',
      resolvedPath: join(cwd, 'link-src')
    });
    expect(linkAnalysis?.signals).toEqual([]);
  });

  test('reports local directory sources that are not directories', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-local-source-file-'));
    const source = join(cwd, 'package.json');
    await writeFile(source, '{}', 'utf8');

    const analysis = await analyzeLocalSourceCandidate(candidate(source, 'local-directory'), cwd);

    expect(analysis?.signals[0]).toMatchObject({
      id: 'local-source-uninspectable',
      message: 'Unable to inspect local package source'
    });
  });

  test('reports local tarball sources that are not files', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-local-source-dir-'));
    const source = join(cwd, 'tarball-dir');
    await mkdir(source, { recursive: true });

    const analysis = await analyzeLocalSourceCandidate(candidate(source, 'local-tarball'), cwd);

    expect(analysis?.signals[0]).toMatchObject({
      id: 'local-source-uninspectable',
      message: 'Unable to inspect local package source'
    });
  });

  test('reports invalid local tarball package manifests', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-local-source-invalid-'));
    const source = await writePackage(cwd, 'invalid-src', '{ invalid json');
    const tarball = await packDirectory(cwd, source, 'invalid-local.tgz');

    const analysis = await analyzeLocalSourceCandidate(candidate(tarball, 'local-tarball'), cwd);

    expect(analysis?.signals[0]).toMatchObject({
      id: 'local-tarball-manifest-invalid',
      message: 'Local tarball package.json is invalid'
    });
  });

  test('reports unsupported remote tarballs when no registry can inspect them', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-remote-source-no-registry-'));
    const spec = 'https://registry.example/pkg/-/pkg-1.0.0.tgz';

    const missingRegistry = await analyzeLocalSourceCandidate(
      candidate(spec, 'remote-tarball'),
      cwd
    );
    const unsupportedSourceType = await analyzeLocalSourceCandidate(
      candidate(spec, 'remote-tarball-unsupported'),
      cwd
    );

    expect(missingRegistry?.signals[0]).toMatchObject({
      id: 'unsupported-remote-tarball'
    });
    expect(unsupportedSourceType?.signals[0]).toMatchObject({
      id: 'unsupported-remote-tarball'
    });
  });

  test('reports remote tarballs when the registry has no tarball fetch support', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-remote-source-no-fetch-'));
    const registry: RegistryClient = {
      async getPackageMetadata() {
        throw new Error('not used');
      },
      async resolveVersion() {
        throw new Error('not used');
      },
      isSupportedTarballUrl() {
        return true;
      }
    };

    const analysis = await analyzeLocalSourceCandidate(
      candidate('https://registry.example/pkg/-/pkg-1.0.0.tgz', 'remote-tarball'),
      cwd,
      registry
    );

    expect(analysis?.signals[0]).toMatchObject({
      id: 'unsupported-remote-tarball'
    });
  });

  test('reports remote tarballs with missing package manifests', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-remote-source-missing-'));
    const source = join(cwd, 'missing-src');
    await mkdir(source, { recursive: true });
    await writeFile(join(source, 'index.js'), 'console.log("fixture");', 'utf8');
    const buffer = await packDirectoryBuffer(cwd, source, 'missing-remote.tgz');

    const analysis = await analyzeLocalSourceCandidate(
      candidate('https://registry.example/pkg/-/pkg-1.0.0.tgz', 'remote-tarball'),
      cwd,
      registryWithTarball(buffer)
    );

    expect(analysis?.signals.map((signal) => signal.id)).toContain(
      'remote-tarball-manifest-missing'
    );
  });

  test('reports remote tarballs with invalid package manifests', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-remote-source-invalid-'));
    const source = await writePackage(cwd, 'invalid-src', '{ invalid json');
    const buffer = await packDirectoryBuffer(cwd, source, 'invalid-remote.tgz');

    const analysis = await analyzeLocalSourceCandidate(
      candidate('https://registry.example/pkg/-/pkg-1.0.0.tgz', 'remote-tarball'),
      cwd,
      registryWithTarball(buffer)
    );

    expect(analysis?.signals[0]).toMatchObject({
      id: 'remote-tarball-manifest-invalid',
      message: 'Remote tarball package.json is invalid'
    });
  });

  test('returns undefined for non-local registry candidates', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'npm-gate-registry-source-'));

    await expect(
      analyzeLocalSourceCandidate(candidate('left-pad', 'registry'), cwd)
    ).resolves.toBeUndefined();
  });
});
