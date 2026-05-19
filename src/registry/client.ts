import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { readFile, rm, writeFile } from 'node:fs/promises';
import registryFetch from 'npm-registry-fetch';
import semver from 'semver';
import type { PackageMetadata, RegistryClient, RegistryRequestOptions } from '../core/types.js';
import { ensureDir, pathExists } from '../utils/fs.js';
import { redactSecrets } from '../utils/exec.js';
import { logger } from '../utils/logger.js';

export interface NpmRegistryClientOptions {
  cwd: string;
  registryUrl?: string;
  offline?: boolean;
  timeoutMs?: number;
}

export class NpmRegistryClient implements RegistryClient {
  private readonly registryUrl: string;
  private readonly metadataCacheDir: string;
  private readonly tarballCacheDir: string;
  private readonly timeoutMs: number;
  private readonly metadataRequests = new Map<string, Promise<PackageMetadata>>();

  constructor(private readonly options: NpmRegistryClientOptions) {
    this.registryUrl =
      options.registryUrl ?? process.env.npm_config_registry ?? 'https://registry.npmjs.org';
    this.metadataCacheDir = join(options.cwd, '.npm-gate', 'cache', 'metadata');
    this.tarballCacheDir = join(options.cwd, '.npm-gate', 'cache', 'tarballs');
    this.timeoutMs = options.timeoutMs ?? 10_000;
  }

  async getPackageMetadata(
    name: string,
    options: RegistryRequestOptions = {}
  ): Promise<PackageMetadata> {
    const cachedRequest = this.metadataRequests.get(name);
    if (cachedRequest) return cachedRequest;

    const request = this.fetchPackageMetadata(name, options);
    this.metadataRequests.set(name, request);
    try {
      return await request;
    } catch (error) {
      this.metadataRequests.delete(name);
      throw error;
    }
  }

  private async fetchPackageMetadata(
    name: string,
    options: RegistryRequestOptions
  ): Promise<PackageMetadata> {
    const cachePath = this.metadataCachePath(name);
    if (this.options.offline) {
      return JSON.parse(await readFile(cachePath, 'utf8')) as PackageMetadata;
    }

    try {
      logger.debug({ package: name, registry: this.registryUrl }, 'fetching npm metadata');
      const metadata = (await registryFetch.json(encodeURIComponent(name).replace(/^%40/, '@'), {
        registry: this.registryUrl,
        timeout: this.timeoutMs,
        signal: options.signal,
        retry: { retries: 2, factor: 2, minTimeout: 250, maxTimeout: 2_000 }
      })) as PackageMetadata;
      await ensureDir(this.metadataCacheDir);
      await writeFile(cachePath, `${JSON.stringify(metadata, null, 2)}\n`, 'utf8');
      return metadata;
    } catch (error) {
      if (await pathExists(cachePath)) {
        logger.warn({ package: name }, 'using cached npm metadata after registry failure');
        return JSON.parse(await readFile(cachePath, 'utf8')) as PackageMetadata;
      }
      const message =
        error instanceof Error ? redactSecrets(error.message) : 'Unknown registry error';
      throw new Error(`Failed to fetch npm registry metadata for ${name}: ${message}`);
    }
  }

  async resolveVersion(
    name: string,
    range?: string,
    options: RegistryRequestOptions = {}
  ): Promise<string> {
    const metadata = await this.getPackageMetadata(name, options);
    if (!range || range === 'latest') {
      const latest = metadata['dist-tags']?.latest;
      if (latest) return latest;
    }
    if (range && metadata.versions[range]) return range;
    const versions = Object.keys(metadata.versions).filter((version) => semver.valid(version));
    const resolved = semver.maxSatisfying(versions, range ?? '*', { includePrerelease: true });
    if (!resolved) throw new Error(`Unable to resolve ${name}@${range ?? 'latest'}`);
    return resolved;
  }

  async fetchTarball(
    tarballUrl: string,
    options: RegistryRequestOptions = {}
  ): Promise<Buffer> {
    if (!this.isSupportedTarballUrl(tarballUrl)) {
      throw new Error(`Refusing to fetch tarball outside configured npm registry: ${tarballUrl}`);
    }
    const cachePath = this.tarballCachePath(tarballUrl);
    if (await pathExists(cachePath)) {
      const cached = await readFile(cachePath);
      if (!options.integrity || bufferMatchesIntegrity(cached, options.integrity)) {
        return cached;
      }
      await rm(cachePath, { force: true });
    }
    const response = await registryFetch(tarballUrl, {
      registry: this.registryUrl,
      timeout: this.timeoutMs,
      signal: options.signal,
      retry: { retries: 2, factor: 2, minTimeout: 250, maxTimeout: 2_000 }
    });
    const buffer = await responseToBuffer(response);
    if (!options.integrity || bufferMatchesIntegrity(buffer, options.integrity)) {
      await ensureDir(this.tarballCacheDir);
      await writeFile(cachePath, buffer);
    }
    return buffer;
  }

  isSupportedTarballUrl(tarballUrl: string): boolean {
    try {
      const url = new URL(tarballUrl);
      if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
      return (
        normalizedUrl(tarballUrl).startsWith(normalizedRegistryUrl(this.registryUrl)) ||
        normalizedUrl(tarballUrl).startsWith('https://registry.npmjs.org/')
      );
    } catch {
      return false;
    }
  }

  private metadataCachePath(name: string): string {
    return join(this.metadataCacheDir, `${encodeURIComponent(name)}.json`);
  }

  private tarballCachePath(tarballUrl: string): string {
    const key = createHash('sha256').update(tarballUrl).digest('hex');
    return join(this.tarballCacheDir, `${key}.tgz`);
  }
}

function bufferMatchesIntegrity(buffer: Buffer, expectedIntegrity: string): boolean {
  const supportedAlgorithms = new Set(['sha256', 'sha384', 'sha512']);
  for (const entry of expectedIntegrity.split(/\s+/).map((value) => value.trim()).filter(Boolean)) {
    const separator = entry.indexOf('-');
    if (separator <= 0) continue;
    const algorithm = entry.slice(0, separator);
    const expected = entry.slice(separator + 1).split('?')[0];
    if (!supportedAlgorithms.has(algorithm) || !expected) continue;
    if (createHash(algorithm).update(buffer).digest('base64') === expected) return true;
  }
  return false;
}

function normalizedRegistryUrl(registryUrl: string): string {
  const normalized = normalizedUrl(registryUrl);
  return normalized.endsWith('/') ? normalized : `${normalized}/`;
}

function normalizedUrl(rawUrl: string): string {
  return new URL(rawUrl).toString();
}

async function responseToBuffer(response: unknown): Promise<Buffer> {
  if (Buffer.isBuffer(response)) return response;
  if (response instanceof ArrayBuffer) return Buffer.from(response);
  if (ArrayBuffer.isView(response)) {
    return Buffer.from(response.buffer, response.byteOffset, response.byteLength);
  }
  if (typeof response === 'string') return Buffer.from(response);
  if (
    response &&
    typeof response === 'object' &&
    'arrayBuffer' in response &&
    typeof response.arrayBuffer === 'function'
  ) {
    return Buffer.from(await response.arrayBuffer());
  }
  throw new Error('Unsupported registry tarball response type');
}
