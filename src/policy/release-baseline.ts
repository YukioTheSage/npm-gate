import { join } from 'node:path';
import type { PackageFinding, ScanReport } from '../core/types.js';
import { pathExists, readJsonFile } from '../utils/fs.js';
import { isExpired } from '../utils/time.js';

export const DEFAULT_RELEASE_BASELINE_EXPIRY_DAYS = 30;

export interface ReleaseBaselineEntry {
  package: string;
  version: string;
  findingId: string;
  tarballSha256: string;
  matchedSignals: string[];
  reason: string;
  reviewedAt: string;
  reviewedBy: string;
  expiresAt?: string;
}

export interface ReleaseBaseline {
  entries: ReleaseBaselineEntry[];
}

export interface CreateReleaseBaselineOptions {
  reason: string;
  reviewedBy: string;
  now?: Date;
  expiresAt?: string;
  expiresInDays?: number;
}

const NON_BASELINEABLE_PACKAGE_PREFIXES = [
  'environment:',
  'gate:',
  'intelligence:',
  'lockfile:',
  'project:',
  'workflow:'
];

const NON_BASELINEABLE_SIGNALS = new Set([
  'emergency-denylist',
  'known-malicious-advisory',
  'local-source-manifest-invalid',
  'local-source-manifest-missing',
  'local-source-uninspectable',
  'lockfile-integrity-changed',
  'registry-tarball-integrity-mismatch',
  'registry-tarball-uninspectable',
  'release-audit-timeout',
  'remote-tarball-manifest-invalid',
  'remote-tarball-manifest-missing',
  'remote-tarball-uninspectable',
  'required-intelligence-unavailable',
  'source-commit-missing',
  'source-manifest-mismatch',
  'source-manifest-unavailable',
  'source-tag-commit-mismatch',
  'source-tag-missing',
  'source-verification-unavailable',
  'unapproved-lockfile-host',
  'unsupported-remote-tarball',
  'workflow-cache-trust-boundary',
  'workflow-pull-request-target-checkout',
  'workflow-token-permissions',
  'workflow-unpinned-action'
]);

export function releaseBaselinePath(cwd: string): string {
  return join(cwd, '.npm-gate', 'release-baseline.json');
}

function normalizeSignals(signals: string[] | undefined): string[] {
  return [...new Set(signals ?? [])].sort();
}

function signalSetsMatch(a: string[] | undefined, b: string[] | undefined): boolean {
  const left = normalizeSignals(a);
  const right = normalizeSignals(b);
  return left.length === right.length && left.every((signal, index) => signal === right[index]);
}

function findingSignalIds(finding: PackageFinding): string[] {
  const findingSignal = finding.id.includes(':') ? finding.id.split(':')[0] : finding.id;
  return normalizeSignals([findingSignal, ...(finding.matchedSignals ?? [])]);
}

function hasNonBaselineableSignal(finding: PackageFinding): boolean {
  return findingSignalIds(finding).some((signal) => NON_BASELINEABLE_SIGNALS.has(signal));
}

function hasNonBaselineablePackagePrefix(finding: PackageFinding): boolean {
  return NON_BASELINEABLE_PACKAGE_PREFIXES.some((prefix) => finding.package.startsWith(prefix));
}

export function isReleaseBaselineableFinding(finding: PackageFinding): boolean {
  return Boolean(
    finding.decision === 'block' &&
      !finding.suppressed &&
      finding.version &&
      finding.tarballSha256 &&
      finding.matchedSignals?.length &&
      !hasNonBaselineablePackagePrefix(finding) &&
      !hasNonBaselineableSignal(finding)
  );
}

function matchingEntry(
  finding: PackageFinding,
  baseline: ReleaseBaseline,
  now: Date
): ReleaseBaselineEntry | undefined {
  return baseline.entries.find(
    (entry) =>
      entry.package === finding.package &&
      entry.version === finding.version &&
      entry.findingId === finding.id &&
      entry.tarballSha256 === finding.tarballSha256 &&
      signalSetsMatch(entry.matchedSignals, finding.matchedSignals) &&
      !isExpired(entry.expiresAt, now)
  );
}

export async function loadReleaseBaseline(
  cwd: string,
  now = new Date()
): Promise<ReleaseBaseline> {
  const path = releaseBaselinePath(cwd);
  if (!(await pathExists(path))) return { entries: [] };
  const raw = await readJsonFile<ReleaseBaseline>(path);
  return {
    entries: (raw.entries ?? []).filter((entry) => !isExpired(entry.expiresAt, now))
  };
}

export function applyReleaseBaseline(
  findings: PackageFinding[],
  baseline: ReleaseBaseline,
  now = new Date()
): PackageFinding[] {
  if (baseline.entries.length === 0) return findings;
  return findings.map((finding) => {
    if (finding.suppressed) return finding;
    const entry = matchingEntry(finding, baseline, now);
    if (!entry) return finding;
    return {
      ...finding,
      suppressed: {
        reason: entry.reason,
        exceptionId: `release-baseline:${entry.findingId}`,
        expiresAt: entry.expiresAt
      }
    };
  });
}

function expiryFromOptions(options: CreateReleaseBaselineOptions, now: Date): string | undefined {
  if (options.expiresAt) return new Date(options.expiresAt).toISOString();
  const days = options.expiresInDays ?? DEFAULT_RELEASE_BASELINE_EXPIRY_DAYS;
  return new Date(now.getTime() + days * 24 * 60 * 60 * 1000).toISOString();
}

function entryFromFinding(
  finding: PackageFinding,
  options: CreateReleaseBaselineOptions,
  now: Date
): ReleaseBaselineEntry {
  return {
    package: finding.package,
    version: finding.version!,
    findingId: finding.id,
    tarballSha256: finding.tarballSha256!,
    matchedSignals: normalizeSignals(finding.matchedSignals),
    reason: options.reason,
    reviewedAt: now.toISOString(),
    reviewedBy: options.reviewedBy,
    expiresAt: expiryFromOptions(options, now)
  };
}

export function createReleaseBaselineFromReport(
  report: ScanReport,
  options: CreateReleaseBaselineOptions
): ReleaseBaseline {
  const now = options.now ?? new Date();
  const activeBlocks = report.findings.filter(
    (finding) => finding.decision === 'block' && !finding.suppressed
  );
  const rejected = activeBlocks.filter((finding) => !isReleaseBaselineableFinding(finding));
  if (rejected.length > 0) {
    const examples = rejected
      .slice(0, 5)
      .map((finding) => `${finding.package} (${finding.id})`)
      .join(', ');
    throw new Error(`Release audit report contains block findings that are not baselineable: ${examples}`);
  }
  const entries = activeBlocks
    .map((finding) => entryFromFinding(finding, options, now))
    .sort((a, b) =>
      `${a.package}@${a.version}:${a.findingId}`.localeCompare(
        `${b.package}@${b.version}:${b.findingId}`
      )
    );
  return { entries };
}
