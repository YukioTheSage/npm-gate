import { join } from 'node:path';
import { readFile } from 'node:fs/promises';
import semver from 'semver';
import type {
  AdvisoryInput,
  IntelligenceClient,
  IntelligenceSource,
  LoadedConfig,
  PackageCandidate,
  PackageFinding,
  PackageManifest,
  RegistryClient,
  RiskSignal,
  ScanProgressEvent,
  ScanProjectOptions,
  ScanReport,
  SourceVerifier
} from './types.js';
import { loadConfig } from '../config/config-loader.js';
import { NpmRegistryClient } from '../registry/client.js';
import {
  getPublishTime,
  getVersionManifest,
  nearestPreviousVersion
} from '../registry/metadata.js';
import { releaseAgeSignal } from '../analyzers/release-age-analyzer.js';
import { lifecycleSignals } from '../analyzers/lifecycle-script-analyzer.js';
import { manifestBehaviorSignals } from '../analyzers/behavior-rules.js';
import { dependencyDiffSignals } from '../analyzers/dependency-diff-analyzer.js';
import { artifactDiffSignals } from '../analyzers/artifact-diff-analyzer.js';
import { detectNameConfusion } from '../analyzers/name-confusion-analyzer.js';
import {
  collectManifestDependencies,
  readPackageManifest
} from '../analyzers/manifest-analyzer.js';
import { scanLockfiles } from '../analyzers/lockfile-analyzer.js';
import { discoverDependencyFiles } from '../analyzers/file-discovery.js';
import {
  advisorySignals,
  loadLocalAdvisoryFeed,
  matchLocalAdvisories
} from '../analyzers/advisory-analyzer.js';
import {
  expectedProvenanceSignals,
  provenanceSignal,
  trustedPublishingSignals
} from '../analyzers/provenance-analyzer.js';
import {
  signatureSignal,
  signatureVerificationSignals
} from '../analyzers/signature-analyzer.js';
import { analyzeLocalSourceCandidate } from '../analyzers/local-source-analyzer.js';
import {
  inspectRegistryPackageTarball,
  type RegistryPackageTarballInspection
} from '../registry/tarball.js';
import { analyzeLockfileSecurity } from '../analyzers/lockfile-security-analyzer.js';
import { analyzeGitHubWorkflows } from '../analyzers/workflow-analyzer.js';
import { resolveDependencyClosure } from '../analyzers/dependency-closure-analyzer.js';
import { analyzeCredentialExposure } from '../analyzers/credential-exposure-analyzer.js';
import { emergencyDenylistSignals } from '../analyzers/emergency-analyzer.js';
import { analyzeProjectRuntimeSources } from '../analyzers/project-source-analyzer.js';
import {
  GitHubSourceVerifier,
  sourceVerificationSignals
} from '../analyzers/source-verification-analyzer.js';
import { OsvIntelligenceClient } from '../intelligence/osv-client.js';
import { loadSignedIncidentFeed } from '../intelligence/signed-feed.js';
import { NpmAuditSignaturesVerifier } from '../verification/npm-audit-signatures-verifier.js';
import type { SignatureVerifier } from '../verification/signature-verifier.js';
import { decidePackage } from '../policy/policy-engine.js';
import { loadAllowlist } from '../policy/allowlist.js';
import {
  applyScriptAllowlist,
  loadScriptAllowlist,
  type ScriptAllowlist
} from '../policy/script-allowlist.js';
import { applyExceptions, loadExceptions } from '../policy/exceptions.js';
import { applyReleaseBaseline, loadReleaseBaseline } from '../policy/release-baseline.js';
import { createJsonReport } from '../reporting/json-reporter.js';
import { pathExists } from '../utils/fs.js';
import { parsePackageRef } from '../utils/package-ref.js';

const TOOL_VERSION = '0.1.0';
const DEFAULT_CANDIDATE_CONCURRENCY = 8;

interface ScanBudgetSnapshot {
  timeoutMs: number;
  elapsedMs: number;
  stage: string;
  packageName?: string;
  version?: string;
}

class ScanBudgetTimeoutError extends Error {
  constructor(public readonly snapshot: ScanBudgetSnapshot) {
    super(`Release audit timed out after ${snapshot.timeoutMs}ms during ${snapshot.stage}`);
  }
}

class ScanBudget {
  private readonly startedAt = Date.now();
  private readonly controller = new AbortController();
  private readonly timer?: NodeJS.Timeout;
  private current: Omit<ScanBudgetSnapshot, 'timeoutMs' | 'elapsedMs'> = {
    stage: 'start'
  };
  private expired = false;

  constructor(
    private readonly timeoutMs: number | undefined,
    private readonly onProgress: ((event: ScanProgressEvent) => void) | undefined
  ) {
    if (timeoutMs) {
      this.timer = setTimeout(() => {
        this.expired = true;
        this.controller.abort(this.timeoutError());
      }, timeoutMs);
      this.timer.unref?.();
    }
  }

  get signal(): AbortSignal {
    return this.controller.signal;
  }

  check(stage: string, packageName?: string, version?: string): void {
    this.current = { stage, packageName, version };
    const elapsedMs = Date.now() - this.startedAt;
    this.onProgress?.({ stage, packageName, version, elapsedMs });
    if (this.timeoutMs && elapsedMs >= this.timeoutMs) {
      this.expired = true;
      this.controller.abort(this.timeoutError());
      throw this.timeoutError();
    }
  }

  isExpired(): boolean {
    return this.expired || Boolean(this.timeoutMs && Date.now() - this.startedAt >= this.timeoutMs);
  }

  timeoutError(): ScanBudgetTimeoutError {
    return new ScanBudgetTimeoutError({
      timeoutMs: this.timeoutMs ?? 0,
      elapsedMs: Date.now() - this.startedAt,
      ...this.current
    });
  }

  dispose(): void {
    if (this.timer) clearTimeout(this.timer);
  }
}

interface EvaluationContext {
  loaded: LoadedConfig;
  intelligence?: IntelligenceClient;
  tarballCache: Map<string, Promise<RegistryPackageTarballInspection | undefined>>;
  intelligenceFailures: Map<IntelligenceSource, RiskSignal>;
  signedIncidentAdvisories?: Promise<AdvisoryInput[]>;
  transitiveEvaluated: Set<string>;
  scriptAllowlist: ScriptAllowlist;
  sourceVerifier: SourceVerifier;
  signatureVerifier?: SignatureVerifier;
  budget: ScanBudget;
}

interface EvaluatedPackage {
  candidate: PackageCandidate;
  signals: RiskSignal[];
  integrity?: string;
  tarballSha256?: string;
}

async function readLocalAdvisories(cwd: string) {
  const path = join(cwd, 'npm-gate-advisories.json');
  return (await pathExists(path)) ? loadLocalAdvisoryFeed(path) : { packages: [] };
}

function configuredSignedIncidentFeeds(
  options: ScanProjectOptions,
  loaded: LoadedConfig
) {
  return options.signedIncidentFeeds ?? loaded.policy.signedIncidentFeeds;
}

async function loadConfiguredSignedIncidentAdvisories(
  options: ScanProjectOptions,
  context: EvaluationContext
): Promise<AdvisoryInput[]> {
  const feeds = configuredSignedIncidentFeeds(options, context.loaded);
  const required = context.loaded.policy.requiredIntelligenceSources.includes('signed-feed');
  if (feeds.length === 0) {
    if (required) {
      context.intelligenceFailures.set(
        'signed-feed',
        requiredIntelligenceUnavailable('signed-feed', 'No signed incident feeds configured')
      );
    }
    return [];
  }

  const advisories: AdvisoryInput[] = [];
  for (const feed of feeds) {
    try {
      const signedFeed = await loadSignedIncidentFeed(feed, {
        requireFreshness: required,
        now: options.now
      });
      advisories.push(
        ...signedFeed.packages.map((advisory) => ({
          ...advisory,
          source: {
            type: 'signed-feed' as const,
            feedId: signedFeed.feedId,
            issuedAt: signedFeed.issuedAt,
            expiresAt: signedFeed.expiresAt
          }
        }))
      );
    } catch (error) {
      if (required) {
        context.intelligenceFailures.set(
          'signed-feed',
          requiredIntelligenceUnavailable('signed-feed', error)
        );
      }
    }
  }
  return advisories;
}

async function signedIncidentAdvisories(
  options: ScanProjectOptions,
  context: EvaluationContext
): Promise<AdvisoryInput[]> {
  context.signedIncidentAdvisories ??= loadConfiguredSignedIncidentAdvisories(options, context);
  return context.signedIncidentAdvisories;
}

async function combinedAdvisories(
  options: ScanProjectOptions,
  context: EvaluationContext
): Promise<AdvisoryInput[]> {
  const local = await readLocalAdvisories(options.cwd);
  return [
    ...local.packages,
    ...(await signedIncidentAdvisories(options, context)),
    ...(options.advisories ?? [])
  ];
}

function configProfile(options: ScanProjectOptions) {
  return options.production ? 'production' : undefined;
}

async function mapWithConcurrency<T, U>(
  values: T[],
  concurrency: number,
  mapper: (value: T, index: number) => Promise<U>
): Promise<U[]> {
  const results = new Array<U>(values.length);
  let nextIndex = 0;
  const workerCount = Math.min(Math.max(1, concurrency), values.length);

  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (true) {
        const index = nextIndex;
        nextIndex += 1;
        if (index >= values.length) return;
        results[index] = await mapper(values[index]!, index);
      }
    })
  );

  return results;
}

async function projectCandidates(cwd: string): Promise<PackageCandidate[]> {
  const manifestPath = join(cwd, 'package.json');
  const dependencyFiles = new Set(await discoverDependencyFiles(cwd));
  const candidates: PackageCandidate[] = [];
  const manifestCandidates: PackageCandidate[] = [];
  if (dependencyFiles.has('package.json') && (await pathExists(manifestPath))) {
    const manifest = await readPackageManifest(manifestPath);
    manifestCandidates.push(...collectManifestDependencies(manifest).map((dependency) => {
      const parsed = parsePackageRef(dependency.spec);
      return {
        name: dependency.name,
        requested: dependency.spec,
        spec: parsed.type === 'registry' ? dependency.spec : parsed.spec,
        dependencyType: dependency.section,
        source: 'package.json',
        sourceType: parsed.sourceType
      };
    }));
  }

  const lockfileCandidates = await scanLockfiles(cwd);
  if (manifestCandidates.length === 0) {
    candidates.push(...lockfileCandidates);
  } else {
    for (const manifestCandidate of manifestCandidates) {
      const matchingLockfileCandidates =
        manifestCandidate.sourceType === 'registry'
          ? lockfileCandidates
              .filter((candidate) => lockfileCandidateMatchesManifest(candidate, manifestCandidate))
              .map((candidate) => ({
                ...candidate,
                requested: manifestCandidate.requested,
                dependencyType: manifestCandidate.dependencyType,
                sourceType: candidate.sourceType ?? 'registry'
              }))
          : [];
      candidates.push(
        ...(matchingLockfileCandidates.length > 0 ? matchingLockfileCandidates : [manifestCandidate])
      );
    }
  }

  const byName = new Map<string, PackageCandidate>();
  for (const candidate of candidates) {
    const key = `${candidate.name}:${candidate.version ?? candidate.spec ?? ''}`;
    if (!byName.has(key)) byName.set(key, candidate);
  }
  return [...byName.values()];
}

function lockfileCandidateMatchesManifest(
  lockfileCandidate: PackageCandidate,
  manifestCandidate: PackageCandidate
): boolean {
  if (lockfileCandidate.name !== manifestCandidate.name || !lockfileCandidate.version) {
    return false;
  }
  const spec = manifestCandidate.spec ?? manifestCandidate.requested;
  if (!spec || spec === 'latest') return true;
  if (lockfileCandidate.version === spec) return true;
  if (!semver.valid(lockfileCandidate.version) || !semver.validRange(spec)) return false;
  return semver.satisfies(lockfileCandidate.version, spec);
}

function nameConfusionSignal(
  candidate: PackageCandidate,
  protectedNames: string[]
): RiskSignal | undefined {
  const finding = detectNameConfusion(candidate.name, protectedNames);
  if (!finding) return undefined;
  return {
    id: 'name-confusion',
    score: finding.confidence === 'high' ? 45 : 30,
    severity: finding.confidence === 'high' ? 'high' : 'medium',
    message: finding.explanation,
    evidence: [{ type: 'name-confusion', message: finding.explanation, value: finding }],
    remediation: ['Verify the package name and prefer allowlisted protected dependencies.'],
    canOverride: true
  };
}

function gitDependencySignal(candidate: PackageCandidate): RiskSignal | undefined {
  const spec = candidate.spec ?? candidate.requested;
  if (!spec) return undefined;
  const parsed = candidate.sourceType === 'git' ? undefined : parsePackageRef(spec);
  if (candidate.sourceType !== 'git' && parsed?.type !== 'git') return undefined;
  return {
    id: 'git-dependency',
    score: 35,
    severity: 'high',
    message: `Git dependency requested: ${spec}`,
    evidence: [{ type: 'dependency-spec', message: 'Git dependency spec', value: spec }],
    remediation: ['Use a reviewed registry release or pin an immutable commit.'],
    canOverride: true
  };
}

async function configuredSourceVerificationSignals(
  manifest: PackageManifest,
  context: EvaluationContext
): Promise<RiskSignal[]> {
  if (!context.loaded.policy.sourceVerification.enabled) return [];
  const packageName = manifest.name;
  const version = manifest.version;
  if (!packageName || !version) return [];
  const rules = context.loaded.policy.sourceVerification.rules.filter(
    (rule) => rule.package === packageName
  );
  const signals: RiskSignal[] = [];
  for (const rule of rules) {
    context.budget.check('source-verification', packageName, version);
    signals.push(
      ...(await sourceVerificationSignals({
        packageName,
        version,
        currentManifest: manifest,
        rule,
        verifier: context.sourceVerifier
      }))
    );
    context.budget.check('source-verification', packageName, version);
  }
  return signals;
}

function signatureVerificationEnabled(loaded: LoadedConfig): boolean {
  return (
    loaded.policy.verifyRegistrySignatures ||
    loaded.policy.requireCryptographicSignatureVerification
  );
}

async function configuredSignatureVerificationSignals(
  packageName: string,
  version: string,
  options: ScanProjectOptions,
  context: EvaluationContext
): Promise<RiskSignal[]> {
  if (!signatureVerificationEnabled(context.loaded)) return [];
  const required = context.loaded.policy.requireCryptographicSignatureVerification;
  context.budget.check('signature-verification', packageName, version);
  const result = context.signatureVerifier
    ? await context.signatureVerifier.verify({
        cwd: options.cwd,
        packageName,
        version
      })
    : {
        status: 'unavailable' as const,
        message: 'No cryptographic signature verifier configured'
      };
  context.budget.check('signature-verification', packageName, version);

  return signatureVerificationSignals({
    packageName,
    version,
    required,
    result
  });
}

async function evaluateCandidate(
  candidate: PackageCandidate,
  registry: RegistryClient,
  options: ScanProjectOptions,
  context: EvaluationContext
): Promise<EvaluatedPackage[]> {
  const loaded = context.loaded;
  const signals: RiskSignal[] = [];

  const localSourceAnalysis = await analyzeLocalSourceCandidate(candidate, options.cwd, registry);
  if (localSourceAnalysis) return [localSourceAnalysis];

  const gitSignal = gitDependencySignal(candidate);
  if (gitSignal) signals.push(gitSignal);
  if (candidate.sourceType === 'git') return [{ candidate, signals }];

  try {
    context.budget.check('registry-metadata', candidate.name, candidate.version);
    const metadata = await registry.getPackageMetadata(candidate.name, {
      signal: context.budget.signal
    });
    const version =
      candidate.version ??
      (await registry.resolveVersion(candidate.name, candidate.spec, {
        signal: context.budget.signal
      }));
    context.budget.check('registry-metadata', candidate.name, version);
    const versionManifest = getVersionManifest(metadata, version);
    const previousVersion = nearestPreviousVersion(metadata, version);
    const previousManifest = previousVersion
      ? getVersionManifest(metadata, previousVersion)
      : undefined;
    const current: PackageManifest = versionManifest ?? { name: candidate.name, version };
    const versionCount = Object.keys(metadata.versions).length;

    candidate.version = version;
    signals.push(
      ...emergencyDenylistSignals(candidate, loaded.policy.emergencyDenylist, [
        `${candidate.name}@${version}`
      ])
    );
    signals.push(...lifecycleSignals(current, previousManifest));
    signals.push(...manifestBehaviorSignals(current));
    signals.push(...dependencyDiffSignals(previousManifest, current));

    const releaseSignal = releaseAgeSignal(
      getPublishTime(metadata, version),
      loaded.policy.minimumReleaseAgeHours,
      options.now
    );
    if (releaseSignal) signals.push(releaseSignal);

    const confusion = nameConfusionSignal(candidate, loaded.policy.protectedPackageNames);
    if (confusion) signals.push(confusion);

    const advisoryFeed = { packages: await combinedAdvisories(options, context) };
    signals.push(...advisorySignals(matchLocalAdvisories(advisoryFeed, candidate.name, version)));

    const intelligence = await intelligenceSignals(
      context,
      loaded.policy.requiredIntelligenceSources,
      candidate.name,
      version
    );
    signals.push(...intelligence);

    const requiresProvenance =
      loaded.policy.requireProvenanceForHighImpactPackages &&
      loaded.policy.highImpactPackageNames.includes(candidate.name);
    const provenance = provenanceSignal(current, candidate.name, requiresProvenance);
    if (provenance) signals.push(provenance);
    const expectedProvenance = loaded.policy.expectedProvenance.find(
      (rule) => rule.package === candidate.name
    );
    if (expectedProvenance) {
      signals.push(...expectedProvenanceSignals(current, expectedProvenance));
    }
    const expectedTrustedPublishing = loaded.policy.trustedPublishing.find(
      (rule) => rule.package === candidate.name
    );
    signals.push(
      ...trustedPublishingSignals({
        manifest: current,
        packageName: candidate.name,
        required:
          loaded.policy.requireTrustedPublishingForHighImpactPackages &&
          loaded.policy.highImpactPackageNames.includes(candidate.name),
        expected: expectedTrustedPublishing
      })
    );
    const signature = signatureSignal(
      current,
      loaded.policy.warnMissingRegistrySignature,
      requiresProvenance
    );
    if (signature) signals.push(signature);
    signals.push(
      ...(await configuredSignatureVerificationSignals(candidate.name, version, options, context))
    );

    let currentInspection: RegistryPackageTarballInspection | undefined;
    let previousInspection: RegistryPackageTarballInspection | undefined;
    let previousTarballUnavailable: string | undefined;
    if (options.analyzeTarballs || loaded.policy.requireTarballInspection) {
      const currentTarball = await registryTarballInspection({
        registry,
        cache: context.tarballCache,
        manifest: current,
        requireTarballInspection: loaded.policy.requireTarballInspection,
        requireIntegrityMatch: loaded.policy.requireIntegrityMatch,
        fullTextTarballScanning: loaded.policy.fullTextTarballScanning,
        budget: context.budget
      });
      currentInspection = currentTarball.inspection;
      signals.push(...currentTarball.signals);

      const previousTarball = await previousRegistryTarballInspection({
        registry,
        cache: context.tarballCache,
        manifest: previousManifest,
        requireIntegrityMatch: loaded.policy.requireIntegrityMatch,
        fullTextTarballScanning: loaded.policy.fullTextTarballScanning,
        budget: context.budget
      });
      previousInspection = previousTarball.inspection;
      previousTarballUnavailable = previousTarball.unavailable;
    }
    signals.push(
      ...(
        await configuredSourceVerificationSignals(
          currentInspection?.manifest ?? current,
          context
        )
      )
    );
    signals.push(
      ...artifactDiffSignals({
        previousManifest,
        currentManifest: current,
        previousEntries: previousInspection?.entries,
        currentEntries: currentInspection?.entries,
        previousSize: inspectedPackageSize(previousInspection),
        currentSize: inspectedPackageSize(currentInspection),
        previousTarballUnavailable
      })
    );

    if (versionCount <= 1) {
      signals.push({
        id: 'low-version-history',
        score: 12,
        severity: 'low',
        message: 'Package has very low version history',
        evidence: [{ type: 'registry-metadata', message: 'Version count', value: versionCount }],
        remediation: ['Review maintainer and package history before trusting the release.'],
        canOverride: true
      });
    }

    if (!metadata.time?.[version]) {
      signals.push({
        id: 'registry-metadata-inconsistency',
        score: 20,
        severity: 'medium',
        message: 'Registry metadata is missing publish time for resolved version',
        evidence: [
          {
            type: 'registry-metadata',
            message: 'Missing time field',
            value: { package: candidate.name, version }
          }
        ],
        remediation: ['Retry registry metadata lookup or require review before install.'],
        canOverride: true
      });
    }

    const evaluated: EvaluatedPackage[] = [
      {
        candidate,
        signals,
        integrity: current.dist?.integrity,
        tarballSha256: currentInspection?.sha256
      }
    ];
    if (loaded.policy.inspectTransitiveDependencies) {
      try {
        evaluated.push(
          ...(await evaluateTransitiveDependencies(current, registry, options, context))
        );
      } catch (error) {
        if (context.budget.isExpired()) throw context.budget.timeoutError();
        signals.push(dependencyClosureUninspectable(candidate, error));
      }
    }

    return evaluated;
  } catch (error) {
    if (context.budget.isExpired()) throw context.budget.timeoutError();
    signals.push({
      id: 'unknown-package',
      score: 20,
      severity: 'medium',
      message: `Unable to resolve registry metadata for ${candidate.name}`,
      evidence: [
        {
          type: 'registry-error',
          message: error instanceof Error ? error.message : 'Unknown error'
        }
      ],
      remediation: ['Check registry connectivity or require review for unknown packages.'],
      canOverride: true
    });
  }

  return [{ candidate, signals }];
}

function evidenceValueWithDependencyPath(value: unknown, dependencyPath: string[]): unknown {
  const dependencyPathText = dependencyPath.join(' -> ');
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return { ...value, dependencyPath, dependencyPathText };
  }
  return { value, dependencyPath, dependencyPathText };
}

function withDependencyPath(signals: RiskSignal[], dependencyPath: string[]): RiskSignal[] {
  return signals.map((signal) => ({
    ...signal,
    dependencyPath: signal.dependencyPath ?? dependencyPath,
    evidence: (signal.evidence ?? []).map((evidence) => ({
      ...evidence,
      value: evidenceValueWithDependencyPath(evidence.value, dependencyPath)
    }))
  }));
}

function withCandidateDependencyPath(candidate: PackageCandidate, signals: RiskSignal[]): RiskSignal[] {
  return candidate.dependencyPath?.length ? withDependencyPath(signals, candidate.dependencyPath) : signals;
}

function dependencyClosureUninspectable(
  candidate: PackageCandidate,
  error: unknown
): RiskSignal {
  return {
    id: 'dependency-closure-uninspectable',
    score: 70,
    severity: 'high',
    message: 'Unable to inspect transitive dependency closure',
    evidence: [
      {
        type: 'dependency-closure',
        message: candidate.name,
        value: error instanceof Error ? error.message : String(error)
      }
    ],
    remediation: ['Do not install until transitive dependency inspection succeeds.'],
    canOverride: false
  };
}

async function evaluateTransitiveDependencies(
  rootManifest: PackageManifest,
  registry: RegistryClient,
  options: ScanProjectOptions,
  context: EvaluationContext
): Promise<EvaluatedPackage[]> {
  const loaded = context.loaded;
  const closure = await resolveDependencyClosure({
    manifest: rootManifest,
    registry,
    maxPackages: loaded.policy.maxDependencyClosurePackages,
    signal: context.budget.signal,
    checkBudget: (stage, packageName, version) =>
      context.budget.check(stage, packageName, version)
  });
  const evaluated: EvaluatedPackage[] = [];

  for (const dependency of closure) {
    const key = `${dependency.name}@${dependency.version}`;
    if (context.transitiveEvaluated.has(key)) continue;
    context.transitiveEvaluated.add(key);

    const previousVersion = nearestPreviousVersion(dependency.metadata, dependency.version);
    const previousManifest = previousVersion
      ? getVersionManifest(dependency.metadata, previousVersion)
      : undefined;
    const signals: RiskSignal[] = [
      ...lifecycleSignals(dependency.manifest, previousManifest),
      ...manifestBehaviorSignals(dependency.manifest),
      ...dependencyDiffSignals(previousManifest, dependency.manifest)
    ];
    signals.push(
      ...emergencyDenylistSignals(
        {
          name: dependency.name,
          version: dependency.version,
          source: 'transitive',
          sourceType: 'registry'
        },
        loaded.policy.emergencyDenylist,
        dependency.dependencyPath
      )
    );

    const releaseSignal = releaseAgeSignal(
      getPublishTime(dependency.metadata, dependency.version),
      loaded.policy.minimumReleaseAgeHours,
      options.now
    );
    if (releaseSignal) signals.push(releaseSignal);

    const confusion = nameConfusionSignal(
      { name: dependency.name, version: dependency.version },
      loaded.policy.protectedPackageNames
    );
    if (confusion) signals.push(confusion);

    const advisoryFeed = { packages: await combinedAdvisories(options, context) };
    signals.push(
      ...advisorySignals(
        matchLocalAdvisories(advisoryFeed, dependency.name, dependency.version)
      )
    );

    signals.push(
      ...(await intelligenceSignals(
        context,
        loaded.policy.requiredIntelligenceSources,
        dependency.name,
        dependency.version
      ))
    );

    const requiresProvenance =
      loaded.policy.requireProvenanceForHighImpactPackages &&
      loaded.policy.highImpactPackageNames.includes(dependency.name);
    const provenance = provenanceSignal(dependency.manifest, dependency.name, requiresProvenance);
    if (provenance) signals.push(provenance);
    const expectedProvenance = loaded.policy.expectedProvenance.find(
      (rule) => rule.package === dependency.name
    );
    if (expectedProvenance) {
      signals.push(...expectedProvenanceSignals(dependency.manifest, expectedProvenance));
    }
    const expectedTrustedPublishing = loaded.policy.trustedPublishing.find(
      (rule) => rule.package === dependency.name
    );
    signals.push(
      ...trustedPublishingSignals({
        manifest: dependency.manifest,
        packageName: dependency.name,
        required:
          loaded.policy.requireTrustedPublishingForHighImpactPackages &&
          loaded.policy.highImpactPackageNames.includes(dependency.name),
        expected: expectedTrustedPublishing
      })
    );
    const signature = signatureSignal(
      dependency.manifest,
      loaded.policy.warnMissingRegistrySignature,
      requiresProvenance
    );
    if (signature) signals.push(signature);
    signals.push(
      ...(await configuredSignatureVerificationSignals(
        dependency.name,
        dependency.version,
        options,
        context
      ))
    );

    let currentInspection: RegistryPackageTarballInspection | undefined;
    let previousInspection: RegistryPackageTarballInspection | undefined;
    let previousTarballUnavailable: string | undefined;
    if (
      options.deepTarballInspection &&
      (options.analyzeTarballs || loaded.policy.requireTarballInspection)
    ) {
      const currentTarball = await registryTarballInspection({
        registry,
        cache: context.tarballCache,
        manifest: dependency.manifest,
        requireTarballInspection: loaded.policy.requireTarballInspection,
        requireIntegrityMatch: loaded.policy.requireIntegrityMatch,
        fullTextTarballScanning: loaded.policy.fullTextTarballScanning,
        budget: context.budget
      });
      currentInspection = currentTarball.inspection;
      signals.push(...currentTarball.signals);

      const previousTarball = await previousRegistryTarballInspection({
        registry,
        cache: context.tarballCache,
        manifest: previousManifest,
        requireIntegrityMatch: loaded.policy.requireIntegrityMatch,
        fullTextTarballScanning: loaded.policy.fullTextTarballScanning,
        budget: context.budget
      });
      previousInspection = previousTarball.inspection;
      previousTarballUnavailable = previousTarball.unavailable;
    }
    signals.push(
      ...(
        await configuredSourceVerificationSignals(
          currentInspection?.manifest ?? dependency.manifest,
          context
        )
      )
    );
    signals.push(
      ...artifactDiffSignals({
        previousManifest,
        currentManifest: dependency.manifest,
        previousEntries: previousInspection?.entries,
        currentEntries: currentInspection?.entries,
        previousSize: inspectedPackageSize(previousInspection),
        currentSize: inspectedPackageSize(currentInspection),
        previousTarballUnavailable
      })
    );

    if (Object.keys(dependency.metadata.versions).length <= 1) {
      signals.push({
        id: 'low-version-history',
        score: 12,
        severity: 'low',
        message: 'Package has very low version history',
        evidence: [
          {
            type: 'registry-metadata',
            message: 'Version count',
            value: Object.keys(dependency.metadata.versions).length
          }
        ],
        remediation: ['Review maintainer and package history before trusting the release.'],
        canOverride: true
      });
    }

    if (!dependency.metadata.time?.[dependency.version]) {
      signals.push({
        id: 'registry-metadata-inconsistency',
        score: 20,
        severity: 'medium',
        message: 'Registry metadata is missing publish time for resolved version',
        evidence: [
          {
            type: 'registry-metadata',
            message: 'Missing time field',
            value: { package: dependency.name, version: dependency.version }
          }
        ],
        remediation: ['Retry registry metadata lookup or require review before install.'],
        canOverride: true
      });
    }

    evaluated.push({
      candidate: {
        name: dependency.name,
        version: dependency.version,
        spec: dependency.version,
        source: 'transitive',
        sourceType: 'registry'
      },
      signals: withDependencyPath(signals, dependency.dependencyPath),
      integrity: dependency.manifest.dist?.integrity,
      tarballSha256: currentInspection?.sha256
    });
  }

  return evaluated;
}

function requiredIntelligenceUnavailable(source: IntelligenceSource, error: unknown): RiskSignal {
  return {
    id: 'required-intelligence-unavailable',
    score: 70,
    severity: 'high',
    message: `Required intelligence source is unavailable: ${source}`,
    evidence: [
      {
        type: 'intelligence-source',
        message: `Unable to query ${source}`,
        value: error instanceof Error ? error.message : String(error)
      }
    ],
    remediation: [
      'Restore the required intelligence source or remove it from policy after review.'
    ],
    canOverride: false
  };
}

async function intelligenceSignals(
  context: EvaluationContext,
  requiredSources: IntelligenceSource[],
  name: string,
  version: string
): Promise<RiskSignal[]> {
  if (!context.intelligence) {
    if (requiredSources.includes('osv')) {
      const signal = requiredIntelligenceUnavailable(
        'osv',
        'No OSV intelligence client configured'
      );
      context.intelligenceFailures.set('osv', signal);
      return [signal];
    }
    return [];
  }

  try {
    const records = await context.intelligence.queryVulnerabilities([{ name, version }]);
    return advisorySignals(records);
  } catch (error) {
    if (requiredSources.includes('osv')) {
      const signal = requiredIntelligenceUnavailable('osv', error);
      context.intelligenceFailures.set('osv', signal);
      return [signal];
    }
    return [];
  }
}

function registryTarballUninspectable(message: string, value?: unknown): RiskSignal {
  return {
    id: 'registry-tarball-uninspectable',
    score: 70,
    severity: 'high',
    message,
    evidence: [{ type: 'registry-tarball', message, value }],
    remediation: [
      'Do not install until the package tarball can be inspected.',
      'Retry against a trusted registry mirror.'
    ],
    canOverride: false
  };
}

function inspectedPackageSize(
  inspection: RegistryPackageTarballInspection | undefined
): number | undefined {
  return inspection?.entries.reduce((sum, entry) => sum + entry.size, 0);
}

function releaseAuditTimeoutFinding(error: ScanBudgetTimeoutError): PackageFinding {
  const { timeoutMs, elapsedMs, stage, packageName, version } = error.snapshot;
  return {
    id: 'release-audit-timeout',
    package: 'gate:release-audit',
    decision: 'block',
    severity: 'high',
    score: 100,
    reasons: [`Release audit exceeded the configured ${timeoutMs}ms execution budget`],
    evidence: [
      {
        type: 'release-audit-timeout',
        message: 'Release audit execution budget exceeded',
        value: { timeoutMs, elapsedMs, stage, packageName, version }
      }
    ],
    remediation: [
      'Retry with a warm registry cache or increase --audit-timeout-ms after review.',
      'Do not release until the full release audit completes or the timeout is explicitly accepted.'
    ],
    canOverride: false,
    matchedSignals: ['release-audit-timeout'],
    evidenceSummary: 'Release audit execution budget exceeded',
    recommendedFix: 'Retry with a warm registry cache or increase the release-audit timeout.'
  };
}

function timeoutReport(input: {
  startedAt: string;
  loaded: LoadedConfig;
  error: ScanBudgetTimeoutError;
}): ScanReport {
  return createJsonReport({
    startedAt: input.startedAt,
    toolVersion: TOOL_VERSION,
    mode: input.loaded.mode,
    policyMode: input.loaded.policyMode,
    policyPath: input.loaded.path,
    configSource: input.loaded.source,
    findings: [releaseAuditTimeoutFinding(input.error)]
  });
}

async function registryTarballInspection(input: {
  registry: RegistryClient;
  cache: Map<string, Promise<RegistryPackageTarballInspection | undefined>>;
  manifest: PackageManifest;
  requireTarballInspection: boolean;
  requireIntegrityMatch: boolean;
  fullTextTarballScanning: boolean;
  budget: ScanBudget;
}): Promise<{ inspection?: RegistryPackageTarballInspection; signals: RiskSignal[] }> {
  const tarballUrl = input.manifest.dist?.tarball;
  if (!tarballUrl) {
    return input.requireTarballInspection
      ? {
          signals: [
            registryTarballUninspectable('Registry metadata does not include a package tarball URL', {
            package: input.manifest.name,
            version: input.manifest.version
            })
          ]
        }
      : { signals: [] };
  }

  const integrity = input.requireIntegrityMatch ? input.manifest.dist?.integrity : undefined;
  const key = `${input.manifest.name ?? 'unknown'}@${input.manifest.version ?? 'unknown'}:${integrity ?? tarballUrl}:${input.fullTextTarballScanning ? 'full-text' : 'sample'}`;
  try {
    input.budget.check('registry-tarball', input.manifest.name, input.manifest.version);
    let inspection = input.cache.get(key);
    if (!inspection) {
      inspection = inspectRegistryPackageTarball(input.registry, tarballUrl, integrity, {
        fullTextScanning: input.fullTextTarballScanning,
        signal: input.budget.signal
      });
      input.cache.set(key, inspection);
    }
    const result = await inspection;
    input.budget.check('registry-tarball', input.manifest.name, input.manifest.version);
    if (!result) {
      return input.requireTarballInspection
        ? {
            signals: [
              registryTarballUninspectable(
              'Registry client cannot fetch package tarballs',
              tarballUrl
              )
            ]
          }
        : { signals: [] };
    }
    if (!result.manifest) {
      return {
        inspection: result,
        signals: [
          ...result.signals,
          registryTarballUninspectable('Registry tarball package.json is missing', tarballUrl)
        ]
      };
    }
    return {
      inspection: result,
      signals: [
        ...result.signals,
        ...lifecycleSignals(result.manifest, result.manifest),
        ...manifestBehaviorSignals(result.manifest)
      ]
    };
  } catch (error) {
    if (input.budget.isExpired()) throw input.budget.timeoutError();
    return {
      signals: [registryTarballUninspectable('Unable to inspect registry package tarball', error)]
    };
  }
}

async function previousRegistryTarballInspection(input: {
  registry: RegistryClient;
  cache: Map<string, Promise<RegistryPackageTarballInspection | undefined>>;
  manifest?: PackageManifest;
  requireIntegrityMatch: boolean;
  fullTextTarballScanning: boolean;
  budget: ScanBudget;
}): Promise<{ inspection?: RegistryPackageTarballInspection; unavailable?: string }> {
  if (!input.manifest) return {};
  if (!input.manifest.dist?.tarball) return {};
  const result = await registryTarballInspection({
    registry: input.registry,
    cache: input.cache,
    manifest: input.manifest,
    requireTarballInspection: false,
    requireIntegrityMatch: input.requireIntegrityMatch,
    fullTextTarballScanning: input.fullTextTarballScanning,
    budget: input.budget
  });
  if (result.inspection) return { inspection: result.inspection };
  return { unavailable: result.signals[0]?.message ?? 'Previous package tarball could not be inspected' };
}

function approvedRegistryHosts(policyHosts: string[], env: ScanProjectOptions['env']): string[] {
  const hosts = new Set(policyHosts);
  const registryUrl = env?.npm_config_registry ?? env?.NPM_CONFIG_REGISTRY;
  if (registryUrl) {
    try {
      hosts.add(new URL(registryUrl).hostname);
    } catch {
      // Ignore invalid registry URLs here; registry client reports those failures separately.
    }
  }
  return [...hosts];
}

async function projectPolicySignals(
  options: ScanProjectOptions,
  loaded: LoadedConfig
): Promise<Array<{ candidate: PackageCandidate; signals: RiskSignal[] }>> {
  const findings: Array<{ candidate: PackageCandidate; signals: RiskSignal[] }> = [];
  const lockfileSignals = await analyzeLockfileSecurity(options.cwd, {
    approvedRegistryHosts: approvedRegistryHosts(loaded.policy.approvedRegistryHosts, options.env),
    previousPackageLockPath:
      options.previousPackageLockPath ?? options.env?.NPM_GATE_BASE_PACKAGE_LOCK,
    previousPnpmLockPath: options.previousPnpmLockPath ?? options.env?.NPM_GATE_BASE_PNPM_LOCK,
    previousYarnLockPath: options.previousYarnLockPath ?? options.env?.NPM_GATE_BASE_YARN_LOCK
  });
  if (lockfileSignals.length > 0) {
    findings.push({
      candidate: { name: 'lockfile:package-lock.json', source: 'package-lock.json' },
      signals: lockfileSignals
    });
  }

  const runtimeSourceSignals = await analyzeProjectRuntimeSources(options.cwd);
  if (runtimeSourceSignals.length > 0) {
    findings.push({
      candidate: { name: 'project:runtime-sources', source: 'project' },
      signals: runtimeSourceSignals
    });
  }

  if (loaded.policy.requireWorkflowShaPinning || loaded.policy.forbidReleaseCaches) {
    const workflowSignals = await analyzeGitHubWorkflows(options.cwd, {
      requireWorkflowShaPinning: loaded.policy.requireWorkflowShaPinning,
      forbidReleaseCaches: loaded.policy.forbidReleaseCaches
    });
    if (workflowSignals.length > 0) {
      findings.push({
        candidate: { name: 'workflow:.github/workflows', source: '.github/workflows' },
        signals: workflowSignals
      });
    }
  }

  if (
    loaded.policyMode === 'emergency' ||
    loaded.mode === 'ci' ||
    loaded.policy.profile === 'production'
  ) {
    const credentialSignals = await analyzeCredentialExposure({
      cwd: options.cwd,
      env: options.env
    });
    if (credentialSignals.length > 0) {
      findings.push({
        candidate: { name: 'environment:credentials', source: 'environment' },
        signals: credentialSignals
      });
    }
  }

  return findings;
}

export async function evaluatePackages(
  options: ScanProjectOptions & { candidates: PackageCandidate[] }
): Promise<ScanReport> {
  const startedAt = (options.now ?? new Date()).toISOString();
  const loaded = await loadConfig({
    cwd: options.cwd,
    env: options.env,
    profile: configProfile(options),
    policyMode: options.policyMode ?? (options.strict ? 'strict' : undefined)
  });
  const budget = new ScanBudget(options.auditTimeoutMs, options.onProgress);
  try {
  const registry =
    options.registry ??
    new NpmRegistryClient({
      cwd: options.cwd,
      registryUrl: options.env?.npm_config_registry ?? options.env?.NPM_CONFIG_REGISTRY
  });
  const allowlist = await loadAllowlist(options.cwd);
  const scriptAllowlist = await loadScriptAllowlist(options.cwd);
  const exceptions = await loadExceptions(options.cwd);
  const releaseBaseline =
    loaded.mode === 'ci' && options.deepTarballInspection
      ? await loadReleaseBaseline(options.cwd, options.now)
      : { entries: [] };
  const findings = [];
  const signatureVerifier =
    options.signatureVerifier ??
    (signatureVerificationEnabled(loaded) ? new NpmAuditSignaturesVerifier() : undefined);
  const context: EvaluationContext = {
    loaded,
    intelligence:
      options.intelligence ??
      (loaded.policy.requiredIntelligenceSources.includes('osv')
        ? new OsvIntelligenceClient()
        : undefined),
    tarballCache: new Map(),
    intelligenceFailures: new Map(),
    transitiveEvaluated: new Set(),
    scriptAllowlist,
    sourceVerifier: options.sourceVerifier ?? new GitHubSourceVerifier(),
    signatureVerifier,
    budget
  };

  budget.check('start');
  const evaluatedCandidateGroups = await mapWithConcurrency(
    options.candidates,
    options.maxConcurrentEvaluations ?? DEFAULT_CANDIDATE_CONCURRENCY,
    (candidate) => evaluateCandidate(candidate, registry, options, context)
  );

  for (const evaluatedPackages of evaluatedCandidateGroups) {
    for (const evaluated of evaluatedPackages) {
      evaluated.signals = withCandidateDependencyPath(evaluated.candidate, evaluated.signals);
      const allowlisted = Boolean(
        allowlist.match(evaluated.candidate.name, evaluated.candidate.version, options.now)
      );
      const scriptAllowlistResult = applyScriptAllowlist({
        signals: evaluated.signals,
        allowlist: context.scriptAllowlist,
        packageName: evaluated.candidate.name,
        version: evaluated.candidate.version,
        integrity: evaluated.integrity,
        tarballSha256: evaluated.tarballSha256,
        now: options.now
      });
      evaluated.signals = scriptAllowlistResult.signals;
      if (loaded.mode === 'ci' && loaded.policy.blockNewPackageNamesInCI && !allowlisted) {
        evaluated.signals.push({
          id: 'new-package-name-ci',
          score: 40,
          severity: 'high',
          message: `${evaluated.candidate.name} is not allowlisted in CI mode`,
          evidence: [{ type: 'allowlist', message: 'No matching CI allowlist entry found' }],
          remediation: [
            'Add a justified allowlist entry after review or pin an approved dependency.'
          ],
          canOverride: false
        });
      }
      findings.push(
        decidePackage({
          candidate: evaluated.candidate,
          policy: loaded.policy,
          mode: loaded.mode,
          policyMode: loaded.policyMode,
          strict: options.strict,
          allowlisted,
          allowlist: allowlisted
            ? { used: true, scope: 'package' }
            : scriptAllowlistResult.used.length > 0
              ? {
                  used: true,
                  scope: 'script',
                  reason: scriptAllowlistResult.used
                    .map((entry) => entry.justification)
                    .join('; ')
                }
              : scriptAllowlistResult.failures.length > 0
                ? {
                    used: false,
                    failures: [
                      ...new Set(scriptAllowlistResult.failures.map((failure) => failure.reason))
                    ]
                  }
                : { used: false },
          signals: evaluated.signals
        })
      );
    }
  }

  for (const [source, signal] of context.intelligenceFailures) {
    findings.push(
      decidePackage({
        candidate: { name: `intelligence:${source}` },
        policy: loaded.policy,
        mode: loaded.mode,
        policyMode: loaded.policyMode,
        strict: options.strict,
        signals: [signal]
      })
    );
  }

  budget.check('project-policy');
  for (const projectFinding of await projectPolicySignals(options, loaded)) {
    findings.push(
      decidePackage({
        candidate: projectFinding.candidate,
        policy: loaded.policy,
        mode: loaded.mode,
        policyMode: loaded.policyMode,
        strict: options.strict,
        signals: projectFinding.signals
      })
    );
  }
  budget.check('project-policy');

  return createJsonReport({
    startedAt,
    toolVersion: TOOL_VERSION,
    mode: loaded.mode,
    policyMode: loaded.policyMode,
    policyPath: loaded.path,
    configSource: loaded.source,
    findings: applyExceptions(
      exceptions,
      applyReleaseBaseline(findings, releaseBaseline, options.now),
      options.now
    )
  });
  } catch (error) {
    if (error instanceof ScanBudgetTimeoutError) {
      return timeoutReport({ startedAt, loaded, error });
    }
    if (budget.isExpired()) {
      return timeoutReport({ startedAt, loaded, error: budget.timeoutError() });
    }
    throw error;
  } finally {
    budget.dispose();
  }
}

export async function scanProject(options: ScanProjectOptions): Promise<ScanReport> {
  return evaluatePackages({ ...options, candidates: await projectCandidates(options.cwd) });
}

export async function readProjectPackageJson(cwd: string): Promise<PackageManifest | undefined> {
  const path = join(cwd, 'package.json');
  if (!(await pathExists(path))) return undefined;
  return JSON.parse(await readFile(path, 'utf8')) as PackageManifest;
}
