import type { SignatureVerifier } from '../verification/signature-verifier.js';

export type RuntimeMode = 'off' | 'warn' | 'block' | 'ci';
export type DecisionKind = 'allow' | 'warn' | 'block' | 'manual_review';
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type PolicyProfile = 'default' | 'production' | 'audit-only';
export type PolicyMode = 'balanced' | 'strict' | 'emergency';
export type IntelligenceSource = 'npm-audit' | 'osv' | 'local' | 'signed-feed';
export type RiskCategory =
  | 'lifecycle_script_risk'
  | 'dependency_delta_risk'
  | 'artifact_diff_risk'
  | 'provenance_risk'
  | 'ci_trust_boundary_risk'
  | 'credential_exposure_risk'
  | 'typosquat_risk'
  | 'frontend_runtime_risk'
  | 'maintainer_or_publish_anomaly_risk'
  | 'emergency_denylist_risk';
export type ProvenanceStatus =
  | 'verified'
  | 'present-unverified'
  | 'missing'
  | 'unavailable'
  | 'unknown';

export interface Evidence {
  type: string;
  message: string;
  value?: unknown;
}

export interface RiskSignal {
  id: string;
  score: number;
  severity: Severity;
  message: string;
  riskCategory?: RiskCategory;
  matchedSignals?: string[];
  evidenceSummary?: string;
  recommendedFix?: string;
  dependencyPath?: string[];
  manualReview?: boolean;
  evidence?: Evidence[];
  remediation?: string[];
  canOverride?: boolean;
}

export interface AdvisoryInput {
  name: string;
  versions: string[];
  type: 'malicious' | 'vulnerability';
  severity: Severity;
  summary: string;
  source?: {
    type: 'signed-feed';
    feedId?: string;
    issuedAt?: string;
    expiresAt?: string;
  };
}

export type PackageSourceType =
  | 'registry'
  | 'local-tarball'
  | 'local-directory'
  | 'remote-tarball'
  | 'remote-tarball-unsupported'
  | 'git';

export interface PackageCandidate {
  name: string;
  version?: string;
  requested?: string;
  dependencyType?: string;
  spec?: string;
  source?: string;
  sourceType?: PackageSourceType;
  resolvedPath?: string;
  dependencyPath?: string[];
}

export interface PackageManifest {
  name?: string;
  version?: string;
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  bundledDependencies?: string[] | Record<string, string>;
  bundleDependencies?: string[] | Record<string, string>;
  bin?: string | Record<string, string>;
  exports?: unknown;
  main?: string;
  files?: string[];
  repository?: unknown;
  dist?: {
    tarball?: string;
    shasum?: string;
    integrity?: string;
    signatures?: unknown[];
    provenance?: unknown;
  };
  deprecated?: string;
}

export interface PackageMetadata {
  name: string;
  versions: Record<string, PackageManifest>;
  time?: Record<string, string>;
  'dist-tags'?: Record<string, string>;
  maintainers?: Array<{ name: string; email?: string }>;
}

export interface RegistryClient {
  getPackageMetadata(name: string, options?: RegistryRequestOptions): Promise<PackageMetadata>;
  resolveVersion(
    name: string,
    range?: string,
    options?: RegistryRequestOptions
  ): Promise<string>;
  fetchTarball?(tarballUrl: string, options?: RegistryRequestOptions): Promise<Buffer>;
  isSupportedTarballUrl?(tarballUrl: string): boolean;
}

export interface RegistryRequestOptions {
  signal?: AbortSignal;
  integrity?: string;
}

export interface IntelligencePackageQuery {
  name: string;
  version?: string;
}

export interface IntelligenceClient {
  queryVulnerabilities(packages: IntelligencePackageQuery[]): Promise<AdvisoryInput[]>;
}

export interface PolicyConfig {
  profile: PolicyProfile;
  policyMode: PolicyMode;
  minimumReleaseAgeHours: number;
  blockLifecycleScripts: boolean;
  warnLifecycleScripts: boolean;
  blockGitDependencies: boolean;
  warnGitDependencies: boolean;
  requireProvenanceForHighImpactPackages: boolean;
  requireTrustedPublishingForHighImpactPackages: boolean;
  verifyRegistrySignatures: boolean;
  requireCryptographicSignatureVerification: boolean;
  warnMissingProvenanceWhenPreviouslyPresent: boolean;
  warnMissingRegistrySignature: boolean;
  blockNewPackageNamesInCI: boolean;
  blockSuspiciousNameConfusion: boolean;
  blockKnownMaliciousAdvisories: boolean;
  warnUnknownPackages: boolean;
  maxRiskScoreAllowed: number;
  maxRiskScoreWarn: number;
  allowOverridesWithJustification: boolean;
  disallowOverridesInCI: boolean;
  protectedPackageNames: string[];
  highImpactPackageNames: string[];
  requiredIntelligenceSources: IntelligenceSource[];
  signedIncidentFeeds: SignedIncidentFeedConfig[];
  approvedRegistryHosts: string[];
  requireTarballInspection: boolean;
  requireIntegrityMatch: boolean;
  fullTextTarballScanning: boolean;
  inspectTransitiveDependencies: boolean;
  maxDependencyClosurePackages: number;
  blockCredentialHarvestingPatterns: boolean;
  blockInstallDownloaders: boolean;
  requireWorkflowShaPinning: boolean;
  forbidReleaseCaches: boolean;
  emergencyDenylist: EmergencyDenylistEntry[];
  expectedProvenance: ExpectedProvenanceRule[];
  trustedPublishing: TrustedPublishingRule[];
  sourceVerification: SourceVerificationConfig;
}

export interface EmergencyDenylistEntry {
  package: string;
  versions: string[];
  reason: string;
}

export interface ExpectedProvenanceRule {
  package: string;
  repository?: string;
  workflow?: string;
  ref?: string;
  commitSubject?: string;
}

export interface TrustedPublishingRule {
  package: string;
  repository?: string;
  workflow?: string;
  issuer?: string;
}

export interface SignedIncidentFeedConfig {
  path: string;
  publicKeyPem: string;
}

export interface SourceVerificationConfig {
  enabled: boolean;
  rules: SourceVerificationRule[];
}

export interface SourceVerificationRule {
  package: string;
  repository: string;
  tagTemplate?: string;
  commit?: string;
  packageJsonPath?: string;
  required?: boolean;
}

export interface SourceVerifier {
  resolveTagCommit(repository: string, tag: string): Promise<string | undefined>;
  hasCommit(repository: string, commit: string): Promise<boolean>;
  fetchFile?(repository: string, ref: string, path: string): Promise<string | undefined>;
}

export interface LoadedConfig {
  policy: PolicyConfig;
  source: 'default' | 'file';
  path?: string;
  mode: RuntimeMode;
  policyMode: PolicyMode;
}

export interface PackageFinding {
  id: string;
  package: string;
  version?: string;
  decision: DecisionKind;
  severity: Severity;
  score: number;
  reasons: string[];
  evidence: Evidence[];
  remediation: string[];
  canOverride: boolean;
  riskCategory?: RiskCategory;
  matchedSignals?: string[];
  evidenceSummary?: string;
  recommendedFix?: string;
  tarballSha256?: string;
  policyMode?: PolicyMode;
  allowlist?: {
    used: boolean;
    scope?: 'package' | 'script';
    reason?: string;
    failures?: string[];
  };
  dependencyPath?: string[];
  killChain?: string;
  suppressed?: {
    reason: string;
    exceptionId?: string;
    expiresAt?: string;
  };
}

export interface ScanProgressEvent {
  stage: string;
  elapsedMs: number;
  packageName?: string;
  version?: string;
}

export interface ScanReportInput {
  startedAt: string;
  toolVersion: string;
  mode: RuntimeMode;
  policyMode?: PolicyMode;
  policyPath?: string;
  configSource: LoadedConfig['source'];
  findings: PackageFinding[];
}

export interface ScanReport extends ScanReportInput {
  summary: {
    allow: number;
    warn: number;
    block: number;
    suppressed: number;
  };
}

export interface ScanProjectOptions {
  cwd: string;
  registry?: RegistryClient;
  intelligence?: IntelligenceClient;
  env?: NodeJS.ProcessEnv | Record<string, string | undefined>;
  now?: Date;
  strict?: boolean;
  policyMode?: PolicyMode;
  production?: boolean;
  analyzeTarballs?: boolean;
  deepTarballInspection?: boolean;
  auditTimeoutMs?: number;
  onProgress?: (event: ScanProgressEvent) => void;
  maxConcurrentEvaluations?: number;
  advisories?: AdvisoryInput[];
  signedIncidentFeeds?: SignedIncidentFeedConfig[];
  previousPackageLockPath?: string;
  previousPnpmLockPath?: string;
  previousYarnLockPath?: string;
  sourceVerifier?: SourceVerifier;
  signatureVerifier?: SignatureVerifier;
}

export interface LifecycleScript {
  name: string;
  command: string;
}

export interface TarballEntry {
  path: string;
  size: number;
  sample?: string;
  fullText?: string;
}
