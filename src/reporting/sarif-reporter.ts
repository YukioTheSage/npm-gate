import type { ScanReport } from '../core/types.js';

interface SignedFeedFreshnessProperties {
  feedId?: string;
  issuedAt?: string;
  expiresAt?: string;
}

function locationForFinding(finding: ScanReport['findings'][number]): object[] | undefined {
  const fileEvidence = finding.evidence.find(
    (evidence) =>
      evidence.type === 'file' &&
      evidence.value &&
      typeof evidence.value === 'object' &&
      'file' in evidence.value
  );
  if (!fileEvidence?.value || typeof fileEvidence.value !== 'object') return undefined;
  const value = fileEvidence.value as { file?: string; line?: number };
  if (!value.file) return undefined;
  return [
    {
      physicalLocation: {
        artifactLocation: { uri: value.file },
        region: { startLine: value.line ?? 1 }
      }
    }
  ];
}

function evidenceString(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && 'value' in value) {
    const nested = (value as { value?: unknown }).value;
    return typeof nested === 'string' ? nested : undefined;
  }
  return undefined;
}

function tarballSha256ForFinding(
  finding: ScanReport['findings'][number]
): string | undefined {
  for (const evidence of finding.evidence) {
    if (evidence.type !== 'sha256') continue;
    const sha256 = evidenceString(evidence.value);
    if (sha256) return sha256;
  }
  return undefined;
}

function signedFeedFreshnessForFinding(
  finding: ScanReport['findings'][number]
): SignedFeedFreshnessProperties | undefined {
  for (const evidence of finding.evidence) {
    if (!evidence.value || typeof evidence.value !== 'object') continue;
    const value = evidence.value as SignedFeedFreshnessProperties;
    if (value.feedId || value.issuedAt || value.expiresAt) {
      return {
        feedId: value.feedId,
        issuedAt: value.issuedAt,
        expiresAt: value.expiresAt
      };
    }
    const source = (evidence.value as { source?: SignedFeedFreshnessProperties }).source;
    if (source?.feedId || source?.issuedAt || source?.expiresAt) {
      return {
        feedId: source.feedId,
        issuedAt: source.issuedAt,
        expiresAt: source.expiresAt
      };
    }
  }
  return undefined;
}

export function createSarifReport(report: ScanReport): object {
  const levelForDecision = (decision: ScanReport['findings'][number]['decision']) =>
    decision === 'block'
      ? 'error'
      : decision === 'warn' || decision === 'manual_review'
        ? 'warning'
        : 'note';

  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'npm-gate',
            version: report.toolVersion,
            rules: report.findings.map((finding) => ({
              id: finding.id,
              shortDescription: { text: `${finding.package} ${finding.decision}` },
              fullDescription: { text: finding.reasons.join('\n') },
              defaultConfiguration: {
                level: levelForDecision(finding.decision)
              }
            }))
          }
        },
        results: report.findings
          .filter((finding) => finding.decision !== 'allow')
          .map((finding) => ({
            ruleId: finding.id,
            level: levelForDecision(finding.decision),
            message: { text: finding.reasons.join('\n') },
            locations: locationForFinding(finding),
            properties: {
              package: finding.package,
              version: finding.version,
              score: finding.score,
              decision: finding.decision,
              severity: finding.severity,
              riskCategory: finding.riskCategory,
              policyMode: finding.policyMode ?? report.policyMode,
              matchedSignals: finding.matchedSignals,
              evidenceSummary: finding.evidenceSummary,
              recommendedFix: finding.recommendedFix,
              dependencyPath: finding.dependencyPath,
              allowlist: finding.allowlist,
              killChain: finding.killChain,
              tarballSha256: finding.tarballSha256 ?? tarballSha256ForFinding(finding),
              signedFeedFreshness: signedFeedFreshnessForFinding(finding),
              canOverride: finding.canOverride,
              suppressed: Boolean(finding.suppressed)
            }
          }))
      }
    ]
  };
}
