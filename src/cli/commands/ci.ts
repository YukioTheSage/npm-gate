import type { Command } from 'commander';
import { scanProject } from '../../core/engine.js';
import { exitCodeForFindings } from '../../core/decision.js';
import { renderConsoleReport } from '../../reporting/console-reporter.js';
import { createSarifReport } from '../../reporting/sarif-reporter.js';
import type { ScanProgressEvent } from '../../core/types.js';

const DEFAULT_RELEASE_AUDIT_TIMEOUT_MS = 300_000;

function parseAuditTimeout(value: string | undefined): number | undefined {
  if (value === undefined || value === '') return undefined;
  if (!/^\d+$/.test(value)) {
    throw new Error('audit-timeout-ms must be a positive integer');
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new Error('audit-timeout-ms must be a positive integer');
  }
  return parsed;
}

function auditTimeoutMs(input: {
  cliValue?: string;
  envValue?: string;
  releaseAudit?: boolean;
}): number | undefined {
  return (
    parseAuditTimeout(input.cliValue) ??
    parseAuditTimeout(input.envValue) ??
    (input.releaseAudit ? DEFAULT_RELEASE_AUDIT_TIMEOUT_MS : undefined)
  );
}

function renderProgress(event: ScanProgressEvent): string {
  const target = event.packageName
    ? `${event.packageName}${event.version ? `@${event.version}` : ''}`
    : 'project';
  return `[npm-gate] ${event.stage} ${target} ${event.elapsedMs}ms\n`;
}

export function registerCiCommand(program: Command): void {
  program
    .command('ci')
    .description('Run production-grade dependency, lockfile, tarball, and workflow checks')
    .option('--json', 'print JSON report')
    .option('--sarif', 'print SARIF report')
    .option('--deep-tarballs', 'also inspect tarballs for transitive dependency closure')
    .option('--release-audit', 'run release and incident audit checks, including deep tarballs')
    .option('--audit-timeout-ms <ms>', 'maximum total audit runtime in milliseconds')
    .option('--progress', 'write scan progress events to stderr')
    .option('--previous-package-lock <path>', 'compare package-lock integrity against a baseline')
    .option('--previous-pnpm-lock <path>', 'compare pnpm-lock integrity against a baseline')
    .option('--previous-yarn-lock <path>', 'compare yarn.lock integrity against a baseline')
    .action(async (options: {
      json?: boolean;
      sarif?: boolean;
      deepTarballs?: boolean;
      releaseAudit?: boolean;
      auditTimeoutMs?: string;
      progress?: boolean;
      previousPackageLock?: string;
      previousPnpmLock?: string;
      previousYarnLock?: string;
    }) => {
      const env: NodeJS.ProcessEnv = { ...process.env, NPM_GATE_MODE: 'ci' };
      const timeoutMs = auditTimeoutMs({
        cliValue: options.auditTimeoutMs,
        envValue: env.NPM_GATE_AUDIT_TIMEOUT_MS,
        releaseAudit: Boolean(options.releaseAudit)
      });
      const report = await scanProject({
        cwd: process.cwd(),
        env,
        strict: true,
        policyMode: 'strict',
        production: true,
        analyzeTarballs: true,
        deepTarballInspection: Boolean(options.deepTarballs || options.releaseAudit),
        auditTimeoutMs: timeoutMs,
        onProgress: options.progress
          ? (event) => {
              process.stderr.write(renderProgress(event));
            }
          : undefined,
        previousPackageLockPath: options.previousPackageLock,
        previousPnpmLockPath: options.previousPnpmLock,
        previousYarnLockPath: options.previousYarnLock
      });
      if (options.sarif) {
        process.stdout.write(`${JSON.stringify(createSarifReport(report), null, 2)}\n`);
      } else {
        process.stdout.write(
          options.json ? `${JSON.stringify(report, null, 2)}\n` : renderConsoleReport(report)
        );
      }
      process.exitCode = exitCodeForFindings(report.findings, true);
    });
}
