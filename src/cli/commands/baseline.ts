import os from 'node:os';
import { resolve } from 'node:path';
import type { Command } from 'commander';
import type { ScanReport } from '../../core/types.js';
import {
  DEFAULT_RELEASE_BASELINE_EXPIRY_DAYS,
  createReleaseBaselineFromReport,
  releaseBaselinePath
} from '../../policy/release-baseline.js';
import { readJsonFile, writeJsonFile } from '../../utils/fs.js';

function parsePositiveInteger(value: string | undefined, label: string): number | undefined {
  if (value === undefined || value === '') return undefined;
  if (!/^\d+$/.test(value)) throw new Error(`${label} must be a positive integer`);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new Error(`${label} must be a positive integer`);
  }
  return parsed;
}

function parseIsoDate(value: string | undefined, label: string): string | undefined {
  if (!value) return undefined;
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) throw new Error(`${label} must be a valid ISO date`);
  return parsed.toISOString();
}

export function registerBaselineCommand(program: Command): void {
  const baseline = program
    .command('baseline')
    .description('Manage reviewed release-audit artifact baselines');

  baseline
    .command('create')
    .description('Create a reviewed release-audit artifact baseline from a JSON report')
    .requiredOption('--from-report <path>', 'release-audit JSON report path')
    .requiredOption('--reason <text>', 'review reason or ticket')
    .option('--expires-at <iso>', 'explicit ISO expiration')
    .option(
      '--expires-in-days <days>',
      'expiry duration when --expires-at is omitted',
      String(DEFAULT_RELEASE_BASELINE_EXPIRY_DAYS)
    )
    .option('--output <path>', 'output baseline path')
    .action(
      async (options: {
        fromReport: string;
        reason: string;
        expiresAt?: string;
        expiresInDays?: string;
        output?: string;
      }) => {
        const reason = options.reason.trim();
        if (!reason) throw new Error('reason must not be empty');
        const expiresAt = parseIsoDate(options.expiresAt, 'expires-at');
        const expiresInDays = expiresAt
          ? undefined
          : parsePositiveInteger(options.expiresInDays, 'expires-in-days');
        const report = await readJsonFile<ScanReport>(resolve(options.fromReport));
        const outputPath = resolve(options.output ?? releaseBaselinePath(process.cwd()));
        const baseline = createReleaseBaselineFromReport(report, {
          reason,
          reviewedBy: os.userInfo().username,
          now: new Date(),
          expiresAt,
          expiresInDays
        });
        await writeJsonFile(outputPath, baseline);
        process.stdout.write(
          `Created release baseline with ${baseline.entries.length} entries at ${outputPath}\n`
        );
      }
    );
}
