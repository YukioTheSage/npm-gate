import { createPublicKey, verify } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { z } from 'zod';
import type { AdvisoryInput, SignedIncidentFeedConfig } from '../core/types.js';

const advisorySchema = z.object({
  name: z.string().min(1),
  versions: z.array(z.string().min(1)),
  type: z.enum(['malicious', 'vulnerability']),
  severity: z.enum(['info', 'low', 'medium', 'high', 'critical']),
  summary: z.string().min(1)
});

const signedFeedSchema = z.object({
  payload: z.object({
    feedId: z.string().min(1).optional(),
    issuedAt: z.string().min(1).optional(),
    expiresAt: z.string().min(1).optional(),
    packages: z.array(advisorySchema)
  }),
  signature: z.string().min(1)
});

export interface SignedIncidentFeedPayload {
  feedId?: string;
  issuedAt?: string;
  expiresAt?: string;
  packages: AdvisoryInput[];
}

export interface SignedIncidentFeedLoadOptions {
  requireFreshness?: boolean;
  now?: Date;
}

function parseFreshnessTimestamp(label: string, value: string): Date {
  const timestamp = Date.parse(value);
  if (Number.isNaN(timestamp)) {
    throw new Error(`Signed incident feed freshness metadata is invalid: ${label}`);
  }
  return new Date(timestamp);
}

function validateFreshness(
  payload: SignedIncidentFeedPayload,
  options: SignedIncidentFeedLoadOptions
): void {
  if (!options.requireFreshness) return;
  if (!payload.feedId || !payload.issuedAt || !payload.expiresAt) {
    throw new Error('Signed incident feed freshness metadata is required');
  }
  const now = options.now ?? new Date();
  const issuedAt = parseFreshnessTimestamp('issuedAt', payload.issuedAt);
  const expiresAt = parseFreshnessTimestamp('expiresAt', payload.expiresAt);
  if (issuedAt.getTime() > now.getTime()) {
    throw new Error('Signed incident feed issuedAt is in the future');
  }
  if (expiresAt.getTime() <= now.getTime()) {
    throw new Error('Signed incident feed is expired');
  }
}

export async function loadSignedIncidentFeed(
  config: SignedIncidentFeedConfig,
  options: SignedIncidentFeedLoadOptions = {}
): Promise<SignedIncidentFeedPayload> {
  const raw = signedFeedSchema.parse(JSON.parse(await readFile(config.path, 'utf8')) as unknown);
  const payload = JSON.stringify(raw.payload);
  const verified = verify(
    null,
    Buffer.from(payload),
    createPublicKey(config.publicKeyPem),
    Buffer.from(raw.signature, 'base64')
  );
  if (!verified) throw new Error('Signed incident feed signature verification failed');
  validateFreshness(raw.payload, options);
  return raw.payload;
}
