import { afterEach, describe, expect, test, vi } from 'vitest';
import { OsvIntelligenceClient } from '../../src/intelligence/osv-client.js';

describe('OSV intelligence client', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  test('returns no advisories and skips fetch when there are no packages', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    await expect(new OsvIntelligenceClient().queryVulnerabilities([])).resolves.toEqual([]);

    expect(fetchMock).not.toHaveBeenCalled();
  });

  test('posts npm package queries and normalizes vulnerability advisories', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        results: [
          {
            vulns: [
              {
                id: 'OSV-1',
                summary: 'Synthetic vuln',
                database_specific: { severity: 'HIGH' }
              },
              {
                id: 'OSV-2',
                details: 'Details fallback',
                database_specific: { severity: 'unknown' }
              }
            ]
          },
          {}
        ]
      })
    });
    vi.stubGlobal('fetch', fetchMock);

    const client = new OsvIntelligenceClient('https://example.test/querybatch');
    const advisories = await client.queryVulnerabilities([
      { name: 'left-pad', version: '1.3.0' },
      { name: 'empty' }
    ]);

    expect(fetchMock).toHaveBeenCalledWith(
      'https://example.test/querybatch',
      expect.objectContaining({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          queries: [
            { version: '1.3.0', package: { ecosystem: 'npm', name: 'left-pad' } },
            { version: undefined, package: { ecosystem: 'npm', name: 'empty' } }
          ]
        })
      })
    );
    expect(advisories).toEqual([
      {
        name: 'left-pad',
        versions: ['1.3.0'],
        type: 'vulnerability',
        severity: 'high',
        summary: 'Synthetic vuln'
      },
      {
        name: 'left-pad',
        versions: ['1.3.0'],
        type: 'vulnerability',
        severity: 'medium',
        summary: 'Details fallback'
      }
    ]);
  });

  test('throws when OSV returns a non-success response', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 503
      })
    );

    await expect(
      new OsvIntelligenceClient('https://example.test/querybatch').queryVulnerabilities([
        { name: 'left-pad', version: '1.3.0' }
      ])
    ).rejects.toThrow('OSV query failed with HTTP 503');
  });
});
