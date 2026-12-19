import { lookup } from 'node:dns/promises';
import { describe, expect, it, vi } from 'vitest';
import { DataResidencyAuditor } from '../../src/compliance/dataResidencyAuditor.js';

vi.mock('node:dns/promises', () => ({ lookup: vi.fn(async () => [{ address: '1.1.1.1' }]) }));
const NOW = Date.parse('2026-12-18T12:00:00Z');
const now = () => NOW;
function document() {
  return {
    KYC_SERVER: 'https://kyc.example/customer',
    DOCUMENTATION: { ORG_DPO_EMAIL: 'dpo@example.org', ORG_RETENTION_PERIOD: 'P7Y' },
    COMPLIANCE: {
      DATA_GOVERNANCE: {
        storage_regions: ['EEA'],
        retention_period: 'P7Y',
        aml_minimum_retention: 'P5Y',
        deletion_after_closure: 'P7Y',
      },
    },
  };
}
const auditor = (country = 'DE') =>
  new DataResidencyAuditor({
    now,
    dnsResolver: async () => ['1.1.1.1'],
    geoLookup: async () => country,
  });

describe('DataResidencyAuditor', () => {
  it.each([
    ['EEA', 'DE'],
    ['EU', 'FR'],
    ['eu-central-1', 'DE'],
    ['US', 'US'],
    ['UK', 'GB'],
    ['BR', 'BR'],
    ['SG', 'SG'],
    ['JP', 'JP'],
  ])('audits compliant %s hosting in %s', async (region, country) => {
    const input = document();
    input.COMPLIANCE.DATA_GOVERNANCE.storage_regions = [region!];
    const result = await auditor(country).audit(input);
    expect(result).toMatchObject({
      ok: true,
      complete: true,
      checkedAt: '2026-12-18T12:00:00.000Z',
      declaredStorageRegions: [region],
      retentionPeriod: 'P7Y',
      amlMinimumRetention: 'P5Y',
      deletionAfterClosure: 'P7Y',
      dpoEmail: 'dpo@example.org',
      kycHostname: 'kyc.example',
      hosting: [{ ip: '1.1.1.1', countryCode: country, matchesDisclosure: true }],
      findings: [],
    });
  });
  it('uses the configured default AML minimum and governance DPO contact', async () => {
    const input: any = document();
    delete input.COMPLIANCE.DATA_GOVERNANCE.aml_minimum_retention;
    input.COMPLIANCE.DATA_GOVERNANCE.dpo_email = 'privacy@example.org';
    delete input.DOCUMENTATION;
    expect(await auditor().audit(input)).toMatchObject({
      ok: true,
      dpoEmail: 'privacy@example.org',
      amlMinimumRetention: 'P5Y',
    });
  });
  it('checks every distinct resolved address and reports an out-of-region IPv6 backend', async () => {
    const result = await new DataResidencyAuditor({
      now,
      dnsResolver: async () => ['1.1.1.1', '1.1.1.1', '2606:4700:4700::1111'],
      geoLookup: async (ip) => (ip.includes(':') ? 'US' : 'DE'),
    }).audit(document());
    expect(result.ok).toBe(false);
    expect(result.complete).toBe(true);
    expect(result.hosting).toHaveLength(2);
    expect(result.findings[0]?.rule).toBe('residency/hosting-mismatch');
  });
  it.each([
    [
      'no-compliance',
      (d: any) => {
        delete d.COMPLIANCE;
      },
    ],
    [
      'no-governance',
      (d: any) => {
        delete d.COMPLIANCE.DATA_GOVERNANCE;
      },
    ],
    [
      'bad-documentation',
      (d: any) => {
        d.DOCUMENTATION = [];
      },
    ],
    [
      'empty-regions',
      (d: any) => {
        d.COMPLIANCE.DATA_GOVERNANCE.storage_regions = [];
      },
    ],
    [
      'regions-type',
      (d: any) => {
        d.COMPLIANCE.DATA_GOVERNANCE.storage_regions = 'EEA';
      },
    ],
    [
      'region-unknown',
      (d: any) => {
        d.COMPLIANCE.DATA_GOVERNANCE.storage_regions = ['ZZ'];
      },
    ],
    [
      'region-duplicate',
      (d: any) => {
        d.COMPLIANCE.DATA_GOVERNANCE.storage_regions = ['EEA', 'EEA'];
      },
    ],
    [
      'region-prototype',
      (d: any) => {
        d.COMPLIANCE.DATA_GOVERNANCE.storage_regions = ['constructor'];
      },
    ],
    [
      'missing-dpo',
      (d: any) => {
        delete d.DOCUMENTATION.ORG_DPO_EMAIL;
      },
    ],
    [
      'bad-dpo',
      (d: any) => {
        d.DOCUMENTATION.ORG_DPO_EMAIL = 'dpo@';
      },
    ],
    [
      'retention-syntax',
      (d: any) => {
        d.COMPLIANCE.DATA_GOVERNANCE.retention_period = '5 years';
      },
    ],
    [
      'retention-short',
      (d: any) => {
        d.COMPLIANCE.DATA_GOVERNANCE.retention_period = 'P4Y';
      },
    ],
    [
      'weak-minimum',
      (d: any) => {
        d.COMPLIANCE.DATA_GOVERNANCE.aml_minimum_retention = 'P1Y';
      },
    ],
    [
      'deletion-too-early',
      (d: any) => {
        d.COMPLIANCE.DATA_GOVERNANCE.deletion_after_closure = 'P1Y';
      },
    ],
    [
      'deletion-before-retention',
      (d: any) => {
        d.COMPLIANCE.DATA_GOVERNANCE.deletion_after_closure = 'P6Y';
      },
    ],
    [
      'missing-deletion',
      (d: any) => {
        delete d.COMPLIANCE.DATA_GOVERNANCE.deletion_after_closure;
      },
    ],
    [
      'unknown-transfer',
      (d: any) => {
        d.COMPLIANCE.DATA_GOVERNANCE.transfer_mechanism = 'magic';
      },
    ],
    [
      'conflicting-documentation',
      (d: any) => {
        d.DOCUMENTATION.ORG_RETENTION_PERIOD = 'P5Y';
      },
    ],
    [
      'missing-kyc',
      (d: any) => {
        delete d.KYC_SERVER;
      },
    ],
    [
      'kyc-http',
      (d: any) => {
        d.KYC_SERVER = 'http://kyc.example';
      },
    ],
    [
      'kyc-user',
      (d: any) => {
        d.KYC_SERVER = 'https://user@kyc.example';
      },
    ],
    [
      'kyc-password',
      (d: any) => {
        d.KYC_SERVER = 'https://:pass@kyc.example';
      },
    ],
  ])('flags %s', async (_, mutate) => {
    const input = document();
    mutate(input);
    const result = await auditor().audit(input);
    expect(result.ok).toBe(false);
    expect(result.findings.length).toBeGreaterThan(0);
  });
  it('requires a cross-border mechanism without confusing UK and EEA membership', async () => {
    const input: any = document();
    input.COMPLIANCE.DATA_GOVERNANCE.storage_regions = ['EEA', 'UK'];
    expect(
      (await auditor().audit(input)).findings.some(
        (f) => f.rule === 'residency/missing-transfer-mechanism',
      ),
    ).toBe(true);
    input.COMPLIANCE.DATA_GOVERNANCE.transfer_mechanism = 'NONE';
    expect((await auditor().audit(input)).ok).toBe(false);
    input.COMPLIANCE.DATA_GOVERNANCE.transfer_mechanism = 'SCC';
    expect((await auditor().audit(input)).ok).toBe(true);
    input.COMPLIANCE.DATA_GOVERNANCE.storage_regions = ['NO', 'DE'];
    delete input.COMPLIANCE.DATA_GOVERNANCE.transfer_mechanism;
    expect((await auditor('NO').audit(input)).ok).toBe(true);
  });
  it.each([null, [], 5])('rejects malformed input %s', async (input) => {
    expect((await auditor().audit(input)).findings[0]?.rule).toBe('residency/invalid-document');
  });
  it.each([null, 'ZZ', 'de'])(
    'reports unavailable country %s as incomplete, never compliant',
    async (country) => {
      const result = await new DataResidencyAuditor({
        now,
        dnsResolver: async () => ['1.1.1.1'],
        geoLookup: async () => country,
      }).audit(document());
      expect(result).toMatchObject({ ok: false, complete: false });
      expect(result.findings[0]?.rule).toBe('residency/hosting-unverified');
    },
  );
  it.each([
    [],
    new Array(65).fill(0).map((_, i) => `8.8.8.${i}`),
    ['127.0.0.1'],
    ['169.254.169.254'],
    ['not-an-ip'],
  ])('rejects absent/private/invalid DNS evidence', async (...args) => {
    const ips: string[] = args.flat() as string[];
    const locate = vi.fn(async () => 'DE');
    expect(
      (
        await new DataResidencyAuditor({
          now,
          dnsResolver: async () => ips,
          geoLookup: locate,
        }).audit(document())
      ).ok,
    ).toBe(false);
    expect(locate).not.toHaveBeenCalled();
  });
  it('catches DNS and geolocation failures and bounds lookups with a timeout', async () => {
    const badDns = new DataResidencyAuditor({
      now,
      dnsResolver: async () => {
        throw new Error('DNS unavailable');
      },
    });
    expect((await badDns.audit(document())).findings[0]?.message).toContain('DNS unavailable');
    const badGeo = new DataResidencyAuditor({
      now,
      dnsResolver: async () => ['1.1.1.1'],
      geoLookup: async () => {
        throw 'geo unavailable';
      },
    });
    expect((await badGeo.audit(document())).ok).toBe(false);
    const timeout = new DataResidencyAuditor({
      now,
      timeoutMs: 1,
      dnsResolver: () => new Promise(() => {}),
    });
    expect((await timeout.audit(document())).findings[0]?.message).toContain('timed out');
  });
  it('uses real resolved IP evidence with an injected geolocation transport, not hostname heuristics', async () => {
    const fetchImpl = vi.fn(
      async () => new Response(JSON.stringify({ success: true, country_code: 'DE' })),
    );
    const clock = vi.spyOn(Date, 'now').mockReturnValue(NOW);
    try {
      const result = await new DataResidencyAuditor({ fetchImpl }).audit(document());
      expect(result.ok).toBe(true);
      expect(lookup).toHaveBeenCalledWith('kyc.example', { all: true });
      expect(fetchImpl).toHaveBeenCalledWith(
        'https://ipwho.is/1.1.1.1',
        expect.objectContaining({ redirect: 'error', signal: expect.any(AbortSignal) }),
      );
    } finally {
      clock.mockRestore();
    }
  });
  it.each([
    () => new Response('{}', { status: 503 }),
    () => new Response(JSON.stringify({ success: false })),
    () => new Response(JSON.stringify({ success: true, country_code: 4 })),
    () => new Response('[]'),
    () => new Response('not json'),
  ])('reports unusable geolocation responses as incomplete', async (response) => {
    const result = await new DataResidencyAuditor({
      now,
      dnsResolver: async () => ['1.1.1.1'],
      fetchImpl: async () => response(),
    }).audit(document());
    expect(result.ok).toBe(false);
    expect(result.complete).toBe(false);
  });
  it('validates configuration and injected clocks', async () => {
    for (const timeoutMs of [0, -1, Infinity, 60001, 1.5])
      expect(() => new DataResidencyAuditor({ timeoutMs })).toThrow();
    expect(() => new DataResidencyAuditor({ amlMinimumRetention: 'no' })).toThrow();
    for (const value of [NaN, Infinity, 9e15])
      await expect(
        new DataResidencyAuditor({ now: () => value }).audit(document()),
      ).rejects.toThrow();
  });
});
