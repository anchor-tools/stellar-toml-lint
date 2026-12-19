import { describe, expect, it, vi } from 'vitest';
import { LeiComplianceVerifier, leiCheckDigits } from '../src/compliance/leiVerifier.js';
const LEI = '5493001KJTIIGC8Y1R12';
const now = () => Date.parse('2026-12-18T00:00:00Z');
function fixture() {
  return {
    data: {
      id: LEI,
      attributes: {
        lei: LEI,
        entity: {
          legalName: { name: 'Example Bank' },
          jurisdiction: 'GB',
          legalAddress: { country: 'GB' },
        },
        registration: { status: 'ISSUED', nextRenewalDate: '2027-06-01T00:00:00Z' },
      },
    },
  };
}
const findings = (value: { findings: { rule: string }[] }) => value.findings.map((x) => x.rule);
describe('ISO 17442 LEI verification', () => {
  it('uses exact mod-97 arithmetic and never calls the network by default', async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    const result = await new LeiComplianceVerifier({ fetchImpl, now }).verify(LEI);
    expect(leiCheckDigits(LEI.slice(0, 18))).toBe('12');
    expect(result).toMatchObject({
      ok: true,
      syntaxValid: true,
      checksumValid: true,
      complete: false,
      registrationVerified: false,
    });
    expect(findings(result)).toEqual(['lei/not-checked']);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect((await new LeiComplianceVerifier().verify(LEI)).checksumValid).toBe(true);
  });
  it.each([null, 123, '', LEI.toLowerCase(), LEI.slice(1), LEI + '0', 'A'.repeat(20)])(
    'rejects syntax %s',
    async (input) => {
      expect(findings(await new LeiComplianceVerifier({ now }).verify(input))).toEqual([
        'lei/syntax',
      ]);
    },
  );
  it('rejects corrupted check digits before online access', async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    const result = await new LeiComplianceVerifier({ fetchImpl, now }).verify(
      LEI.slice(0, 18) + '13',
      { online: true },
    );
    expect(findings(result)).toEqual(['lei/checksum']);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(() => leiCheckDigits('abc')).toThrow('18 uppercase');
  });
  it.each([0, -1, 1.5, 60001, NaN])('rejects timeout %s', (timeoutMs) => {
    expect(() => new LeiComplianceVerifier({ timeoutMs })).toThrow('timeoutMs');
  });
  it.each([NaN, Infinity, 8.64e15 + 1])('rejects invalid clocks %s', async (time) => {
    await expect(new LeiComplianceVerifier({ now: () => time }).verify(LEI)).rejects.toThrow(
      'clock',
    );
  });
  it('cross-checks recorded entity, jurisdiction and address without network access', async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    const verifier = new LeiComplianceVerifier({ fetchImpl, now, timeoutMs: 1000 });
    for (const address of ['10 Road, GB', '10 Road, United Kingdom']) {
      const result = await verifier.verify(LEI, {
        online: true,
        gleifRecord: fixture(),
        documentation: {
          ORG_NAME: '  EXAMPLE   BANK ',
          ORG_JURISDICTION: 'GB',
          ORG_PHYSICAL_ADDRESS: address,
        },
      });
      expect(result).toMatchObject({
        ok: true,
        complete: true,
        registrationVerified: true,
        registrationStatus: 'ISSUED',
      });
    }
    expect((await verifier.verify(LEI, { gleifRecord: fixture(), documentation: {} })).ok).toBe(
      true,
    );
    const result = await verifier.verify(LEI, {
      gleifRecord: fixture(),
      documentation: {
        ORG_NAME: 'Other Bank',
        ORG_JURISDICTION: 'US',
        ORG_PHYSICAL_ADDRESS: 'Road, US',
      },
    });
    expect(findings(result)).toEqual([
      'lei/entity-name',
      'lei/jurisdiction',
      'lei/address-country',
    ]);
    expect(result.ok).toBe(false);
    expect(fetchImpl).not.toHaveBeenCalled();
  });
  it.each(['LAPSED', 'RETIRED', 'DUPLICATE', 'MERGED'])(
    'reports registration status %s accurately',
    async (status) => {
      const value = fixture();
      value.data.attributes.registration.status = status;
      const result = await new LeiComplianceVerifier({ now }).verify(LEI, { gleifRecord: value });
      expect(result.ok).toBe(false);
      expect(findings(result)).toEqual(['lei/registration-status']);
    },
  );
  it.each([
    ['2026-01-01T00:00:00Z', 'lei/renewal-overdue'],
    ['2027-01-01T00:00:00Z', 'lei/renewal-due'],
  ])('reports renewal %s', async (date, rule) => {
    const value = fixture();
    value.data.attributes.registration.nextRenewalDate = date;
    expect(
      findings(await new LeiComplianceVerifier({ now }).verify(LEI, { gleifRecord: value })),
    ).toEqual([rule]);
  });
  it.each([
    () => null,
    () => ({ data: null }),
    () => {
      const f = fixture();
      f.data.id = 'other';
      return f;
    },
    () => {
      const f = fixture();
      f.data.attributes.lei = 'other';
      return f;
    },
    () => {
      const f = fixture();
      f.data.attributes.registration.nextRenewalDate = 'bad';
      return f;
    },
    () => {
      const f = fixture();
      f.data.attributes.entity.legalName.name = '';
      return f;
    },
  ])('rejects malformed or unrelated evidence', async (make) => {
    const result = await new LeiComplianceVerifier({ now }).verify(LEI, { gleifRecord: make() });
    expect(result.complete).toBe(false);
    expect(result.registrationVerified).toBe(false);
    expect(findings(result)).toContain('lei/invalid-evidence');
  });
  it('rejects malformed documentation', async () => {
    expect(
      findings(
        await new LeiComplianceVerifier({ now }).verify(LEI, {
          gleifRecord: fixture(),
          documentation: null,
        }),
      ),
    ).toContain('lei/invalid-evidence');
  });
  it('queries only the fixed GLEIF endpoint when explicitly online', async () => {
    const fetchImpl = vi
      .fn<typeof fetch>()
      .mockResolvedValue(new Response(JSON.stringify(fixture())));
    const result = await new LeiComplianceVerifier({ fetchImpl, now }).verify(LEI, {
      online: true,
    });
    expect(result.ok).toBe(true);
    expect(fetchImpl).toHaveBeenCalledWith(
      `https://api.gleif.org/api/v1/lei-records/${LEI}`,
      expect.objectContaining({ redirect: 'error', signal: expect.any(AbortSignal) }),
    );
  });
  it.each([new Response('', { status: 503 }), new Response('{'), new Response(' '.repeat(102401))])(
    'reports HTTP or malformed/oversized evidence as unavailable',
    async (response) => {
      const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(response);
      const result = await new LeiComplianceVerifier({ fetchImpl, now }).verify(LEI, {
        online: true,
      });
      expect(result.complete).toBe(false);
      expect(findings(result)).toEqual(['lei/unavailable']);
    },
  );
  it('reports transport failures without claiming GLEIF verification', async () => {
    const fetchImpl = vi.fn<typeof fetch>().mockRejectedValue(new Error('fixture timeout'));
    expect(
      findings(await new LeiComplianceVerifier({ fetchImpl, now }).verify(LEI, { online: true })),
    ).toEqual(['lei/unavailable']);
  });
});
