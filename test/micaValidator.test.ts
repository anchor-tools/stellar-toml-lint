import { describe, expect, it, vi } from 'vitest';
import { MicaComplianceValidator } from '../src/compliance/micaValidator.js';
import { probePublicDisclosure } from '../src/compliance/disclosureProbe.js';
vi.mock('../src/compliance/disclosureProbe.js', () => ({
  probePublicDisclosure: vi.fn().mockResolvedValue(true),
}));
const now = () => Date.parse('2026-12-18T00:00:00Z');
const probeUrl = vi.fn().mockResolvedValue(true);
function fixture(): any {
  return {
    DOCUMENTATION: {
      ORG_LEI: '5493001KJTIIGC8Y1R12',
      ORG_LICENSING_AUTHORITY: 'Example EU Authority',
    },
    COMPLIANCE: {
      MICA: {
        whitepaper_url: 'https://issuer.example/whitepaper.pdf',
        licensing_id: 'EXAMPLE-LICENSE',
        redemption_policy_url: 'https://issuer.example/redemption',
        redemption_at_par: true,
        reserve_composition_url: 'https://issuer.example/reserves',
        complaints_email: 'complaints@issuer.example',
      },
    },
    CURRENCIES: [{ code: 'EURT', anchor_asset_type: 'fiat', anchor_asset: 'EUR' }],
  };
}
const rules = (r: { findings: { rule: string }[] }) => r.findings.map((x) => x.rule);
const online = () => new MicaComplianceValidator({ online: true, now, probeUrl });
describe('MiCA technical disclosure readiness', () => {
  it('checks a complete declared EMT without asserting legal authorization', async () => {
    const result = await online().validate(fixture());
    expect(result).toMatchObject({ ok: true, complete: true });
    expect(result.scope).toContain('not a legal');
    expect(result.currencies[0]).toMatchObject({
      classification: 'EMT',
      checksPassed: 9,
      checksTotal: 9,
      whitepaperReachable: true,
    });
    const md = online().toMarkdown(result);
    expect(md).toContain('EMT');
    expect(md).toContain('9/9');
    expect(md).toContain('true');
  });
  it('leaves reachability unknown by default and performs no implicit HTTP', async () => {
    const probe = vi.fn();
    const result = await new MicaComplianceValidator({ probeUrl: probe, now }).validate(fixture());
    expect(result.complete).toBe(false);
    expect(result.ok).toBe(false);
    expect(rules(result)).toContain('mica/whitepaper-not-checked');
    expect(probe).not.toHaveBeenCalled();
    expect(new MicaComplianceValidator().toMarkdown(result)).toContain('unconfirmed');
    expect((await new MicaComplianceValidator().validate(fixture())).checkedAt).toMatch(/^\d{4}-/);
  });
  it('uses the bounded public HTTPS probe only in explicit online mode', async () => {
    expect((await new MicaComplianceValidator({ online: true, now }).validate(fixture())).ok).toBe(
      true,
    );
    expect(probePublicDisclosure).toHaveBeenCalledWith('https://issuer.example/whitepaper.pdf');
  });
  it.each([NaN, Infinity, 8.64e15 + 1])('rejects an invalid clock %s', async (value) => {
    await expect(
      new MicaComplianceValidator({ now: () => value }).validate(fixture()),
    ).rejects.toThrow('clock');
  });
  it.each([
    null,
    [],
    {},
    { CURRENCIES: [] },
    { DOCUMENTATION: null },
    { COMPLIANCE: null },
    { COMPLIANCE: { MICA: null } },
    { CURRENCIES: [null] },
  ])('reports malformed documents', async (value) => {
    const result = await online().validate(value);
    expect(result.complete).toBe(false);
    expect(rules(result)).toContain('mica/invalid-document');
  });
  it.each([[], [''], [1], 'EUR'])('rejects malformed reference assets %s', async (references) => {
    const doc = fixture();
    doc.CURRENCIES[0].mica = { reference_assets: references };
    expect(rules(await online().validate(doc))).toContain('mica/invalid-document');
  });
  it.each([
    [{ reference_assets: ['EUR'] }, 'EMT'],
    [{ reference_assets: ['EUR', 'EUR'] }, 'EMT'],
    [{ reference_assets: ['EUR', 'USD'] }, 'ART'],
    [{ reference_assets: ['XAU'] }, 'ART'],
  ])('classifies explicit reference metadata %s', async (mica, expected) => {
    const doc = fixture();
    doc.CURRENCIES[0].mica = mica;
    expect((await online().validate(doc)).currencies[0]?.classification).toBe(expected);
  });
  it.each(['commodity', 'basket'])('classifies declared %s backing as ART', async (type) => {
    const doc = fixture();
    doc.CURRENCIES[0].anchor_asset_type = type;
    delete doc.CURRENCIES[0].anchor_asset;
    expect((await online().validate(doc)).currencies[0]?.classification).toBe('ART');
  });
  it.each([
    { is_asset_anchored: false },
    { anchor_asset_type: 'crypto' },
    { anchor_asset_type: 'utility' },
  ])('reports OTHER as unassessed', async (metadata) => {
    const doc = fixture();
    doc.CURRENCIES[0] = { ...metadata };
    const result = await online().validate(doc);
    expect(result.currencies[0]?.classification).toBe('OTHER');
    expect(result.complete).toBe(false);
    expect(rules(result)).toContain('mica/other-unassessed');
    expect(online().toMarkdown(result)).toContain('(missing code)');
  });
  it.each([{}, { anchor_asset_type: 'fiat', anchor_asset: 'BAD' }])(
    'leaves ambiguous classification undetermined',
    async (currency) => {
      const doc = fixture();
      doc.CURRENCIES = [currency];
      const result = await online().validate(doc);
      expect(result.currencies[0]?.classification).toBe('UNDETERMINED');
      expect(rules(result)).toContain('mica/classification');
    },
  );
  it('reports declared classification contradictions', async () => {
    const doc = fixture();
    doc.CURRENCIES[0].mica = { classification: 'ART' };
    expect(rules(await online().validate(doc))).toContain('mica/contradictory-classification');
    doc.CURRENCIES[0].mica.classification = 'EMT';
    expect((await online().validate(doc)).ok).toBe(true);
  });
  it.each([
    'whitepaper_url',
    'licensing_id',
    'redemption_policy_url',
    'reserve_composition_url',
    'complaints_email',
  ])('reports missing %s', async (field) => {
    const doc = fixture();
    delete doc.COMPLIANCE.MICA[field];
    const result = await online().validate(doc);
    expect(result.ok).toBe(false);
    expect(result.findings.some((x) => x.message.includes('MiCA'))).toBe(true);
  });
  it.each([
    'http://issuer.example/paper',
    'https://user:pass@issuer.example/paper',
    'https://issuer.example:444/paper',
    'not a url',
  ])('rejects unsafe disclosure URL %s', async (url) => {
    const doc = fixture();
    doc.COMPLIANCE.MICA.whitepaper_url = url;
    expect(rules(await online().validate(doc))).toContain('mica/whitepaper');
  });
  it('checks issuer LEI, authority and at-par disclosure', async () => {
    const doc = fixture();
    doc.DOCUMENTATION = { ORG_LEI: 'bad' };
    doc.COMPLIANCE.MICA.redemption_at_par = false;
    const result = await online().validate(doc);
    expect(rules(result)).toEqual(
      expect.arrayContaining(['mica/lei', 'mica/authority', 'mica/redemption']),
    );
    delete doc.DOCUMENTATION;
    delete doc.COMPLIANCE;
    expect((await online().validate(doc)).ok).toBe(false);
    doc.COMPLIANCE = {};
    expect((await online().validate(doc)).ok).toBe(false);
  });
  it.each([
    { offers_interest: true },
    { offers_yield: true },
    { interest_rate: '2.5' },
    { interest_rate: 1 },
  ])('detects prohibited EMT remuneration %s', async (extra) => {
    const doc = fixture();
    doc.CURRENCIES[0].mica = extra;
    expect(rules(await online().validate(doc))).toContain('mica/emt-interest');
  });
  it.each([0, '0'])('accepts an explicit zero interest rate %s', async (rate) => {
    const doc = fixture();
    doc.CURRENCIES[0].mica = { interest_rate: rate };
    expect((await online().validate(doc)).ok).toBe(true);
  });
  it('flags marketing for review without certifying its legal meaning', async () => {
    const doc = fixture();
    doc.CURRENCIES[0].desc = 'Earn a guaranteed yield on this token';
    doc.CURRENCIES[0].conditions = 'Held in reserve';
    const result = await online().validate(doc);
    expect(rules(result)).toContain('mica/emt-yield-claim');
    expect(result.findings[0]?.severity).toBe('warning');
    expect(online().toMarkdown(result)).toContain('Article 50');
  });
  it('reports unsuccessful and inconclusive probes separately', async () => {
    const unreachable = await new MicaComplianceValidator({
      online: true,
      now,
      probeUrl: async () => false,
    }).validate(fixture());
    expect(rules(unreachable)).toContain('mica/whitepaper-unreachable');
    expect(online().toMarkdown(unreachable)).toContain('false');
    const unknown = await new MicaComplianceValidator({
      online: true,
      now,
      probeUrl: async () => {
        throw new Error('DNS fixture failure');
      },
    }).validate(fixture());
    expect(unknown.complete).toBe(false);
    expect(rules(unknown)).toContain('mica/whitepaper-unavailable');
  });
  it('escapes untrusted Markdown cells and finding text', async () => {
    const doc = fixture();
    doc.CURRENCIES[0].code = '[x](url)|<script>\n';
    doc.CURRENCIES[0].mica = { classification: '[bad]' };
    const md = online().toMarkdown(await online().validate(doc));
    expect(md).not.toContain('<script>');
    expect(md).toContain('\\[x\\]');
  });
});
