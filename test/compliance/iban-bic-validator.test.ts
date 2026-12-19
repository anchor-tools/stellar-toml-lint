import { describe, expect, it } from 'vitest';
import { IBAN_COUNTRY_SPECS, IbanBicValidator, ibanMod97 } from '../../src/index.js';

describe('IbanBicValidator', () => {
  const validator = new IbanBicValidator();

  it('embeds 85+ ISO 13616 country specifications', () => {
    expect(Object.keys(IBAN_COUNTRY_SPECS).length).toBeGreaterThanOrEqual(85);
  });

  it('validates real German, UK, French, and Brazilian IBANs', () => {
    for (const iban of [
      'DE89370400440532013000',
      'GB29NWBK60161331926819',
      'FR7630006000011234567890189',
      'BR9700360305000010009795493P1',
    ]) {
      const res = validator.validateIban(iban);
      expect(res.ok).toBe(true);
      expect(res.findings).toEqual([]);
      expect(ibanMod97(res.normalized)).toBe(1n);
    }
  });

  it('strips whitespace cleanly while warning on unnormalized whitespace', () => {
    const res = validator.validateIban('DE89 3704 0044 0532 0130 00');
    expect(res.ok).toBe(true);
    expect(res.normalized).toBe('DE89370400440532013000');
    expect(res.findings).toContainEqual(
      expect.objectContaining({
        rule: 'iban/unnormalized-whitespace',
        severity: 'warning',
      }),
    );
  });

  it('distinguishes checksum failures, wrong country lengths, BBAN mismatches, lowercase, format errors, and non-IBAN countries (NG)', () => {
    const badChecksum = validator.validateIban('DE88370400440532013000');
    expect(badChecksum.ok).toBe(false);
    expect(badChecksum.findings[0]?.rule).toBe('iban/invalid-checksum');

    const badLength = validator.validateIban('DE893704004405320130');
    expect(badLength.ok).toBe(false);
    expect(badLength.findings.some((f) => f.rule === 'iban/invalid-length')).toBe(true);

    const badBban = validator.validateIban('DE89ABCD00440532013000');
    expect(badBban.ok).toBe(false);
    expect(badBban.findings.some((f) => f.rule === 'iban/invalid-bban-format')).toBe(true);

    const nonIbanCountry = validator.validateIban('NG12000000000000000000');
    expect(nonIbanCountry.ok).toBe(false);
    expect(nonIbanCountry.findings[0]?.rule).toBe('iban/unsupported-country');

    const lower = validator.validateIban('de89370400440532013000');
    expect(lower.ok).toBe(false);
    expect(lower.findings[0]?.rule).toBe('iban/non-canonical-case');

    const malformed = validator.validateIban('1234-INVALID');
    expect(malformed.ok).toBe(false);
    expect(malformed.findings[0]?.rule).toBe('iban/invalid-format');
  });

  it('validates 8-char and 11-char SWIFT/BIC codes including Nigerian BICs', () => {
    const bic8 = validator.validateBic('DEUTDEFF');
    expect(bic8).toMatchObject({
      ok: true,
      institutionCode: 'DEUT',
      countryCode: 'DE',
      locationCode: 'FF',
      branchCode: null,
      isTestBic: false,
      isPassiveBic: false,
    });

    const bic11 = validator.validateBic('GTBINGLAXXX');
    expect(bic11).toMatchObject({
      ok: true,
      institutionCode: 'GTBI',
      countryCode: 'NG',
      locationCode: 'LA',
      branchCode: 'XXX',
    });
  });

  it('flags test BICs (location char 2 = 0), passive BICs (1), whitespace, lowercase, and structural errors', () => {
    const testBic = validator.validateBic('DEUTDEF0');
    expect(testBic.ok).toBe(true);
    expect(testBic.isTestBic).toBe(true);
    expect(testBic.findings[0]?.rule).toBe('bic/test-bic');

    const passiveBic = validator.validateBic('DEUTDEF1XXX');
    expect(passiveBic.ok).toBe(true);
    expect(passiveBic.isPassiveBic).toBe(true);
    expect(passiveBic.findings[0]?.rule).toBe('bic/passive-bic');

    const spaced = validator.validateBic(' DEUTDEFF ');
    expect(spaced.ok).toBe(true);
    expect(spaced.findings[0]?.rule).toBe('bic/unnormalized-whitespace');

    const lower = validator.validateBic('deutdeff');
    expect(lower.ok).toBe(false);
    expect(lower.findings[0]?.rule).toBe('bic/non-canonical-case');

    const badLen = validator.validateBic('DEUTDE');
    expect(badLen.ok).toBe(false);
    expect(badLen.findings[0]?.rule).toBe('bic/invalid-length');

    const badParts = validator.validateBic('1234XX!!###');
    expect(badParts.ok).toBe(false);
    const rules = badParts.findings.map((f) => f.rule);
    expect(rules).toContain('bic/invalid-bank-code');
    expect(rules).toContain('bic/invalid-country-code');
    expect(rules).toContain('bic/invalid-location-code');
    expect(rules).toContain('bic/invalid-branch-code');
  });

  it('audits SEP-6/SEP-31 withdrawal schema regex patterns and example fixtures', () => {
    const good = validator.auditWithdrawalSchema({
      fields: {
        bank_account_number: {
          pattern: '^[A-Z]{2}\\d{2}[A-Z0-9]{11,30}$',
          examples: ['DE89370400440532013000'],
        },
        bank_number: {
          pattern: '^[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?$',
          example: 'DEUTDEFF500',
        },
        unrelated_field: { pattern: '.*' },
        ignored_primitive: 'skip',
      },
    });
    expect(good.ok).toBe(true);
    expect(good.findings).toEqual([]);

    const bad = validator.auditWithdrawalSchema({
      iban: {
        pattern: '^DE\\d{20}$', // rejects GB/FR/BR
        examples: ['DE88370400440532013000', 123],
      },
      swift_bic: {
        pattern: '.*', // accepts invalid BICs
        examples: ['INVALID'],
      },
      bad_iban_regex: {
        pattern: '[unclosed',
      },
    });
    expect(bad.ok).toBe(false);
    const rules = bad.findings.map((f) => f.rule);
    expect(rules).toContain('schema/regex-rejects-valid-iban');
    expect(rules).toContain('schema/regex-accepts-invalid-bic');
    expect(rules).toContain('schema/invalid-regex');
    expect(rules).toContain('schema/invalid-example');
    expect(rules).toContain('iban/invalid-checksum');
    expect(rules).toContain('bic/invalid-length');

    expect(validator.auditWithdrawalSchema(null).ok).toBe(false);
  });
});
