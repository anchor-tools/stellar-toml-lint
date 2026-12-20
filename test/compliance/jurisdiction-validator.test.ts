import { describe, expect, it } from 'vitest';
import {
  DEPRECATED_COUNTRY_CODES,
  FATF_BLACK_LIST,
  FATF_GREY_LIST,
  ISO3166_ALPHA2_TO_ALPHA3,
  ISO3166_ALPHA3_TO_ALPHA2,
  JurisdictionPolicyValidator,
  alpha2ToAlpha3,
  alpha3ToAlpha2,
  isValidAlpha2,
  isValidAlpha3,
  normalizeCountryCode,
} from '../../src/index.js';

describe('ISO 3166-1 lookup data', () => {
  it('embeds all 249 officially assigned alpha-2 and alpha-3 country codes', () => {
    expect(Object.keys(ISO3166_ALPHA2_TO_ALPHA3).length).toBe(249);
    expect(Object.keys(ISO3166_ALPHA3_TO_ALPHA2).length).toBe(249);
    expect(isValidAlpha2('US')).toBe(true);
    expect(isValidAlpha2('GB')).toBe(true);
    expect(isValidAlpha2('UK')).toBe(false);
    expect(isValidAlpha3('USA')).toBe(true);
    expect(isValidAlpha3('GBR')).toBe(true);
    expect(isValidAlpha3('ZZZ')).toBe(false);
    expect(alpha2ToAlpha3('us')).toBe('USA');
    expect(alpha2ToAlpha3('XX')).toBeNull();
    expect(alpha3ToAlpha2('usa')).toBe('US');
    expect(alpha3ToAlpha2('XXX')).toBeNull();
  });

  it('normalizes alpha-2 and alpha-3 codes and tracks canonical casing', () => {
    expect(normalizeCountryCode('US')).toEqual({
      alpha2: 'US',
      alpha3: 'USA',
      format: 'alpha2',
      canonicalCase: true,
    });
    expect(normalizeCountryCode('usa')).toEqual({
      alpha2: 'US',
      alpha3: 'USA',
      format: 'alpha3',
      canonicalCase: false,
    });
    expect(normalizeCountryCode('INVALID')).toBeNull();
    expect(DEPRECATED_COUNTRY_CODES.UK?.replacement).toBe('GB');
    expect(FATF_BLACK_LIST.has('KP')).toBe(true);
    expect(FATF_GREY_LIST.has('NG')).toBe(true);
  });
});

describe('JurisdictionPolicyValidator', () => {
  const validator = new JurisdictionPolicyValidator();

  it('accepts consistent canonical alpha-2 and alpha-3 policies across endpoints', () => {
    const report = validator.validate({
      stellar_toml: {
        allowed_countries: ['US', 'CA', 'GB'],
        blocked_countries: ['KP', 'IR'],
        currencies: [{ code: 'USD', country_codes: ['US', 'CA'] }],
      },
      sep6: {
        deposit: { USD: { country_codes: ['US', 'CA'] } },
        withdraw: { USD: { country_codes: ['US'] } },
      },
      sep24: {
        deposit: { USD: { country_codes: ['US', 'GB'] } },
      },
      sep38: {
        assets: [{ asset: 'iso4217:USD', country_codes: ['USA', 'CAN', 'GBR'] }],
      },
    });
    expect(report.ok).toBe(true);
    expect(report.findings).toEqual([]);
    expect(report.normalizedSources.sep38?.allowed).toEqual(['CA', 'GB', 'US']);
  });

  it('rejects non-object input and invalid section shapes', () => {
    expect(validator.validate(null).ok).toBe(false);
    const badSections = validator.validate({
      stellar_toml: 'bad',
      sep6: 123,
      sep24: { deposit: 'not-an-object', withdraw: { USD: null } },
      sep38: [],
    });
    expect(badSections.ok).toBe(false);
    expect(badSections.findings.map((f) => f.rule)).toContain('jurisdiction/invalid-section');
  });

  it('catches UK vs GB, deprecated codes (YU, AN), unknown codes, lowercase, duplicates, and mixed formats', () => {
    const report = validator.validate({
      allowed_countries: ['UK', 'YU', 'AN', 'ZZ', 'us', 'USA', '', 42],
      blocked_countries: 'not-an-array',
    });
    expect(report.ok).toBe(false);
    const rules = report.findings.map((f) => f.rule);
    expect(rules).toContain('jurisdiction/deprecated-code');
    expect(rules).toContain('jurisdiction/unknown-code');
    expect(rules).toContain('jurisdiction/non-canonical-case');
    expect(rules).toContain('jurisdiction/duplicate-code');
    expect(rules).toContain('jurisdiction/mixed-code-format');
    expect(rules).toContain('jurisdiction/invalid-code-type');
    expect(rules).toContain('jurisdiction/invalid-country-list');

    const ukFinding = report.findings.find((f) => f.message.includes('"UK"'));
    expect(ukFinding?.message).toContain('"GB"');
  });

  it('detects allowlist/denylist intersections even across alpha-2 vs alpha-3', () => {
    const report = validator.validate({
      allowed_countries: ['US', 'DE'],
      restricted_countries: ['USA'],
    });
    expect(report.ok).toBe(false);
    expect(report.findings).toContainEqual(
      expect.objectContaining({
        rule: 'jurisdiction/allow-deny-conflict',
        path: 'policy',
      }),
    );
  });

  it('detects cross-SEP conflicts when SEP-24 advertises a country blocked or omitted by SEP-38', () => {
    const blockedConflict = validator.validate({
      sep24: { country_codes: ['US', 'DE'] },
      sep38: { blocked_countries: ['DEU'] },
    });
    expect(blockedConflict.ok).toBe(false);
    expect(blockedConflict.findings).toContainEqual(
      expect.objectContaining({
        rule: 'jurisdiction/cross-sep-conflict',
        path: 'sep24<->sep38',
      }),
    );

    const allowlistConflict = validator.validate({
      sep24: { country_codes: ['US', 'FR'] },
      sep38: { country_codes: ['US'] },
    });
    expect(allowlistConflict.ok).toBe(false);
    expect(allowlistConflict.findings).toContainEqual(
      expect.objectContaining({
        rule: 'jurisdiction/cross-sep-conflict',
        path: 'sep24<->sep38',
      }),
    );
  });

  it('flags FATF black-list and grey-list exposures in strict compliance mode', () => {
    const strictValidator = new JurisdictionPolicyValidator({ strictCompliance: true });
    const report = strictValidator.validate({
      stellar_toml: {
        CURRENCIES: [null, { code: 'USD', allowed_countries: ['US', 'KP', 'NG'] }],
      },
      sep38: { assets: [null, { country_codes: ['US', 'KP', 'NG'] }] },
    });
    expect(report.ok).toBe(false);
    expect(report.strictCompliance).toBe(true);
    expect(report.findings).toContainEqual(
      expect.objectContaining({
        rule: 'jurisdiction/fatf-blacklist-exposure',
        severity: 'critical',
      }),
    );
    expect(report.findings).toContainEqual(
      expect.objectContaining({
        rule: 'jurisdiction/fatf-greylist-exposure',
        severity: 'warning',
      }),
    );

    // Inline strict_compliance flag overrides constructor default
    const inlineStrict = validator.validate({
      strict_compliance: true,
      allowed_countries: ['US', 'NG'],
    });
    expect(inlineStrict.ok).toBe(true); // grey-list is warning only
    expect(inlineStrict.findings[0]?.rule).toBe('jurisdiction/fatf-greylist-exposure');
  });

  it('flags non-canonical lowercase alpha-3 codes', () => {
    const report = validator.validate({ allowed_countries: ['gbr'] });
    expect(report.ok).toBe(false);
    expect(report.findings[0]?.message).toContain('"GBR"');
  });
});
