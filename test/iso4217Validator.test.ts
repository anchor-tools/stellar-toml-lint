import { describe, expect, it } from 'vitest';
import { Iso4217CurrencyValidator } from '../src/compliance/iso4217Validator.js';
import { ISO4217_ACTIVE, ISO4217_WITHDRAWN } from '../src/compliance/iso4217Data.js';
import { lint } from '../src/lint.js';
const v = new Iso4217CurrencyValidator();
describe('ISO 4217 currency validation', () => {
  it.each([
    ['JPY', 0],
    ['KRW', 0],
    ['USD', 2],
    ['EUR', 2],
    ['NGN', 2],
    ['KWD', 3],
    ['BHD', 3],
  ])('checks official scale for %s', (code, decimals) => {
    expect(v.validateAsset(code, decimals)).toMatchObject({
      ok: true,
      code,
      minorUnits: decimals,
      kind: 'currency',
    });
    expect(v.validateAsset('iso4217:' + code, decimals).ok).toBe(true);
  });
  it('includes the dated complete source tables and four-decimal units', () => {
    expect(Object.keys(ISO4217_ACTIVE).length).toBeGreaterThan(170);
    expect(Object.keys(ISO4217_WITHDRAWN).length).toBeGreaterThan(120);
    expect(v.validateAsset('CLF', 4)).toMatchObject({
      kind: 'fund',
      minorUnits: 4,
      numeric: '990',
    });
    expect(v.validateAsset('USD').ok).toBe(true);
  });
  it.each(['HRK', 'VEF', 'VEB', 'ZWD'])('warns on withdrawn %s and names a successor', (code) => {
    const result = v.validateAsset(code);
    expect(result.kind).toBe('withdrawn');
    expect(result.findings[0]?.message).toContain('successor');
    expect(result.ok).toBe(false);
  });
  it('does not invent a successor for historic codes without a curated mapping', () => {
    expect(v.validateAsset('ADP').findings[0]?.message).toContain('consult the SIX historic list');
  });
  it.each([
    ['XTS', 'test'],
    ['XXX', 'no-currency'],
    ['XAU', 'metal'],
    ['XAG', 'metal'],
    ['XDR', 'fund'],
    ['XAD', 'fund'],
  ])('distinguishes %s from fiat', (code, kind) => {
    const result = v.validateAsset(code);
    expect(result.kind).toBe(kind);
    expect(result.ok).toBe(false);
  });
  it('preserves N.A. minor units instead of inventing a numeric scale', () => {
    const result = v.validateAsset('XAU', 2);
    expect(result.minorUnits).toBeNull();
    expect(result.findings.map((x) => x.rule)).toContain('iso4217/unspecified-minor-unit');
  });
  it.each([undefined, null, 1, '', 'USDOLLAR', 'usd', 'iso4217:usd', 'stellar:USD', ' USD'])(
    'rejects syntax %s',
    (value) => {
      expect(v.validateAsset(value).findings[0]?.rule).toBe('iso4217/syntax');
    },
  );
  it('rejects unknown codes and prototype keys', () => {
    expect(v.validateAsset('ZZZ').findings[0]?.rule).toBe('iso4217/unknown-code');
    expect(v.validateAsset('toString').ok).toBe(false);
  });
  it.each([-1, 8, 1.5, '2', null, NaN, Infinity])(
    'rejects invalid decimal scale %s',
    (decimals) => {
      expect(v.validateAsset('USD', decimals).findings[0]?.rule).toBe('iso4217/display-decimals');
    },
  );
  it('requires explicit intentional sub-cent precision and retains the bank scale', () => {
    expect(v.validateAsset('JPY', 2).ok).toBe(false);
    expect(v.validateAsset('USD', 7).ok).toBe(false);
    const result = v.validateAsset('USD', 7, true);
    expect(result.ok).toBe(true);
    expect(result.minorUnits).toBe(2);
    expect(result.notes[0]).toContain('rounding policy');
    expect(v.validateAsset('KWD', 2, true).ok).toBe(false);
  });
  it('checks fiat currency entries and SEP-38 identifiers, skipping crypto', () => {
    const result = v.validate(
      {
        CURRENCIES: [
          { anchor_asset_type: 'fiat', anchor_asset: 'USD', display_decimals: 2 },
          { anchor_asset_type: 'crypto', anchor_asset: 'XLM' },
          {
            anchor_asset_type: 'fiat',
            anchor_asset: 'JPY',
            display_decimals: 2,
            iso4217_sub_cent_precision: true,
          },
        ],
      },
      ['iso4217:EUR'],
    );
    expect(result.ok).toBe(true);
    expect(result.currencies).toHaveLength(3);
    expect(v.validate({}).ok).toBe(true);
    expect(v.validate({}, ['iso4217:BAD']).ok).toBe(false);
  });
  it.each([null, [], { CURRENCIES: {} }, { CURRENCIES: [null] }])(
    'reports malformed documents',
    (doc) => {
      expect(v.validate(doc).findings[0]?.rule).toBe('iso4217/invalid-document');
    },
  );
  it('integrates a deliberately opt-in rule without changing normal SEP-1 output', () => {
    const source =
      '[[CURRENCIES]]\nanchor_asset_type="fiat"\nanchor_asset="JPY"\ndisplay_decimals=2\n';
    const hasRule = (options = {}) =>
      lint(source, options).diagnostics.some((x) => x.rule === 'currencies/iso4217');
    expect(hasRule()).toBe(false);
    expect(hasRule({ rules: { 'currencies/iso4217': 'off' } })).toBe(false);
    expect(hasRule({ rules: { 'currencies/iso4217': 'warning' } })).toBe(true);
    expect(
      lint('[[CURRENCIES]]\nanchor_asset_type="fiat"\nanchor_asset="USD"\ndisplay_decimals=2\n', {
        rules: { 'currencies/iso4217': 'warning' },
      }).diagnostics.some((x) => x.rule === 'currencies/iso4217'),
    ).toBe(false);
  });
});
