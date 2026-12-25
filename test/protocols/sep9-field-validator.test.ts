import { describe, expect, it } from 'vitest';
import {
  ISO639_1_CODES,
  ISO639_2_CODES,
  SEP9_ALIASES,
  SEP9_BCP47_PATTERN,
  SEP9_CARD_EXPIRY_PATTERN,
  SEP9_CARD_FIELDS,
  SEP9_FIELDS,
  SEP9_FIELD_DICTIONARY,
  SEP9_FIELD_NAMES,
  SEP9_FINANCIAL_ACCOUNT_FIELDS,
  SEP9_LEGACY_ALIASES,
  SEP9_NATURAL_PERSON_FIELDS,
  SEP9_ORGANIZATION_FIELDS,
  SEP9_REGISTRY,
  SEP9_TYPE_NAMES,
  type Sep9FieldDefinition,
} from '../../src/protocols/sep9Registry.js';
import {
  SEP9_GRANDFATHERED_TAGS,
  Sep9FieldValidator,
  buildSep9JsonSchema,
  exportSep9JsonSchema,
  isValidBcp47LanguageTag,
  isValidBinaryValue,
  isValidCountryCode,
  isValidE164,
  isValidEmail,
  isValidHttpUrl,
  isValidIpAddress,
  isValidIso8601Date,
  isValidIsoDate,
  isValidNumberValue,
  renderSep9Report,
  sep9JsonSchema,
  suggestSep9Field,
  validateSep9,
  validateSep9Payload,
  validateSep9Schema,
  type Sep9ValidationReport,
} from '../../src/protocols/sep9FieldValidator.js';
import { SEP9_KYC_FIELDS } from '../../src/rules/sep12-schema.js';

const validPayload = {
  family_name: 'Lovelace',
  first_name: 'Ada',
  additional_name: 'Augusta',
  address_country_code: 'GBR',
  state_or_province: 'London',
  city: 'London',
  postal_code: 'SW1A 1AA',
  address: '10 Downing Street\nLondon',
  mobile_number: '+442071838750',
  mobile_number_format: 'E.164',
  email_address: 'ada@example.com',
  birth_date: '1815-12-10',
  birth_place: 'London',
  birth_country_code: 'GBR',
  tax_id: 'TAX-123',
  tax_id_name: 'UTR',
  occupation: 2512,
  employer_name: 'Analytical Engine Ltd',
  employer_address: 'London',
  language_code: 'en-GB',
  id_type: 'passport',
  id_country_code: 'GBR',
  id_issue_date: '2020-02-29',
  id_expiration_date: '2030-02-28',
  id_number: 'P123456',
  photo_id_front: 'base64-front',
  photo_id_back: 'base64-back',
  notary_approval_of_photo_id: 'base64-notary',
  ip_address: '192.168.1.1',
  photo_proof_residence: 'base64-residence',
  sex: 'female',
  proof_of_income: 'base64-income',
  proof_of_liveness: 'base64-liveness',
  referral_id: 'REF-1',
  bank_name: 'Example Bank',
  bank_account_type: 'checking',
  bank_account_number: '123456789',
  bank_number: '021000021',
  bank_phone_number: '+12125550100',
  bank_branch_number: '001',
  external_transfer_memo: 'memo',
  clabe_number: '032180000118359719',
  cbu_number: '2850590940090418135201',
  cbu_alias: 'example.alias',
  mobile_money_number: '+14155552671',
  mobile_money_provider: 'Example Mobile',
  crypto_address: 'GABC',
  'organization.name': 'Example Org',
  'organization.VAT_number': 'VAT123',
  'organization.registration_number': 'REG123',
  'organization.registration_date': '2000-02-29',
  'organization.registered_address': 'London',
  'organization.number_of_shareholders': '10',
  'organization.shareholder_name': 'Ada Lovelace',
  'organization.photo_incorporation_doc': 'base64-incorporation',
  'organization.photo_proof_address': 'base64-org-address',
  'organization.address_country_code': 'GBR',
  'organization.state_or_province': 'London',
  'organization.city': 'London',
  'organization.postal_code': 'SW1A 1AA',
  'organization.director_name': 'Ada Lovelace',
  'organization.website': 'https://example.com',
  'organization.email': 'org@example.com',
  'organization.phone': '+442071838750',
  'card.number': '4111111111111111',
  'card.expiration_date': '29-11',
  'card.cvc': '123',
  'card.holder_name': 'Ada Lovelace',
  'card.network': 'Visa',
  'card.postal_code': 'SW1A 1AA',
  'card.country_code': 'GB',
  'card.state_or_province': 'London',
  'card.city': 'London',
  'card.address': 'London',
  'card.token': 'tok_123',
};

function codes(report: Sep9ValidationReport): string[] {
  return report.findings.map((finding) => finding.rule);
}

describe('SEP-9 registry', () => {
  it('contains the complete official dictionary with aliases, types and constraints', () => {
    expect(SEP9_FIELDS).toHaveLength(78);
    expect(new Set(SEP9_FIELD_NAMES).size).toBe(SEP9_FIELD_NAMES.length);
    expect(SEP9_FIELD_NAMES).toEqual([...SEP9_KYC_FIELDS]);
    expect(SEP9_FIELD_DICTIONARY).toBe(SEP9_REGISTRY);
    expect(SEP9_NATURAL_PERSON_FIELDS).toHaveLength(36);
    expect(SEP9_FINANCIAL_ACCOUNT_FIELDS).toHaveLength(14);
    expect(SEP9_ORGANIZATION_FIELDS).toHaveLength(17);
    expect(SEP9_CARD_FIELDS).toHaveLength(11);
    expect(SEP9_REGISTRY.given_name).toMatchObject({
      type: 'string',
      category: 'natural',
      format: 'text',
      required: false,
      aliases: ['first_name'],
    });
    expect(SEP9_REGISTRY.family_name!.aliases).toEqual(['last_name']);
    expect(SEP9_REGISTRY.birth_date).toMatchObject({ type: 'date', format: 'iso-date' });
    expect(SEP9_REGISTRY.occupation).toMatchObject({ type: 'number', format: 'isco' });
    expect(SEP9_REGISTRY.mobile_number!.format).toBe('e164');
    expect(SEP9_REGISTRY.mobile_money_number!.format).toBe('e164');
    expect(SEP9_REGISTRY.bank_phone_number!.format).toBe('e164');
    expect(SEP9_REGISTRY['organization.phone']!.format).toBe('e164');
    expect(SEP9_REGISTRY['organization.website']!.format).toBe('url');
    expect(SEP9_REGISTRY['organization.email']!.format).toBe('email');
    expect(SEP9_REGISTRY['organization.registration_date']!.format).toBe('iso-date');
    expect(SEP9_REGISTRY['organization.number_of_shareholders']!.type).toBe('number');
    expect(SEP9_REGISTRY['card.expiration_date']).toMatchObject({
      type: 'date',
      format: 'card-expiry',
    });
    expect(SEP9_REGISTRY.crypto_memo!.deprecated).toBe(true);
    expect(SEP9_REGISTRY.sex!.values).toEqual(['male', 'female', 'other']);
    expect(SEP9_REGISTRY.bank_account_type!.values).toEqual(['checking', 'savings']);
    expect(SEP9_ALIASES).toEqual({ last_name: 'family_name', first_name: 'given_name' });
    expect(SEP9_LEGACY_ALIASES.phone_number).toBe('mobile_number');
    expect(SEP9_TYPE_NAMES).toEqual(new Set(['string', 'date', 'number', 'binary']));
    expect(SEP9_BCP47_PATTERN.test('en-US')).toBe(true);
    expect(SEP9_CARD_EXPIRY_PATTERN.test('29-11')).toBe(true);
    expect(ISO639_1_CODES.has('en')).toBe(true);
    expect(ISO639_2_CODES.has('eng')).toBe(true);
    expect(SEP9_FIELDS.every((entry: Sep9FieldDefinition) => entry.pattern instanceof RegExp)).toBe(
      true,
    );
  });
});

describe('format validators', () => {
  it('validates E.164 numbers', () => {
    expect(isValidE164('+14155552671')).toBe(true);
    expect(isValidE164('+442071838750')).toBe(true);
    expect(isValidE164('+123456789012345')).toBe(true);
    expect(isValidE164('+1')).toBe(false);
    expect(isValidE164('14155552671')).toBe(false);
    expect(isValidE164('+04155552671')).toBe(false);
    expect(isValidE164('+1 415 555 2671')).toBe(false);
    expect(isValidE164('+1234567890123456')).toBe(false);
    expect(isValidE164(14155552671)).toBe(false);
    expect(isValidE164('')).toBe(false);
  });

  it('validates leap-year and calendar ISO dates', () => {
    expect(isValidIsoDate('2024-02-29')).toBe(true);
    expect(isValidIsoDate('2000-02-29')).toBe(true);
    expect(isValidIsoDate('1999-12-31')).toBe(true);
    expect(isValidIso8601Date('1976-07-04')).toBe(true);
    expect(isValidIsoDate('1900-02-29')).toBe(false);
    expect(isValidIsoDate('2023-02-29')).toBe(false);
    expect(isValidIsoDate('2024-02-30')).toBe(false);
    expect(isValidIsoDate('2024-13-01')).toBe(false);
    expect(isValidIsoDate('2024-00-10')).toBe(false);
    expect(isValidIsoDate('2024-01-00')).toBe(false);
    expect(isValidIsoDate('2024-1-01')).toBe(false);
    expect(isValidIsoDate('2024/01/01')).toBe(false);
    expect(isValidIsoDate(20240101)).toBe(false);
    expect(isValidIsoDate('')).toBe(false);
  });

  it('validates ISO 3166-1 alpha-2 and alpha-3 country codes', () => {
    expect(isValidCountryCode('US')).toBe(true);
    expect(isValidCountryCode('USA')).toBe(true);
    expect(isValidCountryCode('GBR')).toBe(true);
    expect(isValidCountryCode('US', 'alpha2')).toBe(true);
    expect(isValidCountryCode('USA', 'alpha2')).toBe(false);
    expect(isValidCountryCode('USA', 'alpha3')).toBe(true);
    expect(isValidCountryCode('US', 'alpha3')).toBe(false);
    expect(isValidCountryCode('ZZ')).toBe(false);
    expect(isValidCountryCode('ZZZ')).toBe(false);
    expect(isValidCountryCode('UK')).toBe(false);
    expect(isValidCountryCode('U')).toBe(false);
    expect(isValidCountryCode('USA1')).toBe(false);
    expect(isValidCountryCode(1)).toBe(false);
  });

  it('validates BCP-47 language tags including extensions and grandfathered tags', () => {
    for (const tag of [
      'en',
      'en-US',
      'zh-Hant-TW',
      'sr-Latn-RS',
      'es-419',
      'de-CH-1901',
      'fil',
      'qaa',
      'haw',
      'x-private',
      'en-x-private',
      'en-US-u-ca-gregory',
      'en-a-bbb',
      'i-klingon',
      'zh-min-nan',
      'en-abc-def-ghi',
    ]) {
      expect(isValidBcp47LanguageTag(tag)).toBe(true);
    }
    for (const tag of [
      '',
      ' english',
      'en ',
      'english',
      'e',
      'zz',
      'zzz',
      'en--US',
      'en-US-',
      'en-a',
      'en-u',
      'en-x',
      'en-x-',
      'x',
      'en-a-b',
      'en-123456789',
      'en-abc-def-ghi-jkl',
      'en-US-a-bbb-bad!',
      123,
    ]) {
      expect(isValidBcp47LanguageTag(tag)).toBe(false);
    }
  });

  it('validates emails, HTTP URLs, IP addresses, numbers and binary values', () => {
    expect(isValidEmail('ada@example.com')).toBe(true);
    expect(isValidEmail('bad')).toBe(false);
    expect(isValidEmail(null)).toBe(false);
    expect(isValidHttpUrl('https://example.com/path')).toBe(true);
    expect(isValidHttpUrl('http://localhost:8000')).toBe(true);
    expect(isValidHttpUrl('ftp://example.com')).toBe(false);
    expect(isValidHttpUrl('not a url')).toBe(false);
    expect(isValidHttpUrl(42)).toBe(false);
    expect(isValidIpAddress('192.168.1.1')).toBe(true);
    expect(isValidIpAddress('0.0.0.0')).toBe(true);
    expect(isValidIpAddress('255.255.255.255')).toBe(true);
    expect(isValidIpAddress('256.1.1.1')).toBe(false);
    expect(isValidIpAddress('01.2.3.4')).toBe(false);
    expect(isValidIpAddress('1.2.3')).toBe(false);
    expect(isValidIpAddress('1.2.3.4.5')).toBe(false);
    expect(isValidIpAddress('::')).toBe(true);
    expect(isValidIpAddress('::1')).toBe(true);
    expect(isValidIpAddress('2001:db8::1')).toBe(true);
    expect(isValidIpAddress('::ffff:192.0.2.128')).toBe(true);
    expect(isValidIpAddress('1:2:3:4:5:6:7:8')).toBe(true);
    expect(isValidIpAddress('1:2:3:4:5:6:7')).toBe(false);
    expect(isValidIpAddress('1:2:3:4:5:6:7:8:9')).toBe(false);
    expect(isValidIpAddress('1:::2')).toBe(false);
    expect(isValidIpAddress('1::2::3')).toBe(false);
    expect(isValidIpAddress('gggg::1')).toBe(false);
    expect(isValidIpAddress('1.2.3.4:5')).toBe(false);
    expect(isValidIpAddress('1.2.3.a')).toBe(false);
    expect(isValidIpAddress('1:2:3:4:5:6:7:')).toBe(false);
    expect(isValidIpAddress('::ffff:999.1.1.1')).toBe(false);
    expect(isValidIpAddress('1:2:3:4:5:6:7:12345')).toBe(false);
    expect(isValidIpAddress('1.2.3.4:5.6.7.8')).toBe(false);
    expect(isValidIpAddress('::ffff:192.0.2.128:1')).toBe(false);
    expect(isValidIpAddress(42)).toBe(false);
    expect(isValidNumberValue(2512)).toBe(true);
    expect(isValidNumberValue('2512')).toBe(true);
    expect(isValidNumberValue('-1.5')).toBe(true);
    expect(isValidNumberValue(Number.NaN)).toBe(false);
    expect(isValidNumberValue('abc')).toBe(false);
    expect(isValidBinaryValue('abc')).toBe(true);
    expect(isValidBinaryValue(new Uint8Array([1]))).toBe(true);
    expect(isValidBinaryValue(new Uint8Array())).toBe(false);
    expect(isValidBinaryValue('')).toBe(false);
    expect(isValidBinaryValue(1)).toBe(false);
    expect(SEP9_GRANDFATHERED_TAGS.has('i-klingon')).toBe(true);
  });
});

describe('typo suggestions', () => {
  it('suggests canonical SEP-9 names for close misspellings', () => {
    expect(suggestSep9Field('first_name')).toBeUndefined();
    expect(suggestSep9Field('frist_name')).toEqual({
      field: 'frist_name',
      suggestion: 'first_name',
      distance: 2,
    });
    expect(suggestSep9Field('organization.vat_number')).toEqual({
      field: 'organization.vat_number',
      suggestion: 'organization.VAT_number',
      distance: 0,
    });
    expect(suggestSep9Field('phone_number')).toMatchObject({ suggestion: 'mobile_number' });
    expect(suggestSep9Field('birthdate')).toMatchObject({ suggestion: 'birth_date' });
    expect(suggestSep9Field('firstname')).toMatchObject({ suggestion: 'first_name' });
    expect(suggestSep9Field('vat_number')).toMatchObject({
      suggestion: 'organization.VAT_number',
    });
    expect(suggestSep9Field('loyalty_tier')).toBeUndefined();
  });
});

describe('payload validation', () => {
  it('accepts a complete valid SEP-9 sample payload', () => {
    const report = validateSep9Payload(validPayload);
    expect(report.ok).toBe(true);
    expect(report.mode).toBe('payload');
    expect(report.fields).toHaveLength(75);
    expect(report.validated).toHaveLength(75);
    expect(report.unknownFields).toEqual([]);
    expect(report.findings).toEqual([]);
    expect(report.diagnostics).toBe(report.findings);
  });

  it('accepts alternate string/numeric representations and binary buffers', () => {
    const report = validateSep9Payload({
      last_name: 'Doe',
      given_name: 'Jane',
      occupation: '2512',
      'organization.number_of_shareholders': 25,
      photo_id_front: new Uint8Array([1, 2]),
      mobile_number_format: 'hash',
      mobile_number: 'sha256:abc',
      crypto_memo: 'tag',
    });
    expect(report.ok).toBe(true);
    expect(codes(report)).toEqual(['sep9/deprecated-field']);
    expect(report.findings[0]?.suggestion).toContain('external_transfer_memo');
  });

  it('reports invalid phone, date, country, email, URL, IP, enum and card formats', () => {
    const report = validateSep9Payload({
      mobile_number: '+1 415',
      bank_phone_number: '5551234',
      mobile_money_number: 'not-a-number',
      'organization.phone': '+0123',
      birth_date: '2023-02-29',
      id_issue_date: '2020-13-01',
      id_expiration_date: '2020-01-01',
      'organization.registration_date': 'not-a-date',
      address_country_code: 'US',
      birth_country_code: 'ZZZ',
      id_country_code: 'ZZ',
      'organization.address_country_code': 'USA',
      'card.country_code': 'USA',
      email_address: 'bad-email',
      'organization.email': 'bad-org-email',
      'organization.website': 'ftp://example.com',
      ip_address: '999.1.1.1',
      sex: 'unknown',
      bank_account_type: 'credit',
      occupation: 'abc',
      'organization.number_of_shareholders': 'many',
      'card.expiration_date': '13-25',
      'card.cvc': '12',
      'card.number': '123456',
      'organization.photo_incorporation_doc': '',
      'card.token': 123,
    });
    expect(report.ok).toBe(false);
    expect(codes(report)).toEqual(
      expect.arrayContaining([
        'sep9/invalid-phone-number',
        'sep9/invalid-date',
        'sep9/invalid-country-code',
        'sep9/invalid-email',
        'sep9/invalid-url',
        'sep9/invalid-ip-address',
        'sep9/invalid-value',
      ]),
    );
  });

  it('reports non-canonical lowercase country codes as warnings', () => {
    const report = validateSep9Payload({
      address_country_code: 'usa',
      'card.country_code': 'gb',
    });
    expect(report.ok).toBe(true);
    expect(codes(report)).toEqual([
      'sep9/non-canonical-country-code',
      'sep9/non-canonical-country-code',
    ]);
    expect(report.findings[0]?.suggestion).toBe('USA');
  });

  it('handles mobile_number_format behavior and warnings', () => {
    expect(validateSep9Payload({ mobile_number: 'hash123', mobile_number_format: 'hash' }).ok).toBe(
      true,
    );
    expect(
      validateSep9Payload({ mobile_number: 'hash123', mobile_number_format: 'HASH' }).findings,
    ).toEqual([]);
    expect(
      validateSep9Payload({ mobile_number: '+14155552671', mobile_number_format: 'e164' }).ok,
    ).toBe(true);
    expect(
      validateSep9Payload({ mobile_number: 'not-e164', mobile_number_format: 'E.164' }).ok,
    ).toBe(false);
    const unknown = validateSep9Payload({
      mobile_number: 'not-e164',
      mobile_number_format: 'custom',
    });
    expect(unknown.ok).toBe(true);
    expect(codes(unknown)).toContain('sep9/unsupported-mobile-number-format');
    expect(validateSep9Payload({ mobile_number_format: 5 }).ok).toBe(false);
  });

  it('handles empty values, invalid JSON types, and all field value branches', () => {
    const report = validateSep9Payload({
      first_name: '',
      mobile_number: 'not-e164',
      city: 123,
      photo_id_front: 42,
      language_code: 'english',
      id_number: '  ',
      address: '   ',
      occupation: '12.5',
      'organization.number_of_shareholders': 10,
    });
    expect(report.ok).toBe(false);
    expect(codes(report)).toContain('sep9/invalid-value');
    expect(codes(report)).toContain('sep9/invalid-phone-number');
    expect(codes(report)).toContain('sep9/invalid-language-tag');
  });

  it('reports close typo names, accepts far custom fields, and enforces strict mode', () => {
    const typo = validateSep9Payload({
      frist_name: 'Ada',
      loyalty_tier: 'gold',
    });
    expect(typo.ok).toBe(false);
    expect(typo.unknownFields).toEqual(['frist_name', 'loyalty_tier']);
    expect(typo.customFields).toEqual(['loyalty_tier']);
    expect(typo.suggestions).toEqual([
      { field: 'frist_name', suggestion: 'first_name', distance: 2 },
    ]);
    expect(typo.findings[0]).toMatchObject({
      rule: 'sep9/unknown-field',
      severity: 'error',
      field: 'frist_name',
      suggestion: 'first_name',
      expected: 'first_name',
    });

    const strict = validateSep9Payload({ loyalty_tier: 'gold' }, { allowUnknown: false });
    expect(strict.ok).toBe(false);
    expect(codes(strict)).toEqual(['sep9/custom-field']);
    expect(strict.findings[0]?.severity).toBe('error');
  });

  it('checks required fields from options', () => {
    const missing = validateSep9Payload(
      { first_name: 'Ada' },
      { required: ['birth_date', 'frist_name', 'loyalty_tier'] },
    );
    expect(missing.ok).toBe(false);
    expect(missing.missingRequired).toEqual(['birth_date']);
    expect(codes(missing)).toEqual(['sep9/missing-required-field', 'sep9/unknown-field']);

    const strictCustom = validateSep9Payload(
      { first_name: 'Ada' },
      { required: ['loyalty_tier'], allowUnknown: false },
    );
    expect(strictCustom.ok).toBe(false);

    const present = validateSep9Payload(
      { first_name: 'Ada', birth_date: '1815-12-10' },
      { required: ['first_name', 'birth_date'] },
    );
    expect(present.ok).toBe(true);
  });

  it('handles explicit payload mode and non-object inputs', () => {
    const notRecord = validateSep9Payload([] as unknown as Record<string, unknown>, {
      mode: 'payload',
    });
    expect(notRecord.ok).toBe(true);
    const viaValidate = validateSep9('not-an-object', { mode: 'payload' });
    expect(viaValidate.ok).toBe(false);
    expect(codes(viaValidate)).toEqual(['sep9/invalid-payload']);
    const autoInvalid = validateSep9(42);
    expect(autoInvalid.ok).toBe(false);
    expect(codes(autoInvalid)).toEqual(['sep9/invalid-payload']);
  });
});

describe('schema declaration validation', () => {
  it('validates anchor field declarations in object, array and JSON Schema shapes', () => {
    const objectShape = validateSep9Schema({
      fields: {
        first_name: { type: 'string', description: 'Given name' },
        birth_date: { type: 'date' },
        occupation: { type: 'number' },
        photo_id_front: { type: 'binary' },
      },
    });
    expect(objectShape.ok).toBe(true);
    expect(objectShape.mode).toBe('schema');
    expect(objectShape.validated).toEqual([
      'first_name',
      'birth_date',
      'occupation',
      'photo_id_front',
    ]);

    const arrayShape = validateSep9Schema([
      'first_name',
      { name: 'birth_date', type: 'date' },
      { field: 'occupation', type: 'number' },
      { key: 'photo_id_front', type: 'binary' },
      { type: 'string' },
      42,
    ]);
    expect(arrayShape.ok).toBe(true);
    expect(arrayShape.validated).toEqual([
      'first_name',
      'birth_date',
      'occupation',
      'photo_id_front',
    ]);

    const jsonSchemaShape = validateSep9Schema({
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      type: 'object',
      properties: {
        first_name: { type: 'string' },
        mobile_number: { type: 'string', pattern: '^\\+[0-9]+$' },
      },
      required: ['first_name'],
    });
    expect(jsonSchemaShape.ok).toBe(true);

    const shorthand = validateSep9Schema({
      fields: {
        first_name: 'string',
        birth_date: 'date',
      },
    });
    expect(shorthand.ok).toBe(true);

    const untyped = validateSep9Schema({
      fields: {
        first_name: { description: 'Given name' },
      },
    });
    expect(untyped.ok).toBe(true);

    const empty = validateSep9Schema('not-a-schema');
    expect(empty.ok).toBe(true);
    expect(empty.fields).toEqual([]);
  });

  it('reports type mismatches, unsupported types, invalid regex and required fields', () => {
    const report = validateSep9Schema({
      fields: {
        birth_date: { type: 'string' },
        first_name: { type: 'number' },
        occupation: { type: 'integer' },
        mobile_number: { type: 7 },
        city: { type: 'string', pattern: '[unclosed' },
        custom_note: { type: 'string' },
        frist_name: { type: 'string' },
      },
      required: ['first_name', 'birth_place', 'frist_name', 'custom_req'],
    });
    expect(report.ok).toBe(false);
    expect(codes(report)).toEqual(
      expect.arrayContaining([
        'sep9/noncanonical-field-type',
        'sep9/incompatible-field-type',
        'sep9/invalid-field-type',
        'sep9/invalid-pattern',
        'sep9/missing-required-field',
        'sep9/unknown-field',
      ]),
    );
    expect(report.missingRequired).toEqual(['birth_place']);
    expect(
      report.findings.find((finding) => finding.rule === 'sep9/invalid-pattern')?.suggestion,
    ).toBeTruthy();
  });

  it('supports required object maps, field-level required and strict unknown schemas', () => {
    const report = validateSep9Schema(
      {
        fields: {
          first_name: { type: 'string', required: true },
          birth_date: { type: 'date', required: false },
          custom_note: { type: 'string' },
        },
        required: { first_name: true, birth_date: true },
      },
      { strictUnknown: true } as never,
    );
    expect(report.ok).toBe(true);
    expect(report.missingRequired).toEqual([]);

    const missing = validateSep9Schema(
      {
        fields: {
          custom_note: { type: 'string' },
        },
      },
      { allowUnknown: false, required: ['birth_date'] },
    );
    expect(missing.ok).toBe(false);
    expect(codes(missing)).toEqual(['sep9/custom-field', 'sep9/missing-required-field']);

    const invalidRegex = validateSep9Schema({
      fields: { city: { type: 'string', pattern: '(' } },
    });
    expect(codes(invalidRegex)).toEqual(['sep9/invalid-pattern']);

    const typoOnly = validateSep9Schema({
      fields: { frist_name: { type: 'string' } },
      required: ['custom_absent'],
    });
    expect(typoOnly.ok).toBe(false);
    expect(codes(typoOnly)).toEqual(['sep9/unknown-field']);

    const customRequiredStrict = validateSep9Schema(
      { fields: { first_name: 'string' } },
      { allowUnknown: false, required: ['custom_absent'] },
    );
    expect(customRequiredStrict.ok).toBe(false);
    expect(codes(customRequiredStrict)).toEqual(['sep9/custom-field']);
  });

  it('auto-detects schema declarations and wrapped payloads', () => {
    expect(validateSep9({ first_name: 'Ada' })).toMatchObject({
      ok: true,
      mode: 'payload',
    });
    expect(validateSep9({ fields: { first_name: 'Ada' } })).toMatchObject({
      ok: true,
      mode: 'payload',
      validated: ['first_name'],
    });
    expect(
      validateSep9({
        fields: { first_name: { type: 'string' } },
      }),
    ).toMatchObject({ ok: true, mode: 'schema' });
    expect(validateSep9({ first_name: { type: 'string' } })).toMatchObject({
      ok: true,
      mode: 'schema',
    });
    expect(validateSep9(['first_name'])).toMatchObject({ ok: true, mode: 'schema' });
    expect(validateSep9({ $schema: 'https://json-schema.org/draft/2020-12/schema' })).toMatchObject(
      {
        ok: true,
        mode: 'schema',
      },
    );
    expect(validateSep9({ properties: { first_name: { type: 'string' } } })).toMatchObject({
      ok: true,
      mode: 'schema',
    });
    expect(
      validateSep9({ type: 'sep31-sender', fields: { first_name: { type: 'string' } } }),
    ).toMatchObject({ ok: true, mode: 'schema' });
    expect(validateSep9({ fields: { first_name: 'string' } })).toMatchObject({
      ok: true,
      mode: 'schema',
    });
    expect(validateSep9([42])).toMatchObject({ ok: false, mode: 'payload' });
    expect(validateSep9([{ foo: 'bar' }])).toMatchObject({ ok: false, mode: 'payload' });
    expect(validateSep9([{ name: 'first_name' }])).toMatchObject({ ok: true, mode: 'schema' });
    expect(validateSep9({ fields: ['first_name'] })).toMatchObject({ ok: true, mode: 'schema' });
    expect(
      validateSep9({ fields: { first_name: { type: 'string' } } }, { mode: 'schema' }),
    ).toMatchObject({ ok: true, mode: 'schema' });
    expect(validateSep9({ first_name: 'Ada' }, { mode: 'payload' })).toMatchObject({
      ok: true,
      mode: 'payload',
    });
  });

  it('validates individual fields and values', () => {
    const validator = new Sep9FieldValidator();
    const valid = validator.validateField('mobile_number', '+14155552671');
    expect(valid.ok).toBe(true);
    expect(valid.definition).toBe(SEP9_REGISTRY.mobile_number);
    expect(valid.findings).toEqual([]);
    const invalid = validator.validateValue('birth_date', '2023-02-29');
    expect(invalid.ok).toBe(false);
    expect(invalid.findings[0]?.rule).toBe('sep9/invalid-date');
    const typo = validator.validateField('frist_name', 'Ada');
    expect(typo.ok).toBe(false);
    expect(typo.findings[0]?.suggestion).toBe('first_name');
    const custom = validator.validateField('loyalty_tier', 'gold');
    expect(custom.ok).toBe(true);
    expect(custom.definition).toBeUndefined();
    expect(validator.suggest('frist_name')?.suggestion).toBe('first_name');
    expect(validator.registry).toBe(SEP9_REGISTRY);
    expect(validator.fields).toBe(SEP9_FIELDS);
  });

  it('exposes validator class methods', () => {
    const validator = new Sep9FieldValidator();
    expect(validator.validate(validPayload).ok).toBe(true);
    expect(validator.validatePayload({ first_name: 'Ada' }).ok).toBe(true);
    expect(validator.validateSchema({ fields: { first_name: { type: 'string' } } }).ok).toBe(true);
  });
});

describe('JSON Schema export', () => {
  it('exports the full SEP-9 dictionary as JSON Schema Draft 2020-12', () => {
    const schema = buildSep9JsonSchema();
    expect(schema.$schema).toBe('https://json-schema.org/draft/2020-12/schema');
    expect(schema.$id).toBe('https://stellar.org/schemas/sep-9.json');
    expect(schema.title).toBe('SEP-9 Standard KYC Fields');
    expect(schema.type).toBe('object');
    expect(schema.additionalProperties).toBe(true);
    expect(schema.required).toBeUndefined();
    const properties = schema.properties as Record<string, Record<string, unknown>>;
    expect(Object.keys(properties)).toHaveLength(78);
    expect(properties.birth_date).toMatchObject({
      type: 'string',
      format: 'date',
      pattern: '^\\d{4}-\\d{2}-\\d{2}$',
    });
    expect(properties.email_address).toMatchObject({ type: 'string', format: 'email' });
    expect(properties['organization.email']).toMatchObject({ format: 'email' });
    expect(properties['organization.website']).toMatchObject({ format: 'uri' });
    expect(properties.mobile_number).toMatchObject({ pattern: '^\\+[1-9]\\d{1,14}$' });
    expect(properties['card.country_code']).toMatchObject({ pattern: '^[A-Za-z]{2}$' });
    expect(properties.address_country_code).toMatchObject({ pattern: '^[A-Za-z]{3}$' });
    expect(properties.language_code!.pattern).toBe(SEP9_BCP47_PATTERN.source);
    expect(properties['card.expiration_date']).toMatchObject({
      type: 'string',
      pattern: SEP9_CARD_EXPIRY_PATTERN.source,
    });
    expect(properties['card.expiration_date']!.format).toBeUndefined();
    expect(properties['card.cvc']).toMatchObject({ pattern: '^\\d{3,4}$' });
    expect(properties['card.number']).toMatchObject({ pattern: '^\\d{12,19}$' });
    expect(properties.occupation).toMatchObject({ type: 'number', pattern: '^\\d{1,4}$' });
    expect(properties.ip_address).toMatchObject({ format: 'ipv4' });
    expect(properties.photo_id_front).toMatchObject({ contentEncoding: 'base64' });
    expect(properties.sex!.enum).toEqual(['male', 'female', 'other']);
    expect(properties.crypto_memo!.deprecated).toBe(true);
    expect(properties.first_name!.pattern).toBeUndefined();
    expect(properties.organization).toBeUndefined();
  });

  it('exports subsets, custom metadata, required fields and additionalProperties false', () => {
    const schema = buildSep9JsonSchema({
      fields: [
        'first_name',
        'birth_date',
        'missing_field',
        'occupation',
        'organization.address_country_code',
      ],
      required: ['first_name'],
      additionalProperties: false,
      title: 'Custom KYC',
      description: 'Custom description',
      id: 'https://example.com/kyc.json',
    });
    expect(schema).toMatchObject({
      title: 'Custom KYC',
      description: 'Custom description',
      $id: 'https://example.com/kyc.json',
      additionalProperties: false,
      required: ['first_name'],
    });
    const properties = schema.properties as Record<string, Record<string, unknown>>;
    expect(Object.keys(properties)).toEqual([
      'first_name',
      'birth_date',
      'occupation',
      'organization.address_country_code',
    ]);
    expect(properties['organization.address_country_code']).toMatchObject({
      pattern: '^[A-Za-z]{3}$',
    });
    expect(exportSep9JsonSchema).toBe(buildSep9JsonSchema);
    expect(sep9JsonSchema).toBe(buildSep9JsonSchema);
    const validator = new Sep9FieldValidator();
    expect(validator.toJsonSchema({ fields: ['first_name'] }).properties).toHaveProperty(
      'first_name',
    );
    expect(validator.exportJsonSchema({ fields: ['city'] }).properties).toHaveProperty('city');
  });
});

describe('text report rendering', () => {
  it('renders passing, warning, failing and empty reports', () => {
    const passed = renderSep9Report(validateSep9Payload(validPayload));
    expect(passed).toContain('SEP-9 KYC validation: PASS (75 fields, payload)');
    expect(passed).toContain('Fields: family_name, first_name');
    expect(passed).toContain('No SEP-9 findings.');

    const oneField = renderSep9Report(validateSep9Payload({ first_name: 'Ada' }));
    expect(oneField).toContain('(1 field, payload)');

    const custom = renderSep9Report(
      validateSep9Payload({ first_name: 'Ada', loyalty_tier: 'gold' }),
    );
    expect(custom).toContain('Custom fields: loyalty_tier');

    const missing = renderSep9Report(
      validateSep9Payload({ first_name: 'Ada' }, { required: ['birth_date'] }),
    );
    expect(missing).toContain('Missing required fields: birth_date');
    expect(missing).toContain('[error] sep9/missing-required-field at birth_date');
    expect(missing).toContain('Suggestion:');

    const failed = renderSep9Report(
      validateSep9Payload({ first_name: 'Ada', frist_name: 'Ada', birth_date: 'bad' }),
    );
    expect(failed).toContain('SEP-9 KYC validation: FAIL');
    expect(failed).toContain('Findings:');
    expect(failed).toContain('Suggestion: first_name');

    const empty = renderSep9Report(validateSep9Payload({}, { mode: 'payload' }));
    expect(empty).toContain('(0 fields, payload)');
    expect(empty).not.toContain('Fields:');
    expect(empty).toContain('No SEP-9 findings.');
  });
});
