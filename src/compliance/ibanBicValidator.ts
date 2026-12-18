import { errorMessage, record } from './common.js';
import type { ComplianceFinding } from './common.js';
import { isValidAlpha2 } from './iso3166Data.js';

export interface IbanCountrySpec {
  length: number;
  bbanPattern: RegExp;
}

/**
 * Embedded ISO 13616 per-country IBAN length and BBAN character-class specifications
 * covering 88 IBAN-participating countries and territories.
 */
export const IBAN_COUNTRY_SPECS: Readonly<Record<string, IbanCountrySpec>> = {
  AD: { length: 24, bbanPattern: /^\d{8}[A-Z0-9]{12}$/ },
  AE: { length: 23, bbanPattern: /^\d{19}$/ },
  AL: { length: 28, bbanPattern: /^\d{8}[A-Z0-9]{16}$/ },
  AT: { length: 20, bbanPattern: /^\d{16}$/ },
  AZ: { length: 28, bbanPattern: /^[A-Z]{4}[A-Z0-9]{20}$/ },
  BA: { length: 20, bbanPattern: /^\d{16}$/ },
  BE: { length: 16, bbanPattern: /^\d{12}$/ },
  BG: { length: 22, bbanPattern: /^[A-Z]{4}\d{6}[A-Z0-9]{8}$/ },
  BH: { length: 22, bbanPattern: /^[A-Z]{4}[A-Z0-9]{14}$/ },
  BI: { length: 27, bbanPattern: /^\d{23}$/ },
  BR: { length: 29, bbanPattern: /^\d{23}[A-Z][A-Z0-9]$/ },
  BY: { length: 28, bbanPattern: /^[A-Z0-9]{4}\d{4}[A-Z0-9]{16}$/ },
  CH: { length: 21, bbanPattern: /^\d{5}[A-Z0-9]{12}$/ },
  CR: { length: 22, bbanPattern: /^\d{18}$/ },
  CY: { length: 28, bbanPattern: /^\d{8}[A-Z0-9]{16}$/ },
  CZ: { length: 24, bbanPattern: /^\d{20}$/ },
  DE: { length: 22, bbanPattern: /^\d{18}$/ },
  DJ: { length: 27, bbanPattern: /^\d{23}$/ },
  DK: { length: 18, bbanPattern: /^\d{14}$/ },
  DO: { length: 28, bbanPattern: /^[A-Z0-9]{4}\d{20}$/ },
  EE: { length: 20, bbanPattern: /^\d{16}$/ },
  EG: { length: 29, bbanPattern: /^\d{25}$/ },
  ES: { length: 24, bbanPattern: /^\d{20}$/ },
  FI: { length: 18, bbanPattern: /^\d{14}$/ },
  FK: { length: 18, bbanPattern: /^[A-Z]{2}\d{12}$/ },
  FO: { length: 18, bbanPattern: /^\d{14}$/ },
  FR: { length: 27, bbanPattern: /^\d{10}[A-Z0-9]{11}\d{2}$/ },
  GB: { length: 22, bbanPattern: /^[A-Z]{4}\d{14}$/ },
  GE: { length: 22, bbanPattern: /^[A-Z]{2}\d{16}$/ },
  GI: { length: 23, bbanPattern: /^[A-Z]{4}[A-Z0-9]{15}$/ },
  GL: { length: 18, bbanPattern: /^\d{14}$/ },
  GR: { length: 27, bbanPattern: /^\d{7}[A-Z0-9]{16}$/ },
  GT: { length: 28, bbanPattern: /^[A-Z0-9]{24}$/ },
  HN: { length: 28, bbanPattern: /^[A-Z]{4}\d{20}$/ },
  HR: { length: 21, bbanPattern: /^\d{17}$/ },
  HU: { length: 28, bbanPattern: /^\d{24}$/ },
  IE: { length: 22, bbanPattern: /^[A-Z]{4}\d{14}$/ },
  IL: { length: 23, bbanPattern: /^\d{19}$/ },
  IQ: { length: 23, bbanPattern: /^[A-Z]{4}\d{15}$/ },
  IS: { length: 26, bbanPattern: /^\d{22}$/ },
  IT: { length: 27, bbanPattern: /^[A-Z]\d{10}[A-Z0-9]{12}$/ },
  JO: { length: 30, bbanPattern: /^[A-Z]{4}\d{4}[A-Z0-9]{18}$/ },
  KW: { length: 30, bbanPattern: /^[A-Z]{4}[A-Z0-9]{22}$/ },
  KZ: { length: 20, bbanPattern: /^\d{3}[A-Z0-9]{13}$/ },
  LB: { length: 28, bbanPattern: /^\d{4}[A-Z0-9]{20}$/ },
  LC: { length: 32, bbanPattern: /^[A-Z]{4}[A-Z0-9]{24}$/ },
  LI: { length: 21, bbanPattern: /^\d{5}[A-Z0-9]{12}$/ },
  LT: { length: 20, bbanPattern: /^\d{16}$/ },
  LU: { length: 20, bbanPattern: /^\d{3}[A-Z0-9]{13}$/ },
  LV: { length: 21, bbanPattern: /^[A-Z]{4}[A-Z0-9]{13}$/ },
  LY: { length: 25, bbanPattern: /^\d{21}$/ },
  MC: { length: 27, bbanPattern: /^\d{10}[A-Z0-9]{11}\d{2}$/ },
  MD: { length: 24, bbanPattern: /^[A-Z0-9]{20}$/ },
  ME: { length: 22, bbanPattern: /^\d{18}$/ },
  MK: { length: 19, bbanPattern: /^\d{3}[A-Z0-9]{10}\d{2}$/ },
  MN: { length: 20, bbanPattern: /^\d{16}$/ },
  MR: { length: 27, bbanPattern: /^\d{23}$/ },
  MT: { length: 31, bbanPattern: /^[A-Z]{4}\d{5}[A-Z0-9]{18}$/ },
  MU: { length: 30, bbanPattern: /^[A-Z]{4}\d{19}[A-Z]{3}$/ },
  NI: { length: 28, bbanPattern: /^[A-Z]{4}\d{20}$/ },
  NL: { length: 18, bbanPattern: /^[A-Z]{4}\d{10}$/ },
  NO: { length: 15, bbanPattern: /^\d{11}$/ },
  OM: { length: 23, bbanPattern: /^\d{3}[A-Z0-9]{16}$/ },
  PK: { length: 24, bbanPattern: /^[A-Z]{4}[A-Z0-9]{16}$/ },
  PL: { length: 28, bbanPattern: /^\d{24}$/ },
  PS: { length: 29, bbanPattern: /^[A-Z]{4}[A-Z0-9]{21}$/ },
  PT: { length: 25, bbanPattern: /^\d{21}$/ },
  QA: { length: 29, bbanPattern: /^[A-Z]{4}[A-Z0-9]{21}$/ },
  RO: { length: 24, bbanPattern: /^[A-Z]{4}[A-Z0-9]{16}$/ },
  RS: { length: 22, bbanPattern: /^\d{18}$/ },
  RU: { length: 33, bbanPattern: /^\d{14}[A-Z0-9]{15}$/ },
  SA: { length: 24, bbanPattern: /^\d{2}[A-Z0-9]{18}$/ },
  SC: { length: 31, bbanPattern: /^[A-Z]{4}\d{20}[A-Z]{3}$/ },
  SD: { length: 18, bbanPattern: /^\d{14}$/ },
  SE: { length: 24, bbanPattern: /^\d{20}$/ },
  SI: { length: 19, bbanPattern: /^\d{15}$/ },
  SK: { length: 24, bbanPattern: /^\d{20}$/ },
  SM: { length: 27, bbanPattern: /^[A-Z]\d{10}[A-Z0-9]{12}$/ },
  SO: { length: 23, bbanPattern: /^\d{19}$/ },
  ST: { length: 25, bbanPattern: /^\d{21}$/ },
  SV: { length: 28, bbanPattern: /^[A-Z]{4}\d{20}$/ },
  TL: { length: 23, bbanPattern: /^\d{19}$/ },
  TN: { length: 24, bbanPattern: /^\d{20}$/ },
  TR: { length: 26, bbanPattern: /^\d{5}[A-Z0-9]{17}$/ },
  UA: { length: 29, bbanPattern: /^\d{6}[A-Z0-9]{19}$/ },
  VA: { length: 22, bbanPattern: /^\d{18}$/ },
  VG: { length: 24, bbanPattern: /^[A-Z]{4}\d{16}$/ },
  XK: { length: 20, bbanPattern: /^\d{16}$/ },
  YE: { length: 30, bbanPattern: /^[A-Z]{4}\d{4}[A-Z0-9]{18}$/ },
};

export interface IbanValidationResult {
  ok: boolean;
  normalized: string;
  countryCode: string | null;
  checkDigits: string | null;
  bban: string | null;
  findings: ComplianceFinding[];
}

export interface BicValidationResult {
  ok: boolean;
  normalized: string;
  institutionCode: string | null;
  countryCode: string | null;
  locationCode: string | null;
  branchCode: string | null;
  isTestBic: boolean;
  isPassiveBic: boolean;
  findings: ComplianceFinding[];
}

export interface SchemaAuditResult {
  ok: boolean;
  findings: ComplianceFinding[];
}

/** Built-in valid/invalid IBAN & BIC vectors for auditing SEP-6/SEP-31 regex schemas. */
const VALID_IBAN_VECTORS = [
  'DE89370400440532013000',
  'GB29NWBK60161331926819',
  'FR7630006000011234567890189',
  'BR9700360305000010009795493P1',
] as const;

const INVALID_IBAN_VECTORS = ['12345', 'DE89-3704-0044', 'XX00INVALID!'] as const;

const VALID_BIC_VECTORS = ['DEUTDEFF', 'DEUTDEFF500', 'NWBKGB2L', 'BNPAFRPPXXX'] as const;

const INVALID_BIC_VECTORS = ['1234DEFF', 'DEUTDE', 'DEUTDEFF12345', 'deutdeff'] as const;

/**
 * Exact ISO 7064 Mod 97-10 calculation using BigInt.
 */
export function ibanMod97(normalizedIban: string): bigint {
  const rearranged = normalizedIban.slice(4) + normalizedIban.slice(0, 4);
  let numeric = '';
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      numeric += String(code - 55);
    } else {
      numeric += rearranged[i]!;
    }
  }
  return BigInt(numeric) % 97n;
}

/**
 * Offline ISO 13616 IBAN and ISO 9362 SWIFT/BIC validator and SEP-6/SEP-31
 * withdrawal schema regex/fixture auditor.
 */
export class IbanBicValidator {
  validateIban(raw: string, path = 'iban'): IbanValidationResult {
    const findings: ComplianceFinding[] = [];
    const add = (
      rule: string,
      message: string,
      severity: ComplianceFinding['severity'] = 'error',
    ): void => {
      findings.push({ rule: `iban/${rule}`, path, message, severity });
    };

    const hasWhitespace = /\s/.test(raw);
    const stripped = raw.replace(/\s+/g, '');
    if (hasWhitespace) {
      add(
        'unnormalized-whitespace',
        'IBAN contains whitespace; strip spaces before transmitting in machine APIs',
        'warning',
      );
    }

    const normalized = stripped.toUpperCase();
    if (stripped !== normalized) {
      add(
        'non-canonical-case',
        'IBAN contains lowercase characters; ISO 13616 requires uppercase alphanumeric characters',
      );
    }

    if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(normalized)) {
      add(
        'invalid-format',
        'IBAN must begin with a 2-letter country code, 2 numeric check digits, and an alphanumeric BBAN',
      );
      return {
        ok: false,
        normalized,
        countryCode: null,
        checkDigits: null,
        bban: null,
        findings,
      };
    }

    const countryCode = normalized.slice(0, 2);
    const checkDigits = normalized.slice(2, 4);
    const bban = normalized.slice(4);

    const spec = Object.prototype.hasOwnProperty.call(IBAN_COUNTRY_SPECS, countryCode)
      ? IBAN_COUNTRY_SPECS[countryCode]!
      : null;

    if (!spec) {
      add(
        'unsupported-country',
        `Country code "${countryCode}" is not in the ISO 13616 IBAN registry`,
      );
      return { ok: false, normalized, countryCode, checkDigits, bban, findings };
    }

    if (normalized.length !== spec.length) {
      add(
        'invalid-length',
        `IBAN for "${countryCode}" must be exactly ${spec.length} characters (got ${normalized.length})`,
      );
    } else if (!spec.bbanPattern.test(bban)) {
      add(
        'invalid-bban-format',
        `BBAN "${bban}" does not match the ISO 13616 character-class structure for "${countryCode}"`,
      );
    }

    if (ibanMod97(normalized) !== 1n) {
      add(
        'invalid-checksum',
        `IBAN failed ISO 7064 Mod 97-10 check-digit verification (check digits "${checkDigits}")`,
      );
    }

    const ok = findings.every((f) => f.severity !== 'error' && f.severity !== 'critical');
    return { ok, normalized, countryCode, checkDigits, bban, findings };
  }

  validateBic(raw: string, path = 'bic'): BicValidationResult {
    const findings: ComplianceFinding[] = [];
    const add = (
      rule: string,
      message: string,
      severity: ComplianceFinding['severity'] = 'error',
    ): void => {
      findings.push({ rule: `bic/${rule}`, path, message, severity });
    };

    const hasWhitespace = /\s/.test(raw);
    const stripped = raw.replace(/\s+/g, '');
    if (hasWhitespace) {
      add(
        'unnormalized-whitespace',
        'BIC contains whitespace; strip spaces before transmitting in machine APIs',
        'warning',
      );
    }

    const normalized = stripped.toUpperCase();
    if (stripped !== normalized) {
      add(
        'non-canonical-case',
        'BIC contains lowercase characters; ISO 9362 requires uppercase characters',
      );
    }

    if (normalized.length !== 8 && normalized.length !== 11) {
      add('invalid-length', `SWIFT/BIC must be 8 or 11 characters (got ${normalized.length})`);
      return {
        ok: false,
        normalized,
        institutionCode: null,
        countryCode: null,
        locationCode: null,
        branchCode: null,
        isTestBic: false,
        isPassiveBic: false,
        findings,
      };
    }

    const institutionCode = normalized.slice(0, 4);
    const countryCode = normalized.slice(4, 6);
    const locationCode = normalized.slice(6, 8);
    const branchCode = normalized.length === 11 ? normalized.slice(8, 11) : null;

    if (!/^[A-Z]{4}$/.test(institutionCode)) {
      add(
        'invalid-bank-code',
        `Institution code "${institutionCode}" must be 4 uppercase ASCII letters`,
      );
    }

    if (!isValidAlpha2(countryCode)) {
      add(
        'invalid-country-code',
        `BIC country code "${countryCode}" is not a valid ISO 3166-1 alpha-2 code`,
      );
    }

    if (!/^[A-Z0-9]{2}$/.test(locationCode)) {
      add(
        'invalid-location-code',
        `Location code "${locationCode}" must be 2 uppercase alphanumeric characters`,
      );
    }

    if (branchCode !== null && !/^[A-Z0-9]{3}$/.test(branchCode)) {
      add(
        'invalid-branch-code',
        `Branch code "${branchCode}" must be 3 uppercase alphanumeric characters`,
      );
    }

    const isTestBic = locationCode[1] === '0';
    const isPassiveBic = locationCode[1] === '1';

    if (isTestBic) {
      add(
        'test-bic',
        `BIC "${normalized}" is a test/training BIC (location character 2 is "0")`,
        'warning',
      );
    } else if (isPassiveBic) {
      add(
        'passive-bic',
        `BIC "${normalized}" is a passive SWIFT participant (location character 2 is "1")`,
        'warning',
      );
    }

    const ok = findings.every((f) => f.severity !== 'error' && f.severity !== 'critical');
    return {
      ok,
      normalized,
      institutionCode,
      countryCode,
      locationCode,
      branchCode,
      isTestBic,
      isPassiveBic,
      findings,
    };
  }

  /**
   * Audit SEP-6 / SEP-31 withdrawal schema regex patterns and example fixtures
   * against valid and invalid IBAN/BIC test vectors.
   */
  auditWithdrawalSchema(input: unknown): SchemaAuditResult {
    const findings: ComplianceFinding[] = [];
    const add = (
      rule: string,
      path: string,
      message: string,
      severity: ComplianceFinding['severity'] = 'error',
    ): void => {
      findings.push({ rule: `schema/${rule}`, path, message, severity });
    };

    let root: Record<string, unknown>;
    try {
      root = record(input);
    } catch (error) {
      add('invalid-schema', '', errorMessage(error));
      return { ok: false, findings };
    }

    const fields =
      typeof root.fields === 'object' && root.fields !== null && !Array.isArray(root.fields)
        ? (root.fields as Record<string, unknown>)
        : root;

    for (const [name, rawSpec] of Object.entries(fields)) {
      if (typeof rawSpec !== 'object' || rawSpec === null || Array.isArray(rawSpec)) continue;
      const spec = rawSpec as Record<string, unknown>;
      const lower = name.toLowerCase();
      const kind: 'iban' | 'bic' | null =
        lower.includes('iban') || lower === 'bank_account_number'
          ? 'iban'
          : lower.includes('bic') || lower.includes('swift') || lower === 'bank_number'
            ? 'bic'
            : null;
      if (!kind) continue;

      if (typeof spec.pattern === 'string') {
        let regex: RegExp;
        try {
          regex = new RegExp(spec.pattern);
        } catch (error) {
          add('invalid-regex', `${name}.pattern`, errorMessage(error));
          continue;
        }
        const validVectors = kind === 'iban' ? VALID_IBAN_VECTORS : VALID_BIC_VECTORS;
        const invalidVectors = kind === 'iban' ? INVALID_IBAN_VECTORS : INVALID_BIC_VECTORS;
        for (const vector of validVectors) {
          if (!regex.test(vector)) {
            add(
              `regex-rejects-valid-${kind}`,
              `${name}.pattern`,
              `Pattern /${spec.pattern}/ rejects valid ${kind.toUpperCase()} vector "${vector}"`,
            );
          }
        }
        for (const vector of invalidVectors) {
          if (regex.test(vector)) {
            add(
              `regex-accepts-invalid-${kind}`,
              `${name}.pattern`,
              `Pattern /${spec.pattern}/ accepts malformed ${kind.toUpperCase()} vector "${vector}"`,
              'warning',
            );
          }
        }
      }

      const examples = Array.isArray(spec.examples)
        ? spec.examples
        : spec.example !== undefined
          ? [spec.example]
          : [];
      for (const [idx, ex] of examples.entries()) {
        if (typeof ex !== 'string') {
          add('invalid-example', `${name}.examples[${idx}]`, 'Example fixture must be a string');
          continue;
        }
        const res =
          kind === 'iban'
            ? this.validateIban(ex, `${name}.examples[${idx}]`)
            : this.validateBic(ex, `${name}.examples[${idx}]`);
        findings.push(...res.findings);
      }
    }

    const ok = findings.every((f) => f.severity !== 'error' && f.severity !== 'critical');
    return { ok, findings };
  }
}
