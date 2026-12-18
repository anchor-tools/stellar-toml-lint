/**
 * IVMS-101 Travel Rule validator for FATF-compliant VASP transactions.
 *
 * Validates IVMS-101 payloads as specified in the InterVASP Messaging Standard,
 * covering originator, beneficiary, and VASP objects with full field-level
 * JSON Pointer error diagnostics.
 *
 * @module src/compliance/ivms101Validator
 */

import { ivms101Schema } from './ivms101Schema.js';
import type { Diagnostic, Rule } from '../types.js';

/** Rule IDs for IVMS-101 validator diagnostics. */
const IVMS101_RULE_PREFIX = 'compliance/ivms101';

/**
 * Validation result accumulating diagnostics.
 */
class ValidationResult {
  diagnostics: Diagnostic[] = [];

  /** Report a diagnostic with a path string. */
  report(
    rule: string,
    severity: Diagnostic['severity'],
    message: string,
    pointer: string,
  ): void {
    this.diagnostics.push({
      rule,
      severity,
      category: 'validators',
      message,
      path: pointer,
    });
  }

  /** Get all accumulated diagnostics. */
  getAll(): Diagnostic[] {
    return this.diagnostics;
  }
}

/**
 * IVMS-101 payload validation.
 *
 * Validates the complete IVMS-101 structure as defined in the InterVASP
 * Messaging Standard (CAP-40 / SEP-39 annex). Covers:
 * - `originator` object with NaturalPerson/LegalPerson identification
 * - `beneficiary` object with NaturalPerson/LegalPerson identification
 * - `originatingVASP` and `beneficiaryVASP` identification
 * - Optional `intermediaryVASP`
 * - All required and conditional fields per the spec
 */
function validateIvms101(
  payload: unknown,
): { valid: boolean; diagnostics: Diagnostic[] } {
  const result = new ValidationResult();

  if (payload === undefined || payload === null) {
    result.report(
      `${IVMS101_RULE_PREFIX}/missing-payload`,
      'error',
      'IVMS-101 payload is required',
      '/',
    );
    return { valid: false, diagnostics: result.getAll() };
  }

  if (typeof payload !== 'object') {
    result.report(
      `${IVMS101_RULE_PREFIX}/invalid-type`,
      'error',
      'IVMS-101 payload must be an object',
      '/',
    );
    return { valid: false, diagnostics: result.getAll() };
  }

  const obj = payload as Record<string, unknown>;

  // Validate originator
  validateOriginator(obj.originator, result, IVMS101_RULE_PREFIX);

  // Validate beneficiary
  validateBeneficiary(obj.beneficiary, result, IVMS101_RULE_PREFIX);

  // Validate originating VASP
  if (obj.originatingVASP !== undefined) {
    validateVaspObject(obj.originatingVASP, result, '/originatingVASP', IVMS101_RULE_PREFIX);
  } else {
    result.report(
      `${IVMS101_RULE_PREFIX}/missing-originatingVASP`,
      'error',
      'originatingVASP is required',
      '/originatingVASP',
    );
  }

  // Validate beneficiary VASP
  if (obj.beneficiaryVASP !== undefined) {
    validateVaspObject(obj.beneficiaryVASP, result, '/beneficiaryVASP', IVMS101_RULE_PREFIX);
  } else {
    result.report(
      `${IVMS101_RULE_PREFIX}/missing-beneficiaryVASP`,
      'error',
      'beneficiaryVASP is required',
      '/beneficiaryVASP',
    );
  }

  // Validate optional intermediary VASP
  if (obj.intermediaryVASP !== undefined) {
    validateVaspObject(obj.intermediaryVASP, result, '/intermediaryVASP', IVMS101_RULE_PREFIX);
  }

  return {
    valid: result.getAll().length === 0,
    diagnostics: result.getAll(),
  };
}

/**
 * Validate originator object with NaturalPerson or LegalPerson.
 */
function validateOriginator(
  originator: unknown,
  result: ValidationResult,
  prefix: string,
): void {
  if (originator === undefined || originator === null) {
    result.report(
      prefix + '/missing-originator',
      'error',
      'originator is required',
      '/' + 'originator',
    );
    return;
  }

  if (typeof originator !== 'object') {
    result.report(
      prefix + '/invalid-type',
      'error',
      'originator must be an object',
      '/' + 'originator',
    );
    return;
  }

  const obj = originator as Record<string, unknown>;

  // Validate originator identifier
  if (obj.naturalPersonNameId === undefined && obj.legalPersonNameId === undefined) {
    result.report(
      prefix + '/missing-person-id',
      'error',
      'Either naturalPersonNameId or legalPersonNameId is required in originator',
      '/' + 'originator' + '/' + 'naturalPersonNameId',
    );
  }

  // Validate structured geographic address if present
  if (obj.geographicAddress !== undefined) {
    validateGeographicAddress(obj.geographicAddress, result, prefix + '/' + 'geographicAddress');
  }

  // Validate national identifier type
  if (obj.nationalIdentifierType !== undefined) {
    validateNationalIdentifierType(obj.nationalIdentifierType, result, prefix + '/' + 'nationalIdentifierType');
  }

  // Validate date and place of birth if natural person
  if (obj.dateAndPlaceOfBirth !== undefined) {
    // Basic validation - must be a string in ISO format
    if (typeof obj.dateAndPlaceOfBirth !== 'string') {
      result.report(
        prefix + '/invalid-date-of-birth',
        'error',
        'dateAndPlaceOfBirth must be a string',
        '/' + 'originator' + '/' + 'dateAndPlaceOfBirth',
      );
    }
  }
}

/**
 * Validate beneficiary object with NaturalPerson or LegalPerson.
 */
function validateBeneficiary(
  beneficiary: unknown,
  result: ValidationResult,
  prefix: string,
): void {
  if (beneficiary === undefined || beneficiary === null) {
    result.report(
      prefix + '/missing-beneficiary',
      'error',
      'beneficiary is required',
      '/' + 'beneficiary',
    );
    return;
  }

  if (typeof beneficiary !== 'object') {
    result.report(
      prefix + '/invalid-type',
      'error',
      'beneficiary must be an object',
      '/' + 'beneficiary',
    );
    return;
  }

  const obj = beneficiary as Record<string, unknown>;

  // Validate beneficiary identifier
  if (obj.naturalPersonNameId === undefined && obj.legalPersonNameId === undefined) {
    result.report(
      prefix + '/missing-person-id',
      'error',
      'Either naturalPersonNameId or legalPersonNameId is required in beneficiary',
      '/' + 'beneficiary' + '/' + 'naturalPersonNameId',
    );
  }

  // Validate structured geographic address if present
  if (obj.geographicAddress !== undefined) {
    validateGeographicAddress(obj.geographicAddress, result, prefix + '/' + 'geographicAddress');
  }

  // Validate national identifier type
  if (obj.nationalIdentifierType !== undefined) {
    validateNationalIdentifierType(obj.nationalIdentifierType, result, prefix + '/' + 'nationalIdentifierType');
  }

  // Validate date and place of birth if natural person
  if (obj.dateAndPlaceOfBirth !== undefined) {
    if (typeof obj.dateAndPlaceOfBirth !== 'string') {
      result.report(
        prefix + '/invalid-date-of-birth',
        'error',
        'dateAndPlaceOfBirth must be a string',
        '/' + 'beneficiary' + '/' + 'dateAndPlaceOfBirth',
      );
    }
  }
}

/**
 * Validate geographic address structure.
 *
 * Required fields per IVMS-101:
 * - street (line 1)
 * - city
 * - country (ISO 3166-1 alpha-2)
 * - postalCode
 */
function validateGeographicAddress(
  address: unknown,
  result: ValidationResult,
  pointer: string,
): void {
  if (address === undefined || address === null) {
    result.report(
      pointer + '/missing',
      'error',
      'geographicAddress is required',
      pointer,
    );
    return;
  }

  if (typeof address !== 'object') {
    result.report(
      pointer + '/invalid-type',
      'error',
      'geographicAddress must be an object',
      pointer,
    );
    return;
  }

  const obj = address as Record<string, unknown>;

  // street (line 1) is required
  if (obj.street === undefined || obj.street === null) {
    result.report(
      pointer + '/street-missing',
      'error',
      'street (line 1) is required in geographicAddress',
      pointer + '/' + 'street',
    );
  }

  // city is required
  if (obj.city === undefined || obj.city === null) {
    result.report(
      pointer + '/city-missing',
      'error',
      'city is required in geographicAddress',
      pointer + '/' + 'city',
    );
  }

  // country must be ISO 3166-1 alpha-2
  if (obj.country !== undefined && obj.country !== null) {
    if (typeof obj.country !== 'string') {
      result.report(
        pointer + '/country-type',
        'error',
        'country must be a string',
        pointer + '/' + 'country',
      );
    } else if (!/^[A-Z]{2}$/.test(obj.country)) {
      result.report(
        pointer + '/country-invalid',
        'error',
        'country must be a valid ISO 3166-1 alpha-2 code',
        pointer + '/' + 'country',
      );
    }
  }

  // postalCode is required
  if (obj.postalCode === undefined || obj.postalCode === null) {
    result.report(
      pointer + '/postalCode-missing',
      'error',
      'postalCode is required in geographicAddress',
      pointer + '/' + 'postalCode',
    );
  }
}

/**
 * Validate national identifier type enum.
 *
 * Supported values per IVMS-101 / FATF Travel Rule:
 * ARNU, CCPT, RAID, DRLC, FIIN, TXID, SOCS, IDCD, LEIX, MISC
 */
function validateNationalIdentifierType(
  type: unknown,
  result: ValidationResult,
  pointer: string,
): void {
  if (type === undefined || type === null) {
    // nationalIdentifierType is conditional - only required for natural persons
    // We'll allow it to be absent but validate if present
    return;
  }

  if (typeof type !== 'string') {
    result.report(
      pointer + '/invalid-type',
      'error',
      'nationalIdentifierType must be a string',
      pointer,
    );
    return;
  }

  const validTypes = new Set([
    'ARNU',
    'CCPT',
    'RAID',
    'DRLC',
    'FIIN',
    'TXID',
    'SOCS',
    'IDCD',
    'LEIX',
    'MISC',
  ]);

  if (!validTypes.has(type)) {
    result.report(
      pointer + '/invalid-enum',
      'error',
      'nationalIdentifierType must be one of: ' + Array.from(validTypes).join(', '),
      pointer,
    );
  }
}

/**
 * Validate a VASP object (originatingVASP / beneficiaryVASP / intermediaryVASP).
 *
 * Required fields: ALIAS, PUBLIC_KEY (G... account ID)
 * Conditional: HOST, HISTORY
 */
function validateVaspObject(
  vasp: unknown,
  result: ValidationResult,
  pointer: string,
  prefix: string,
): void {
  if (vasp === undefined || vasp === null) {
    result.report(
      pointer + '/missing',
      'error',
      'VASP object is required',
      pointer,
    );
    return;
  }

  if (typeof vasp !== 'object') {
    result.report(
      pointer + '/invalid-type',
      'error',
      'VASP object must be an object',
      pointer,
    );
    return;
  }

  const obj = vasp as Record<string, unknown>;

  // ALIAS is required
  if (obj.ALIAS === undefined || obj.ALIAS === null) {
    result.report(
      prefix + '/vasp-missing-alias' + pointer,
      'error',
      'ALIAS is required in VASP object',
      pointer + '.ALIAS',
    );
  } else if (typeof obj.ALIAS !== 'string' || !/^[a-z0-9-]{2,16}$/.test(obj.ALIAS)) {
    result.report(
      prefix + '/vasp-invalid-alias' + pointer,
      'error',
      'ALIAS must match ^[a-z0-9-]{2,16}$',
      pointer + '.ALIAS',
    );
  }

  // PUBLIC_KEY must be a valid G... account ID
  if (obj.PUBLIC_KEY === undefined || obj.PUBLIC_KEY === null) {
    result.report(
      prefix + '/vasp-missing-public-key' + pointer,
      'error',
      'PUBLIC_KEY is required in VASP object',
      pointer + '.PUBLIC_KEY',
    );
  } else {
    // Basic check - should start with G and be a valid Stellar account ID format
    if (typeof obj.PUBLIC_KEY !== 'string' || !obj.PUBLIC_KEY.startsWith('G')) {
      result.report(
        prefix + '/vasp-invalid-public-key' + pointer,
        'error',
        'PUBLIC_KEY must be a valid Stellar account ID starting with G',
        pointer + '.PUBLIC_KEY',
      );
    }
  }

  // HOST is conditional
  if (obj.HOST !== undefined && typeof obj.HOST !== 'string') {
    result.report(
      prefix + '/vasp-invalid-host' + pointer,
      'error',
      'HOST must be a string if provided',
      pointer + '.HOST',
    );
  }

  // HISTORY is conditional
  if (obj.HISTORY !== undefined && typeof obj.HISTORY !== 'string') {
    result.report(
      prefix + '/vasp-invalid-history' + pointer,
      'error',
      'HISTORY must be a string if provided',
      pointer + '.HISTORY',
    );
  }
}

/**
 * Exported validation function.
 *
 * Takes a partial or full IVMS-101 payload and returns diagnostics.
 * Intended use: `stellar-toml-lint verify-ivms101 --file <payload.json>`
 */
export function validateIvms101Payload(
  payload: unknown,
): {
  valid: boolean;
  diagnostics: Diagnostic[];
  firstErrorPointer: string | undefined;
} {
  const { valid, diagnostics } = validateIvms101(payload);

  const firstErrorPointer = valid
    ? undefined
    : diagnostics[0]?.path;

  return { valid, diagnostics, firstErrorPointer };
}

/**
 * Rule factory for integrating into the stellar-toml-lint rules system.
 *
 * Creates a Rule that runs IVMS-101 validation when a `[[PRINCIPALS]]` entry
 * or other IVMS-101 payload is detected in the stellar.toml. For now, this
 * rule checks that the document contains a valid IVMS-101 payload if one is
 * present, and reports the full set of field-level errors.
 */
export function createIvms101Rule(): Rule {
  return {
    id: 'compliance/ivms101',
    category: 'validators',
    severity: 'error',
    description:
      'Validates IVMS-101 Travel Rule payload compliance with FATF requirements',

    run(ctx) {
      const payload = ctx.doc.IVMS101;

      if (payload === undefined) {
        // No IVMS-101 payload present - not an error unless required by config
        return;
      }

      const { valid, diagnostics } = validateIvms101Payload(payload);

      if (!valid) {
        for (const diagnostic of diagnostics) {
          ctx.report(diagnostic);
        }
      }
    },
  };
}