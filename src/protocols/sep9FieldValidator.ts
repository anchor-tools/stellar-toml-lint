import { editDistance } from '../levenshtein.js';
import {
  SEP9_ALIASES,
  SEP9_BCP47_PATTERN,
  SEP9_CARD_EXPIRY_PATTERN,
  SEP9_COUNTRY_ALPHA2,
  SEP9_COUNTRY_ALPHA3,
  SEP9_FIELD_NAMES,
  SEP9_FIELDS,
  SEP9_LEGACY_ALIASES,
  SEP9_REGISTRY,
  SEP9_TYPE_NAMES,
  ISO639_1_CODES,
  ISO639_2_CODES,
  type Sep9FieldDefinition,
  type Sep9ValueFormat,
} from './sep9Registry.js';

export type Sep9FindingSeverity = 'error' | 'warning' | 'info';
export type Sep9ValidationMode = 'payload' | 'schema';

export interface Sep9Finding {
  rule: string;
  severity: Sep9FindingSeverity;
  path: string;
  message: string;
  field?: string;
  suggestion?: string;
  expected?: string;
  actual?: string;
}

export interface Sep9Suggestion {
  field: string;
  suggestion: string;
  distance: number;
}

export interface Sep9FieldResult {
  ok: boolean;
  field: string;
  value: unknown;
  definition?: Sep9FieldDefinition;
  findings: Sep9Finding[];
}

export interface Sep9ValidationOptions {
  mode?: 'auto' | Sep9ValidationMode;
  required?: readonly string[];
  allowUnknown?: boolean;
}

export interface Sep9ValidationReport {
  ok: boolean;
  mode: Sep9ValidationMode;
  fields: string[];
  validated: string[];
  unknownFields: string[];
  customFields: string[];
  missingRequired: string[];
  suggestions: Sep9Suggestion[];
  findings: Sep9Finding[];
  diagnostics: Sep9Finding[];
}

export interface Sep9JsonSchemaOptions {
  fields?: readonly string[];
  required?: readonly string[];
  additionalProperties?: boolean;
  title?: string;
  description?: string;
  id?: string;
}

export type Sep9CountryCodeFormat = 'alpha2' | 'alpha3' | 'either';

export const SEP9_GRANDFATHERED_TAGS: ReadonlySet<string> = new Set([
  'art-lojban',
  'cel-gaulish',
  'en-gb-oed',
  'i-ami',
  'i-bnn',
  'i-default',
  'i-enochian',
  'i-hak',
  'i-klingon',
  'i-lux',
  'i-mingo',
  'i-navajo',
  'i-pwn',
  'i-tao',
  'i-tay',
  'i-tsu',
  'no-bok',
  'no-nyn',
  'sgn-be-fr',
  'sgn-be-nl',
  'sgn-ch-de',
  'zh-guoyu',
  'zh-hakka',
  'zh-min',
  'zh-min-nan',
  'zh-xiang',
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isString(value: unknown): value is string {
  return typeof value === 'string';
}

function addFinding(
  findings: Sep9Finding[],
  rule: string,
  severity: Sep9FindingSeverity,
  path: string,
  message: string,
  details: Partial<Omit<Sep9Finding, 'rule' | 'severity' | 'path' | 'message'>> = {},
): void {
  findings.push({ rule, severity, path, message, ...details });
}

function reportOf(
  mode: Sep9ValidationMode,
  fields: string[],
  findings: Sep9Finding[],
  suggestions: Sep9Suggestion[],
  unknownFields: string[],
  customFields: string[],
  missingRequired: string[],
  validated: string[],
): Sep9ValidationReport {
  const report: Sep9ValidationReport = {
    ok: !findings.some((finding) => finding.severity === 'error'),
    mode,
    fields,
    validated,
    unknownFields,
    customFields,
    missingRequired,
    suggestions,
    findings,
    diagnostics: findings,
  };
  Object.defineProperty(report, 'diagnostics', { value: findings, enumerable: false });
  return report;
}

export function isValidE164(value: unknown): boolean {
  return isString(value) && /^\+[1-9]\d{1,14}$/.test(value);
}

export function isValidIsoDate(value: unknown): boolean {
  if (!isString(value)) return false;
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (match === null) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (month < 1 || month > 12 || day < 1) return false;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const monthLengths = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return day <= monthLengths[month - 1]!;
}

export const isValidIso8601Date = isValidIsoDate;

export function isValidCountryCode(
  value: unknown,
  format: Sep9CountryCodeFormat = 'either',
): boolean {
  if (!isString(value) || !/^[A-Za-z]{2,3}$/.test(value)) return false;
  const upper = value.toUpperCase();
  if (format === 'alpha2') return SEP9_COUNTRY_ALPHA2.has(upper);
  if (format === 'alpha3') return SEP9_COUNTRY_ALPHA3.has(upper);
  return SEP9_COUNTRY_ALPHA2.has(upper) || SEP9_COUNTRY_ALPHA3.has(upper);
}

function isAlpha(value: string): boolean {
  return /^[A-Za-z]+$/.test(value);
}

function isAlphanumeric(value: string): boolean {
  return /^[A-Za-z0-9]+$/.test(value);
}

function isPrivateUseSubtag(value: string): boolean {
  return value.length >= 1 && value.length <= 8 && isAlphanumeric(value);
}

function isQaaToQtz(value: string): boolean {
  return value.length === 3 && value >= 'qaa' && value <= 'qtz';
}

export function isValidBcp47LanguageTag(value: unknown): boolean {
  if (!isString(value) || value.length === 0 || value !== value.trim()) return false;
  const lower = value.toLowerCase();
  if (SEP9_GRANDFATHERED_TAGS.has(lower)) return true;
  if (!SEP9_BCP47_PATTERN.test(value)) return false;

  const parts = lower.split('-');
  let index = 0;
  const primary = parts[0]!;
  index += 1;

  if (primary === 'x') {
    return parts.length >= 2 && parts.slice(1).every(isPrivateUseSubtag);
  }

  if (primary.length === 2) {
    if (!ISO639_1_CODES.has(primary)) return false;
  } else if (primary.length === 3) {
    if (!ISO639_2_CODES.has(primary) && !isQaaToQtz(primary)) return false;
  } else {
    return false;
  }

  let extlangs = 0;
  while (extlangs < 3) {
    const next = parts[index];
    if (next === undefined || next.length !== 3 || !isAlpha(next)) break;
    index += 1;
    extlangs += 1;
  }

  const script = parts[index];
  if (script !== undefined && script.length === 4 && isAlpha(script)) index += 1;

  const region = parts[index];
  if (
    region !== undefined &&
    ((region.length === 2 && isAlpha(region)) || (region.length === 3 && /^\d{3}$/.test(region)))
  ) {
    index += 1;
  }

  while (index < parts.length) {
    const variant = parts[index]!;
    if (variant.length >= 5 || (variant.length === 4 && /^\d/.test(variant))) {
      index += 1;
      continue;
    }
    break;
  }

  while (index < parts.length) {
    const singleton = parts[index]!;
    if (singleton.length !== 1 || singleton === 'x') break;
    index += 1;
    let extensionLength = 0;
    while (index < parts.length) {
      const extension = parts[index]!;
      if (extension.length < 2) break;
      index += 1;
      extensionLength += 1;
    }
    if (extensionLength === 0) return false;
  }

  if (parts[index] === 'x') {
    return index + 1 < parts.length;
  }

  return index === parts.length;
}

export function isValidEmail(value: unknown): boolean {
  return isString(value) && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

export function isValidHttpUrl(value: unknown): boolean {
  if (!isString(value)) return false;
  try {
    const url = new URL(value);
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.hostname.length > 0;
  } catch {
    return false;
  }
}

function isValidIpv4(value: string): boolean {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    const number = Number(part);
    return number >= 0 && number <= 255;
  });
}

function isValidIpv6(value: string): boolean {
  if (!/^[0-9A-Fa-f:.]+$/.test(value)) return false;
  if (value.includes(':::')) return false;
  const halves = value.split('::');
  if (halves.length > 2) return false;
  const head = halves[0] === '' ? [] : (halves[0] as string).split(':');
  const tail = halves.length === 2 && halves[1] !== '' ? (halves[1] as string).split(':') : [];
  const groups = [...head, ...tail];
  if (groups.some((group) => group.length === 0)) return false;

  let ipv4Groups = 0;
  for (const group of groups) {
    if (group.includes('.')) {
      if (!isValidIpv4(group)) return false;
      ipv4Groups += 1;
      continue;
    }
    if (!/^[0-9A-Fa-f]{1,4}$/.test(group)) return false;
  }
  if (ipv4Groups > 1) return false;
  if (ipv4Groups === 1 && groups[groups.length - 1]?.includes('.') !== true) return false;
  const count = groups.length + (ipv4Groups === 1 ? 1 : 0);
  if (halves.length === 2) return count <= 7;
  return count === 8;
}

export function isValidIpAddress(value: unknown): boolean {
  if (!isString(value)) return false;
  return value.includes(':') ? isValidIpv6(value) : isValidIpv4(value);
}

export function isValidNumberValue(value: unknown): boolean {
  if (typeof value === 'number') return Number.isFinite(value);
  return isString(value) && /^-?\d+(?:\.\d+)?$/.test(value);
}

export function isValidBinaryValue(value: unknown): boolean {
  if (isString(value)) return value.length > 0;
  return value instanceof Uint8Array && value.length > 0;
}

function thresholdFor(value: string): number {
  return Math.max(1, Math.floor(value.length / 3));
}

export function suggestSep9Field(name: string): Sep9Suggestion | undefined {
  if (SEP9_REGISTRY[name] !== undefined) return undefined;
  const alias = SEP9_ALIASES[name] ?? SEP9_LEGACY_ALIASES[name];
  if (alias !== undefined) {
    return {
      field: name,
      suggestion: alias,
      distance: editDistance(name.toLowerCase(), alias.toLowerCase()),
    };
  }
  const lower = name.toLowerCase();
  let best: string | undefined;
  let bestDistance = Number.POSITIVE_INFINITY;
  for (const candidate of SEP9_FIELD_NAMES) {
    const distance = editDistance(lower, candidate.toLowerCase());
    if (distance < bestDistance) {
      best = candidate;
      bestDistance = distance;
    }
  }
  if (best === undefined || bestDistance > thresholdFor(name)) return undefined;
  return { field: name, suggestion: best, distance: bestDistance };
}

function formatForCountry(format: Sep9ValueFormat): Sep9CountryCodeFormat {
  return format === 'country-alpha2' ? 'alpha2' : 'alpha3';
}

function validateStringFormat(
  definition: Sep9FieldDefinition,
  value: string,
  path: string,
  findings: Sep9Finding[],
  mobileNumberFormat: string | undefined,
): void {
  if (value.length === 0) {
    addFinding(
      findings,
      'sep9/invalid-value',
      'error',
      path,
      `${definition.name} must not be empty`,
      {
        field: definition.name,
        expected: 'a non-empty value',
        actual: 'an empty string',
      },
    );
    return;
  }

  if (definition.values !== undefined && !definition.values.includes(value)) {
    addFinding(
      findings,
      'sep9/invalid-value',
      'error',
      path,
      `${definition.name} must be one of ${definition.values.join(', ')}`,
      {
        field: definition.name,
        expected: definition.values.join(', '),
        actual: value,
      },
    );
    return;
  }

  if (definition.format === 'e164') {
    if (definition.name === 'mobile_number' && mobileNumberFormat !== undefined) {
      const normalized = mobileNumberFormat.toLowerCase();
      if (normalized !== 'e.164' && normalized !== 'e164') return;
    }
    if (!isValidE164(value)) {
      addFinding(
        findings,
        'sep9/invalid-phone-number',
        'error',
        path,
        `${definition.name} must be a valid E.164 phone number`,
        {
          field: definition.name,
          expected: '+ followed by 2 to 15 digits',
          actual: value,
        },
      );
    }
    return;
  }

  if (definition.format === 'iso-date') {
    if (!isValidIsoDate(value)) {
      addFinding(
        findings,
        'sep9/invalid-date',
        'error',
        path,
        `${definition.name} must be a valid ISO 8601 date in YYYY-MM-DD format`,
        {
          field: definition.name,
          expected: 'YYYY-MM-DD',
          actual: value,
        },
      );
    }
    return;
  }

  if (definition.format === 'card-expiry') {
    if (!SEP9_CARD_EXPIRY_PATTERN.test(value)) {
      addFinding(
        findings,
        'sep9/invalid-date',
        'error',
        path,
        `${definition.name} must be a valid YY-MM card expiration date`,
        {
          field: definition.name,
          expected: 'YY-MM',
          actual: value,
        },
      );
    }
    return;
  }

  if (definition.format === 'country-alpha2' || definition.format === 'country-alpha3') {
    if (!isValidCountryCode(value, formatForCountry(definition.format))) {
      addFinding(
        findings,
        'sep9/invalid-country-code',
        'error',
        path,
        `${definition.name} must be a valid ISO 3166-1 country code`,
        {
          field: definition.name,
          expected:
            definition.format === 'country-alpha2' ? 'ISO 3166-1 alpha-2' : 'ISO 3166-1 alpha-3',
          actual: value,
        },
      );
      return;
    }
    if (value !== value.toUpperCase()) {
      addFinding(
        findings,
        'sep9/non-canonical-country-code',
        'warning',
        path,
        `${definition.name} should use uppercase ISO 3166-1 characters`,
        {
          field: definition.name,
          suggestion: value.toUpperCase(),
          actual: value,
        },
      );
    }
    return;
  }

  if (definition.format === 'bcp47') {
    if (!isValidBcp47LanguageTag(value)) {
      addFinding(
        findings,
        'sep9/invalid-language-tag',
        'error',
        path,
        `${definition.name} must be a valid BCP-47 language tag`,
        {
          field: definition.name,
          expected: 'a BCP-47 language tag such as en or en-US',
          actual: value,
        },
      );
    }
    return;
  }

  if (definition.format === 'email') {
    if (!isValidEmail(value)) {
      addFinding(
        findings,
        'sep9/invalid-email',
        'error',
        path,
        `${definition.name} must be a valid email address`,
        {
          field: definition.name,
          expected: 'name@example.com',
          actual: value,
        },
      );
    }
    return;
  }

  if (definition.format === 'url') {
    if (!isValidHttpUrl(value)) {
      addFinding(
        findings,
        'sep9/invalid-url',
        'error',
        path,
        `${definition.name} must be a valid http or https URL`,
        {
          field: definition.name,
          expected: 'an absolute http or https URL',
          actual: value,
        },
      );
    }
    return;
  }

  if (definition.format === 'ip') {
    if (!isValidIpAddress(value)) {
      addFinding(
        findings,
        'sep9/invalid-ip-address',
        'error',
        path,
        `${definition.name} must be a valid IPv4 or IPv6 address`,
        {
          field: definition.name,
          expected: 'an IPv4 or IPv6 address',
          actual: value,
        },
      );
    }
    return;
  }

  if (definition.format === 'cvc') {
    if (!/^\d{3,4}$/.test(value)) {
      addFinding(
        findings,
        'sep9/invalid-value',
        'error',
        path,
        `${definition.name} must be 3 or 4 digits`,
        {
          field: definition.name,
          expected: '3 or 4 digits',
          actual: value,
        },
      );
    }
    return;
  }

  if (definition.format === 'isco') {
    if (!/^\d{1,4}$/.test(value)) {
      addFinding(
        findings,
        'sep9/invalid-value',
        'error',
        path,
        `${definition.name} must be an ISCO occupation code`,
        {
          field: definition.name,
          expected: '1 to 4 digits',
          actual: value,
        },
      );
    }
    return;
  }

  if (definition.format === 'text' && definition.pattern.source !== /^[\s\S]*$/.source) {
    if (!definition.pattern.test(value)) {
      addFinding(
        findings,
        'sep9/invalid-value',
        'error',
        path,
        `${definition.name} does not match the expected format`,
        {
          field: definition.name,
          expected: definition.pattern.source,
          actual: value,
        },
      );
    }
  }
}

function validateKnownValue(
  definition: Sep9FieldDefinition,
  value: unknown,
  path: string,
  findings: Sep9Finding[],
  mobileNumberFormat: string | undefined,
): void {
  if (definition.type === 'binary') {
    if (!isValidBinaryValue(value)) {
      addFinding(
        findings,
        'sep9/invalid-value',
        'error',
        path,
        `${definition.name} must be a non-empty binary value`,
        {
          field: definition.name,
          expected: 'binary data',
          actual: typeof value,
        },
      );
    }
    return;
  }

  if (definition.type === 'number') {
    if (!isValidNumberValue(value)) {
      addFinding(
        findings,
        'sep9/invalid-value',
        'error',
        path,
        `${definition.name} must be a number`,
        {
          field: definition.name,
          expected: 'a number',
          actual: typeof value,
        },
      );
      return;
    }
    validateStringFormat(definition, String(value), path, findings, mobileNumberFormat);
    return;
  }

  if (!isString(value)) {
    addFinding(
      findings,
      'sep9/invalid-value',
      'error',
      path,
      `${definition.name} must be a string`,
      {
        field: definition.name,
        expected: 'a string',
        actual: typeof value,
      },
    );
    return;
  }

  validateStringFormat(definition, value, path, findings, mobileNumberFormat);
}

function validateUnknownName(
  name: string,
  path: string,
  findings: Sep9Finding[],
  suggestions: Sep9Suggestion[],
  unknownFields: string[],
  customFields: string[],
  allowUnknown: boolean,
): void {
  unknownFields.push(name);
  const suggestion = suggestSep9Field(name);
  if (suggestion !== undefined) {
    suggestions.push(suggestion);
    addFinding(
      findings,
      'sep9/unknown-field',
      'error',
      path,
      `"${name}" is not a SEP-9 field name; did you mean "${suggestion.suggestion}"?`,
      {
        field: name,
        suggestion: suggestion.suggestion,
        expected: suggestion.suggestion,
        actual: name,
      },
    );
    return;
  }
  customFields.push(name);
  if (!allowUnknown) {
    addFinding(
      findings,
      'sep9/custom-field',
      'error',
      path,
      `"${name}" is a custom field and is not part of the SEP-9 dictionary`,
      { field: name },
    );
  }
}

function validateRequired(
  required: readonly string[],
  present: ReadonlySet<string>,
  findings: Sep9Finding[],
  suggestions: Sep9Suggestion[],
  missingRequired: string[],
  allowUnknown: boolean,
): void {
  for (const name of required) {
    const definition = SEP9_REGISTRY[name];
    if (definition === undefined) {
      const suggestion = suggestSep9Field(name);
      if (suggestion !== undefined) {
        suggestions.push(suggestion);
        addFinding(
          findings,
          'sep9/unknown-field',
          'error',
          name,
          `Required field "${name}" is not a SEP-9 field name; did you mean "${suggestion.suggestion}"?`,
          {
            field: name,
            suggestion: suggestion.suggestion,
            expected: suggestion.suggestion,
            actual: name,
          },
        );
      } else if (!allowUnknown) {
        addFinding(
          findings,
          'sep9/custom-field',
          'error',
          name,
          `Required field "${name}" is a custom field and is not part of the SEP-9 dictionary`,
          { field: name },
        );
      }
      continue;
    }
    if (!present.has(name)) {
      missingRequired.push(name);
      addFinding(
        findings,
        'sep9/missing-required-field',
        'error',
        name,
        `Required SEP-9 field "${name}" is missing`,
        {
          field: name,
          expected: definition.type,
          actual: 'missing',
          suggestion: `Provide the ${name} field.`,
        },
      );
    }
  }
}

function mobileNumberFormatOf(payload: Record<string, unknown>): string | undefined {
  const value = payload.mobile_number_format;
  return isString(value) ? value : undefined;
}

export function validateSep9Payload(
  payload: Record<string, unknown>,
  options: Sep9ValidationOptions = {},
): Sep9ValidationReport {
  const findings: Sep9Finding[] = [];
  const suggestions: Sep9Suggestion[] = [];
  const unknownFields: string[] = [];
  const customFields: string[] = [];
  const missingRequired: string[] = [];
  const validated: string[] = [];
  const allowUnknown = options.allowUnknown ?? true;
  const mobileNumberFormat = mobileNumberFormatOf(payload);

  if (
    mobileNumberFormat !== undefined &&
    !['e.164', 'e164', 'hash'].includes(mobileNumberFormat.toLowerCase())
  ) {
    addFinding(
      findings,
      'sep9/unsupported-mobile-number-format',
      'warning',
      'mobile_number_format',
      `mobile_number_format "${mobileNumberFormat}" is not a recognized SEP-9 format`,
      {
        field: 'mobile_number_format',
        expected: 'E.164 or hash',
        actual: mobileNumberFormat,
      },
    );
  }

  const names = Object.keys(payload);
  for (const name of names) {
    const definition = SEP9_REGISTRY[name];
    if (definition === undefined) {
      validateUnknownName(
        name,
        name,
        findings,
        suggestions,
        unknownFields,
        customFields,
        allowUnknown,
      );
      continue;
    }
    validated.push(name);
    validateKnownValue(definition, payload[name], name, findings, mobileNumberFormat);
    if (definition.deprecated === true) {
      addFinding(
        findings,
        'sep9/deprecated-field',
        'warning',
        name,
        `${name} is deprecated by SEP-9`,
        {
          field: name,
          suggestion: 'Use external_transfer_memo instead.',
        },
      );
    }
  }

  validateRequired(
    options.required ?? [],
    new Set(names),
    findings,
    suggestions,
    missingRequired,
    allowUnknown,
  );

  return reportOf(
    'payload',
    names,
    findings,
    suggestions,
    unknownFields,
    customFields,
    missingRequired,
    validated,
  );
}

interface SchemaEntry {
  name: string;
  definition: unknown;
}

function schemaEntriesFromArray(values: readonly unknown[]): SchemaEntry[] {
  const entries: SchemaEntry[] = [];
  for (const value of values) {
    if (isString(value)) {
      entries.push({ name: value, definition: undefined });
      continue;
    }
    if (!isRecord(value)) continue;
    const name =
      (isString(value.name) && value.name) ||
      (isString(value.field) && value.field) ||
      (isString(value.key) && value.key);
    if (name !== false) entries.push({ name, definition: value });
  }
  return entries;
}

function schemaEntriesFromRecord(values: Record<string, unknown>): SchemaEntry[] {
  return Object.entries(values).map(([name, definition]) => ({ name, definition }));
}

function schemaEntries(fields: unknown): SchemaEntry[] {
  if (Array.isArray(fields)) return schemaEntriesFromArray(fields);
  if (isRecord(fields)) return schemaEntriesFromRecord(fields);
  return [];
}

function requiredNames(value: unknown): string[] {
  if (Array.isArray(value)) return value.filter(isString);
  if (isRecord(value)) {
    return Object.entries(value)
      .filter(([, required]) => required === true)
      .map(([name]) => name);
  }
  return [];
}

function declaredTypeOf(definition: unknown): string | undefined {
  if (isString(definition) && SEP9_TYPE_NAMES.has(definition)) return definition;
  if (!isRecord(definition)) return undefined;
  const type = definition.type;
  return isString(type) ? type : undefined;
}

function validateSchemaDefinition(
  entry: SchemaEntry,
  definition: Sep9FieldDefinition,
  findings: Sep9Finding[],
): void {
  if (
    isRecord(entry.definition) &&
    'type' in entry.definition &&
    !isString(entry.definition.type)
  ) {
    addFinding(
      findings,
      'sep9/invalid-field-type',
      'error',
      entry.name,
      `SEP-9 field "${entry.name}" declares a non-string type`,
      {
        field: entry.name,
        expected: 'string, date, number, or binary',
        actual: String(entry.definition.type),
      },
    );
    return;
  }
  const declaredType = declaredTypeOf(entry.definition);
  if (declaredType === undefined) return;
  if (!SEP9_TYPE_NAMES.has(declaredType)) {
    addFinding(
      findings,
      'sep9/invalid-field-type',
      'error',
      entry.name,
      `SEP-9 field "${entry.name}" declares unsupported type "${declaredType}"`,
      {
        field: entry.name,
        expected: 'string, date, number, or binary',
        actual: declaredType,
      },
    );
    return;
  }
  if (declaredType === definition.type) return;
  if (definition.type === 'date' && declaredType === 'string') {
    addFinding(
      findings,
      'sep9/noncanonical-field-type',
      'warning',
      entry.name,
      `SEP-9 field "${entry.name}" is declared as string; its canonical type is date`,
      {
        field: entry.name,
        expected: 'date',
        actual: declaredType,
        suggestion: 'Declare the field as date and send an ISO 8601 date (YYYY-MM-DD).',
      },
    );
    return;
  }
  addFinding(
    findings,
    'sep9/incompatible-field-type',
    'error',
    entry.name,
    `SEP-9 field "${entry.name}" is declared as "${declaredType}" but its canonical type is "${definition.type}"`,
    {
      field: entry.name,
      expected: definition.type,
      actual: declaredType,
      suggestion: `Declare the field as ${definition.type}.`,
    },
  );
}

function validatePatternDeclaration(entry: SchemaEntry, findings: Sep9Finding[]): void {
  if (!isRecord(entry.definition) || !isString(entry.definition.pattern)) return;
  try {
    new RegExp(entry.definition.pattern);
  } catch (error) {
    addFinding(
      findings,
      'sep9/invalid-pattern',
      'error',
      entry.name,
      `Pattern for "${entry.name}" is not a valid regular expression`,
      {
        field: entry.name,
        actual: entry.definition.pattern,
        suggestion: String(error),
      },
    );
  }
}

export function validateSep9Schema(
  schema: unknown,
  options: Sep9ValidationOptions = {},
): Sep9ValidationReport {
  const findings: Sep9Finding[] = [];
  const suggestions: Sep9Suggestion[] = [];
  const unknownFields: string[] = [];
  const customFields: string[] = [];
  const missingRequired: string[] = [];
  const validated: string[] = [];
  const allowUnknown = options.allowUnknown ?? true;

  const source = isRecord(schema) ? schema : undefined;
  const fields = source?.fields ?? source?.properties ?? schema;
  const entries = schemaEntries(fields);
  const names = entries.map((entry) => entry.name);
  const present = new Set(names);

  for (const entry of entries) {
    if (SEP9_REGISTRY[entry.name] === undefined) {
      validateUnknownName(
        entry.name,
        entry.name,
        findings,
        suggestions,
        unknownFields,
        customFields,
        allowUnknown,
      );
      continue;
    }
    validated.push(entry.name);
    validateSchemaDefinition(entry, SEP9_REGISTRY[entry.name]!, findings);
    validatePatternDeclaration(entry, findings);
  }

  const required = [
    ...requiredNames(source?.required),
    ...entries
      .filter((entry) => isRecord(entry.definition) && entry.definition.required === true)
      .map((entry) => entry.name),
    ...(options.required ?? []),
  ];
  validateRequired(
    [...new Set(required)],
    present,
    findings,
    suggestions,
    missingRequired,
    allowUnknown,
  );

  return reportOf(
    'schema',
    names,
    findings,
    suggestions,
    unknownFields,
    customFields,
    missingRequired,
    validated,
  );
}

function looksLikeSchema(value: unknown): boolean {
  if (Array.isArray(value)) {
    return value.every((entry) => isString(entry) || (isRecord(entry) && isString(entry.name)));
  }
  if (!isRecord(value)) return false;
  if (isString(value.$schema) || isRecord(value.properties)) return true;
  const fields = value.fields;
  if (Array.isArray(fields)) return true;
  if (isRecord(fields)) {
    return Object.values(fields).some(
      (definition) =>
        isRecord(definition) || (isString(definition) && SEP9_TYPE_NAMES.has(definition)),
    );
  }
  return Object.values(value).some(
    (definition) => isRecord(definition) && isString(definition.type),
  );
}

export function validateSep9(
  input: unknown,
  options: Sep9ValidationOptions = {},
): Sep9ValidationReport {
  const mode = options.mode ?? 'auto';
  if (mode === 'schema') return validateSep9Schema(input, options);
  if (mode === 'payload') {
    if (!isRecord(input)) {
      const findings: Sep9Finding[] = [];
      addFinding(
        findings,
        'sep9/invalid-payload',
        'error',
        '$',
        'SEP-9 payload must be a JSON object',
      );
      return reportOf('payload', [], findings, [], [], [], [], []);
    }
    return validateSep9Payload(input, options);
  }
  if (looksLikeSchema(input)) return validateSep9Schema(input, options);
  if (!isRecord(input)) {
    const findings: Sep9Finding[] = [];
    addFinding(findings, 'sep9/invalid-payload', 'error', '$', 'SEP-9 input must be a JSON object');
    return reportOf('payload', [], findings, [], [], [], [], []);
  }
  if (isRecord(input.fields)) return validateSep9Payload(input.fields, options);
  return validateSep9Payload(input, options);
}

function jsonSchemaType(definition: Sep9FieldDefinition): string {
  return definition.type === 'number' ? 'number' : 'string';
}

function propertySchema(definition: Sep9FieldDefinition): Record<string, unknown> {
  const property: Record<string, unknown> = {
    type: jsonSchemaType(definition),
    description: definition.description,
  };
  if (definition.format === 'card-expiry') {
    property.pattern = SEP9_CARD_EXPIRY_PATTERN.source;
  } else if (definition.type === 'date' || definition.format === 'iso-date') {
    property.format = 'date';
    property.pattern = '^\\d{4}-\\d{2}-\\d{2}$';
  } else if (definition.format === 'email') {
    property.format = 'email';
  } else if (definition.format === 'url') {
    property.format = 'uri';
  } else if (definition.format === 'e164') {
    property.pattern = '^\\+[1-9]\\d{1,14}$';
  } else if (definition.format === 'country-alpha2') {
    property.pattern = '^[A-Za-z]{2}$';
  } else if (definition.format === 'country-alpha3') {
    property.pattern = '^[A-Za-z]{3}$';
  } else if (definition.format === 'bcp47') {
    property.pattern = SEP9_BCP47_PATTERN.source;
  } else if (definition.format === 'cvc') {
    property.pattern = '^\\d{3,4}$';
  } else if (definition.format === 'isco') {
    property.pattern = '^\\d{1,4}$';
  } else if (definition.format === 'ip') {
    property.format = 'ipv4';
  } else if (definition.format === 'binary') {
    property.contentEncoding = 'base64';
  } else if (definition.pattern.source !== /^[\s\S]*$/.source) {
    property.pattern = definition.pattern.source;
  }
  if (definition.values !== undefined) property.enum = [...definition.values];
  if (definition.deprecated === true) property.deprecated = true;
  return property;
}

export function buildSep9JsonSchema(options: Sep9JsonSchemaOptions = {}): Record<string, unknown> {
  const names = options.fields ?? SEP9_FIELD_NAMES;
  const properties: Record<string, unknown> = {};
  for (const name of names) {
    const definition = SEP9_REGISTRY[name];
    if (definition !== undefined) properties[name] = propertySchema(definition);
  }
  const schema: Record<string, unknown> = {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: options.id ?? 'https://stellar.org/schemas/sep-9.json',
    title: options.title ?? 'SEP-9 Standard KYC Fields',
    description:
      options.description ??
      'JSON Schema for the SEP-9 natural person, organization, financial account and card fields.',
    type: 'object',
    properties,
    additionalProperties: options.additionalProperties ?? true,
  };
  if (options.required !== undefined) schema.required = [...options.required];
  return schema;
}

export const exportSep9JsonSchema = buildSep9JsonSchema;
export const sep9JsonSchema = buildSep9JsonSchema;

export function renderSep9Report(report: Sep9ValidationReport): string {
  const lines: string[] = [];
  lines.push(
    `SEP-9 KYC validation: ${report.ok ? 'PASS' : 'FAIL'} (${report.fields.length} field${report.fields.length === 1 ? '' : 's'}, ${report.mode})`,
  );
  if (report.fields.length > 0) lines.push(`Fields: ${report.fields.join(', ')}`);
  if (report.customFields.length > 0)
    lines.push(`Custom fields: ${report.customFields.join(', ')}`);
  if (report.missingRequired.length > 0) {
    lines.push(`Missing required fields: ${report.missingRequired.join(', ')}`);
  }
  if (report.findings.length === 0) {
    lines.push('No SEP-9 findings.');
    return `${lines.join('\n')}\n`;
  }
  lines.push('Findings:');
  for (const finding of report.findings) {
    const suggestion = finding.suggestion === undefined ? '' : ` Suggestion: ${finding.suggestion}`;
    lines.push(
      `  [${finding.severity}] ${finding.rule} at ${finding.path}: ${finding.message}${suggestion}`,
    );
  }
  return `${lines.join('\n')}\n`;
}

export function validateSep9Field(field: string, value: unknown, path = field): Sep9FieldResult {
  const findings: Sep9Finding[] = [];
  const definition = SEP9_REGISTRY[field];
  if (definition === undefined) {
    const suggestion = suggestSep9Field(field);
    if (suggestion !== undefined) {
      addFinding(
        findings,
        'sep9/unknown-field',
        'error',
        path,
        `"${field}" is not a SEP-9 field name; did you mean "${suggestion.suggestion}"?`,
        {
          field,
          suggestion: suggestion.suggestion,
          expected: suggestion.suggestion,
          actual: field,
        },
      );
    }
  } else {
    validateKnownValue(definition, value, path, findings, undefined);
  }
  return {
    ok: !findings.some((finding) => finding.severity === 'error'),
    field,
    value,
    ...(definition === undefined ? {} : { definition }),
    findings,
  };
}

export const validateSep9FieldValue = validateSep9Field;

export class Sep9FieldValidator {
  readonly registry: Readonly<Record<string, Sep9FieldDefinition>> = SEP9_REGISTRY;
  readonly fields: readonly Sep9FieldDefinition[] = SEP9_FIELDS;

  validate(input: unknown, options: Sep9ValidationOptions = {}): Sep9ValidationReport {
    return validateSep9(input, options);
  }

  validatePayload(
    payload: Record<string, unknown>,
    options: Sep9ValidationOptions = {},
  ): Sep9ValidationReport {
    return validateSep9Payload(payload, options);
  }

  validateSchema(schema: unknown, options: Sep9ValidationOptions = {}): Sep9ValidationReport {
    return validateSep9Schema(schema, options);
  }

  validateField(field: string, value: unknown, path = field): Sep9FieldResult {
    return validateSep9Field(field, value, path);
  }

  validateValue(field: string, value: unknown, path = field): Sep9FieldResult {
    return this.validateField(field, value, path);
  }

  suggest(field: string): Sep9Suggestion | undefined {
    return suggestSep9Field(field);
  }

  toJsonSchema(options: Sep9JsonSchemaOptions = {}): Record<string, unknown> {
    return buildSep9JsonSchema(options);
  }

  exportJsonSchema(options: Sep9JsonSchemaOptions = {}): Record<string, unknown> {
    return buildSep9JsonSchema(options);
  }
}
