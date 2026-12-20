/**
 * Dynamic CUE and Dhall typed configuration-language schema exporter
 * for deterministic SEP-1 `stellar.toml` authoring.
 *
 * Field sets are derived directly from `src/spec.ts` and `src/schema.ts`
 * so exported schemas never drift from the linter's authoritative spec.
 */
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { getTomlJsonSchema } from '../schema.js';
import {
  ACCOUNT_ID_FIELDS,
  ANCHOR_ASSET_TYPES,
  CURRENCY_STATUSES,
  HTTPS_ENDPOINT_FIELDS,
  KNOWN_CURRENCY_FIELDS,
  KNOWN_DOCUMENTATION_FIELDS,
  KNOWN_GLOBAL_FIELDS,
  KNOWN_PRINCIPAL_FIELDS,
  KNOWN_VALIDATOR_FIELDS,
} from '../spec.js';

export const SCHEMA_FORMATS = ['cue', 'dhall'] as const;
export type SchemaFormat = (typeof SCHEMA_FORMATS)[number];

export interface DhallPackage {
  'StellarToml.dhall': string;
  'Documentation.dhall': string;
  'Principal.dhall': string;
  'Currency.dhall': string;
  'Validator.dhall': string;
  'default.dhall': string;
}

export function isSchemaFormat(value: string): value is SchemaFormat {
  return (SCHEMA_FORMATS as readonly string[]).includes(value);
}

type JsonSchemaObj = Record<string, unknown>;

const HTTPS_SET = new Set<string>(HTTPS_ENDPOINT_FIELDS);
const ACCOUNT_ID_SET = new Set<string>(ACCOUNT_ID_FIELDS);
const CONTRACT_ID_FIELDS = new Set<string>(['WEB_AUTH_CONTRACT_ID', 'contract']);

/** Escapes a regex pattern for inclusion inside a CUE string literal (`=~"..."`). */
export function escapeCueRegex(pattern: string): string {
  return pattern.replaceAll('\\', '\\\\').replaceAll('"', '\\"');
}

function getProperties(schema: JsonSchemaObj | undefined): Record<string, JsonSchemaObj> {
  if (!schema || typeof schema['properties'] !== 'object' || schema['properties'] === null) {
    return {};
  }
  return schema['properties'] as Record<string, JsonSchemaObj>;
}

function getRequiredSet(schema: JsonSchemaObj | undefined): Set<string> {
  if (!schema || !Array.isArray(schema['required'])) return new Set();
  return new Set(schema['required'].filter((x): x is string => typeof x === 'string'));
}

function cueTypeForField(fieldName: string, prop: JsonSchemaObj | undefined): string {
  if (fieldName === 'ACCOUNTS') return '[...#StrkeyPublicKey]';
  if (fieldName === 'DOCUMENTATION') return '#Documentation';
  if (fieldName === 'PRINCIPALS') return '[...#Principal]';
  if (fieldName === 'CURRENCIES') return '[...#Currency]';
  if (fieldName === 'VALIDATORS') return '[...#Validator]';
  if (CONTRACT_ID_FIELDS.has(fieldName)) return '#StrkeyContractId';
  if (ACCOUNT_ID_SET.has(fieldName) || fieldName === 'PUBLIC_KEY') return '#StrkeyPublicKey';
  if (fieldName === 'issuer') return '#StrkeyPublicKey | null';
  if (HTTPS_SET.has(fieldName) || fieldName === 'HORIZON_URL') return '#HttpsUrl';
  if (fieldName === 'status') {
    return CURRENCY_STATUSES.map((s) => `"${s}"`).join(' | ');
  }
  if (fieldName === 'anchor_asset_type') {
    return ANCHOR_ASSET_TYPES.map((s) => `"${s}"`).join(' | ');
  }

  if (prop) {
    if (prop['pattern'] === '^https://') return '#HttpsUrl';
    if (prop['pattern'] === '^G[A-Z2-7]{55}$') return '#StrkeyPublicKey';
    if (prop['type'] === 'boolean') return 'bool';
    if (prop['type'] === 'integer') {
      const min = typeof prop['minimum'] === 'number' ? prop['minimum'] : undefined;
      const max = typeof prop['maximum'] === 'number' ? prop['maximum'] : undefined;
      if (min !== undefined && max !== undefined) return `int & >=${min} & <=${max}`;
      if (min !== undefined) return `int & >=${min}`;
      return 'int';
    }
    if (prop['type'] === 'array') return '[...string]';
  }
  return 'string & != ""';
}

function dhallTypeForField(fieldName: string, prop: JsonSchemaObj | undefined): string {
  if (fieldName === 'ACCOUNTS') return 'List Text';
  if (fieldName === 'DOCUMENTATION') return './Documentation.dhall';
  if (fieldName === 'PRINCIPALS') return 'List ./Principal.dhall';
  if (fieldName === 'CURRENCIES') return 'List ./Currency.dhall';
  if (fieldName === 'VALIDATORS') return 'List ./Validator.dhall';
  if (prop) {
    if (prop['type'] === 'boolean') return 'Bool';
    if (prop['type'] === 'integer') return 'Natural';
    if (prop['type'] === 'array') return 'List Text';
  }
  return 'Text';
}

function renderCueStruct(
  name: string,
  fields: Iterable<string>,
  props: Record<string, JsonSchemaObj>,
  required: Set<string>,
): string {
  const lines: string[] = [`${name}: close({`];
  for (const field of fields) {
    const opt = required.has(field) ? '' : '?';
    const cueType = cueTypeForField(field, props[field]);
    lines.push(`\t${field}${opt}: ${cueType}`);
  }
  lines.push('})');
  return lines.join('\n');
}

function renderDhallRecordType(
  fields: Iterable<string>,
  props: Record<string, JsonSchemaObj>,
  required: Set<string>,
): string {
  const entries: string[] = [];
  for (const field of fields) {
    const baseType = dhallTypeForField(field, props[field]);
    const finalType = required.has(field) ? baseType : `Optional (${baseType})`;
    entries.push(`  ${field} : ${finalType}`);
  }
  return `{\n${entries.join('\n, ')}\n}\n`;
}

function renderDhallDefaultRecord(
  fields: Iterable<string>,
  props: Record<string, JsonSchemaObj>,
  required: Set<string>,
): string {
  const entries: string[] = [];
  for (const field of fields) {
    if (required.has(field)) {
      entries.push(`  ${field} = ""`);
    } else {
      const baseType = dhallTypeForField(field, props[field]);
      entries.push(`  ${field} = None (${baseType})`);
    }
  }
  return `{\n${entries.join('\n, ')}\n}`;
}

export class TypedConfigSchemaExporter {
  /** Exports a complete CUE schema (`package stellartoml`) synchronized with `src/spec.ts`. */
  exportCue(): string {
    const rootSchema = getTomlJsonSchema() as JsonSchemaObj;
    const rootProps = getProperties(rootSchema);
    const docSchema = rootProps['DOCUMENTATION'];
    const principalSchema = rootProps['PRINCIPALS']?.['items'] as JsonSchemaObj | undefined;
    const currencySchema = rootProps['CURRENCIES']?.['items'] as JsonSchemaObj | undefined;
    const validatorSchema = rootProps['VALIDATORS']?.['items'] as JsonSchemaObj | undefined;

    const strkeyPubPattern = escapeCueRegex('^G[A-Z2-7]{55}$');
    const strkeyContractPattern = escapeCueRegex('^C[A-Z2-7]{55}$');
    const httpsPattern = escapeCueRegex('^https://');

    const sections: string[] = [
      '// Code generated by stellar-toml-lint export-schema --format cue. DO NOT EDIT.',
      'package stellartoml',
      '',
      `#StrkeyPublicKey: string & =~"${strkeyPubPattern}"`,
      `#StrkeyContractId: string & =~"${strkeyContractPattern}"`,
      `#HttpsUrl: string & =~"${httpsPattern}"`,
      '',
      renderCueStruct('#StellarToml', KNOWN_GLOBAL_FIELDS, rootProps, getRequiredSet(rootSchema)),
      '',
      renderCueStruct(
        '#Documentation',
        KNOWN_DOCUMENTATION_FIELDS,
        getProperties(docSchema),
        getRequiredSet(docSchema),
      ),
      '',
      renderCueStruct(
        '#Principal',
        KNOWN_PRINCIPAL_FIELDS,
        getProperties(principalSchema),
        getRequiredSet(principalSchema),
      ),
      '',
      renderCueStruct(
        '#Currency',
        KNOWN_CURRENCY_FIELDS,
        getProperties(currencySchema),
        getRequiredSet(currencySchema),
      ),
      '',
      renderCueStruct(
        '#Validator',
        KNOWN_VALIDATOR_FIELDS,
        getProperties(validatorSchema),
        getRequiredSet(validatorSchema),
      ),
      '',
    ];

    return sections.join('\n');
  }

  /** Exports a complete Dhall type package (`StellarToml.dhall`, `Currency.dhall`, `Validator.dhall`, `default.dhall`, etc.). */
  exportDhall(): DhallPackage {
    const rootSchema = getTomlJsonSchema() as JsonSchemaObj;
    const rootProps = getProperties(rootSchema);
    const docSchema = rootProps['DOCUMENTATION'];
    const principalSchema = rootProps['PRINCIPALS']?.['items'] as JsonSchemaObj | undefined;
    const currencySchema = rootProps['CURRENCIES']?.['items'] as JsonSchemaObj | undefined;
    const validatorSchema = rootProps['VALIDATORS']?.['items'] as JsonSchemaObj | undefined;

    const header =
      '-- Code generated by stellar-toml-lint export-schema --format dhall. DO NOT EDIT.\n';

    const documentationDhall =
      header +
      renderDhallRecordType(
        KNOWN_DOCUMENTATION_FIELDS,
        getProperties(docSchema),
        getRequiredSet(docSchema),
      );

    const principalDhall =
      header +
      renderDhallRecordType(
        KNOWN_PRINCIPAL_FIELDS,
        getProperties(principalSchema),
        getRequiredSet(principalSchema),
      );

    const currencyDhall =
      header +
      renderDhallRecordType(
        KNOWN_CURRENCY_FIELDS,
        getProperties(currencySchema),
        getRequiredSet(currencySchema),
      );

    const validatorDhall =
      header +
      renderDhallRecordType(
        KNOWN_VALIDATOR_FIELDS,
        getProperties(validatorSchema),
        getRequiredSet(validatorSchema),
      );

    const stellarTomlDhall =
      header + renderDhallRecordType(KNOWN_GLOBAL_FIELDS, rootProps, getRequiredSet(rootSchema));

    const defaultDhall = [
      header.trimEnd(),
      'let StellarToml = ./StellarToml.dhall',
      'let Documentation = ./Documentation.dhall',
      'let Principal = ./Principal.dhall',
      'let Currency = ./Currency.dhall',
      'let Validator = ./Validator.dhall',
      '',
      `let defaultStellarToml : StellarToml = ${renderDhallDefaultRecord(KNOWN_GLOBAL_FIELDS, rootProps, getRequiredSet(rootSchema))}`,
      '',
      `let defaultDocumentation : Documentation = ${renderDhallDefaultRecord(KNOWN_DOCUMENTATION_FIELDS, getProperties(docSchema), getRequiredSet(docSchema))}`,
      '',
      `let defaultPrincipal : Principal = ${renderDhallDefaultRecord(KNOWN_PRINCIPAL_FIELDS, getProperties(principalSchema), getRequiredSet(principalSchema))}`,
      '',
      `let defaultCurrency : Currency = ${renderDhallDefaultRecord(KNOWN_CURRENCY_FIELDS, getProperties(currencySchema), getRequiredSet(currencySchema))}`,
      '',
      `let defaultValidator : Validator = ${renderDhallDefaultRecord(KNOWN_VALIDATOR_FIELDS, getProperties(validatorSchema), getRequiredSet(validatorSchema))}`,
      '',
      'in  { StellarToml',
      '    , Documentation',
      '    , Principal',
      '    , Currency',
      '    , Validator',
      '    , defaultStellarToml',
      '    , defaultDocumentation',
      '    , defaultPrincipal',
      '    , defaultCurrency',
      '    , defaultValidator',
      '    }',
      '',
    ].join('\n');

    return {
      'StellarToml.dhall': stellarTomlDhall,
      'Documentation.dhall': documentationDhall,
      'Principal.dhall': principalDhall,
      'Currency.dhall': currencyDhall,
      'Validator.dhall': validatorDhall,
      'default.dhall': defaultDhall,
    };
  }

  /** Writes either the CUE schema file or the Dhall package directory to disk. */
  async writeToDisk(format: SchemaFormat, outPath: string): Promise<string[]> {
    if (format === 'cue') {
      await mkdir(dirname(outPath), { recursive: true });
      await writeFile(outPath, this.exportCue(), 'utf8');
      return [outPath];
    }
    const pkg = this.exportDhall();
    await mkdir(outPath, { recursive: true });
    const written: string[] = [];
    for (const [filename, content] of Object.entries(pkg)) {
      const target = join(outPath, filename);
      await writeFile(target, content, 'utf8');
      written.push(target);
    }
    return written;
  }
}
