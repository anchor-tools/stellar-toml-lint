import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  TypedConfigSchemaExporter,
  escapeCueRegex,
  isSchemaFormat,
} from '../src/generators/typedConfigSchema.js';
import {
  KNOWN_CURRENCY_FIELDS,
  KNOWN_DOCUMENTATION_FIELDS,
  KNOWN_GLOBAL_FIELDS,
  KNOWN_PRINCIPAL_FIELDS,
  KNOWN_VALIDATOR_FIELDS,
} from '../src/spec.js';

describe('TypedConfigSchemaExporter', () => {
  let tempDir: string;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), 'typed-schema-test-'));
  });

  afterEach(async () => {
    await rm(tempDir, { recursive: true, force: true });
  });

  it('escapes CUE regex patterns and validates schema format names', () => {
    expect(escapeCueRegex('^https://"test"\\d+$')).toBe('^https://\\"test\\"\\\\d+$');
    expect(isSchemaFormat('cue')).toBe(true);
    expect(isSchemaFormat('dhall')).toBe(true);
    expect(isSchemaFormat('xml')).toBe(false);
  });

  it('exports a complete CUE schema with full parity against every field in src/spec.ts', () => {
    const exporter = new TypedConfigSchemaExporter();
    const cue = exporter.exportCue();

    expect(cue).toContain('package stellartoml');
    expect(cue).toContain('#StrkeyPublicKey: string & =~"^G[A-Z2-7]{55}$"');
    expect(cue).toContain('#StrkeyContractId: string & =~"^C[A-Z2-7]{55}$"');
    expect(cue).toContain('#HttpsUrl: string & =~"^https://"');
    expect(cue).toContain('#StellarToml: close({');
    expect(cue).toContain('#Documentation: close({');
    expect(cue).toContain('#Principal: close({');
    expect(cue).toContain('#Currency: close({');
    expect(cue).toContain('#Validator: close({');

    for (const field of KNOWN_GLOBAL_FIELDS) {
      expect(cue).toContain(`\t${field}`);
    }
    for (const field of KNOWN_DOCUMENTATION_FIELDS) {
      expect(cue).toContain(`\t${field}`);
    }
    for (const field of KNOWN_PRINCIPAL_FIELDS) {
      expect(cue).toContain(`\t${field}`);
    }
    for (const field of KNOWN_CURRENCY_FIELDS) {
      expect(cue).toContain(`\t${field}`);
    }
    for (const field of KNOWN_VALIDATOR_FIELDS) {
      expect(cue).toContain(`\t${field}`);
    }
  });

  it('exports a complete Dhall package with Optional fields, smart constructors, and spec parity', () => {
    const exporter = new TypedConfigSchemaExporter();
    const pkg = exporter.exportDhall();

    expect(Object.keys(pkg).sort()).toEqual([
      'Currency.dhall',
      'Documentation.dhall',
      'Principal.dhall',
      'StellarToml.dhall',
      'Validator.dhall',
      'default.dhall',
    ]);

    for (const field of KNOWN_GLOBAL_FIELDS) {
      expect(pkg['StellarToml.dhall']).toContain(`${field} :`);
    }
    for (const field of KNOWN_DOCUMENTATION_FIELDS) {
      expect(pkg['Documentation.dhall']).toContain(`${field} :`);
    }
    for (const field of KNOWN_PRINCIPAL_FIELDS) {
      expect(pkg['Principal.dhall']).toContain(`${field} :`);
    }
    for (const field of KNOWN_CURRENCY_FIELDS) {
      expect(pkg['Currency.dhall']).toContain(`${field} :`);
    }
    for (const field of KNOWN_VALIDATOR_FIELDS) {
      expect(pkg['Validator.dhall']).toContain(`${field} :`);
    }

    expect(pkg['default.dhall']).toContain('defaultStellarToml : StellarToml');
    expect(pkg['default.dhall']).toContain('defaultCurrency : Currency');
    expect(pkg['default.dhall']).toContain('defaultValidator : Validator');
  });

  it('writes CUE file and Dhall package directory to disk', async () => {
    const exporter = new TypedConfigSchemaExporter();
    const cuePath = join(tempDir, 'schema', 'stellar.cue');
    const cueWritten = await exporter.writeToDisk('cue', cuePath);
    expect(cueWritten).toEqual([cuePath]);
    expect(await readFile(cuePath, 'utf8')).toContain('package stellartoml');

    const dhallDir = join(tempDir, 'dhall-pkg');
    const dhallWritten = await exporter.writeToDisk('dhall', dhallDir);
    expect(dhallWritten).toHaveLength(6);
    expect(await readFile(join(dhallDir, 'default.dhall'), 'utf8')).toContain('defaultStellarToml');
  });
});
