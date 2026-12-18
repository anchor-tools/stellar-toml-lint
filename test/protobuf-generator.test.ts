import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'smol-toml';
import { generateProtobuf } from '../src/generators/protobuf.js';

const here = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string): string => readFileSync(join(here, 'fixtures', name), 'utf8');

describe('Protobuf generator', () => {
  const doc = parse(fixture('valid.toml')) as Record<string, unknown>;
  const proto = generateProtobuf(doc);

  it('declares proto3 syntax', () => {
    expect(proto).toContain('syntax = "proto3";');
  });

  it('declares service with RPCs', () => {
    expect(proto).toContain('service StellarTomlLintService {');
    expect(proto).toContain('rpc LintContent');
    expect(proto).toContain('rpc LintBatch');
    expect(proto).toContain('rpc DiffToml');
    expect(proto).toContain('rpc GetCapabilities');
  });

  it('declares messages', () => {
    expect(proto).toContain('message Diagnostic {');
    expect(proto).toContain('message Currency {');
    expect(proto).toContain('message Validator {');
  });

  it('declares package options', () => {
    expect(proto).toContain('option go_package');
    expect(proto).toContain('option java_package');
    expect(proto).toContain('option csharp_namespace');
  });

  it('handles package name', () => {
    const p = generateProtobuf(doc, 'custom.pkg');
    expect(p).toContain('package custom.pkg;');
  });

  it('handles empty doc', () => {
    const out = generateProtobuf({});
    expect(out).toContain('syntax = "proto3";');
  });
});
