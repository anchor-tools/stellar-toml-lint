import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'smol-toml';
import { generateGraphqlSchema } from '../src/generators/graphql.js';

const here = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string): string => readFileSync(join(here, 'fixtures', name), 'utf8');

describe('GraphQL SDL generator', () => {
  const doc = parse(fixture('valid.toml')) as Record<string, unknown>;
  const sdl = generateGraphqlSchema(doc);

  it('declares custom scalars', () => {
    expect(sdl).toContain('scalar StellarPublicKey');
    expect(sdl).toContain('scalar ContractId');
    expect(sdl).toContain('scalar HttpsUrl');
  });

  it('declares core types', () => {
    expect(sdl).toContain('type Currency {');
    expect(sdl).toContain('type Validator {');
    expect(sdl).toContain('type Principal {');
    expect(sdl).toContain('type Documentation {');
    expect(sdl).toContain('type SepCapabilities {');
    expect(sdl).toContain('type AnchorProfile {');
    expect(sdl).toContain('type Query {');
  });

  it('is deterministic', () => {
    expect(generateGraphqlSchema(doc)).toBe(sdl);
  });

  it('handles empty doc', () => {
    const out = generateGraphqlSchema({});
    expect(out).toContain('scalar StellarPublicKey');
    expect(out).toContain('type Query {');
  });
});
