import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'smol-toml';
import { generateAsyncApi } from '../src/generators/asyncapi.js';

const here = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string): string => readFileSync(join(here, 'fixtures', name), 'utf8');

describe('AsyncAPI generator', () => {
  const doc = parse(fixture('valid.toml')) as Record<string, unknown>;

  it('produces asyncapi 3.0.0 (json)', () => {
    const out = generateAsyncApi(doc, 'json');
    const parsed = JSON.parse(out);
    expect(parsed.asyncapi).toBe('3.0.0');
    expect(parsed.info.title).toContain('Example Anchor');
  });

  it('produces yaml containing asyncapi', () => {
    const out = generateAsyncApi(doc, 'yaml');
    expect(out).toContain('asyncapi:');
    expect(out).toContain('3.0.0');
  });

  it('includes channels and operations', () => {
    const out = generateAsyncApi(doc, 'json');
    const parsed = JSON.parse(out);
    expect(Object.keys(parsed.channels).length).toBeGreaterThan(0);
    expect(Object.keys(parsed.operations).length).toBeGreaterThan(0);
  });

  it('includes security schemes', () => {
    const out = generateAsyncApi(doc, 'json');
    const parsed = JSON.parse(out);
    expect(parsed.components.securitySchemes).toBeDefined();
  });

  it('handles empty doc', () => {
    const out = generateAsyncApi({}, 'json');
    const parsed = JSON.parse(out);
    expect(parsed.asyncapi).toBe('3.0.0');
  });
});
