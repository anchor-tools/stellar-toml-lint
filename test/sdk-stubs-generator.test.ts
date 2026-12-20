import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'smol-toml';
import { generateSdkStubs } from '../src/generators/sdkStubs.js';

const here = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string): string => readFileSync(join(here, 'fixtures', name), 'utf8');

describe('SDK stub generator', () => {
  const doc = parse(fixture('valid.toml')) as Record<string, unknown>;

  it('generates TypeScript by default', () => {
    const out = generateSdkStubs(doc);
    expect(out).toContain('as const');
    expect(out).toContain('USDX');
  });

  it('generates Go', () => {
    const out = generateSdkStubs(doc, 'go');
    expect(out).toContain('package anchor');
    expect(out).toContain('type Currency struct');
  });

  it('generates Rust', () => {
    const out = generateSdkStubs(doc, 'rust');
    expect(out).toContain('pub const');
    expect(out).toContain('struct Currency');
  });

  it('generates Python', () => {
    const out = generateSdkStubs(doc, 'python');
    expect(out).toContain('@dataclass(frozen=True)');
    expect(out).toContain('class Currency:');
  });

  it('throws on invalid doc without force', () => {
    expect(() => generateSdkStubs({}, 'ts')).toThrow();
  });

  it('force generates on invalid doc', () => {
    const out = generateSdkStubs({}, 'ts', true);
    expect(out).toContain('as const');
  });
});
