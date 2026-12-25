import { describe, expect, it } from 'vitest';
import { xdr } from '@stellar/stellar-base';
import {
  CONTRACT_META_SECTION,
  Sep46ContractMetaValidator,
  WasmSectionError,
  customSections,
  decodeMetaSection,
  isBareDomain,
  isValidSourceRepo,
  renderSep46Report,
  sep46RuleIds,
  sep46Rules,
  validateSep46ContractMeta,
  type Sep46Result,
} from '../../src/protocols/sep46MetaValidator.js';

const CONTRACT = 'CADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQP5KR';

// --- Synthetic WASM, built byte by byte -------------------------------------

const HEADER = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

function leb(n: number): number[] {
  const out: number[] = [];
  do {
    let byte = n & 0x7f;
    n >>>= 7;
    if (n !== 0) byte |= 0x80;
    out.push(byte);
  } while (n !== 0);
  return out;
}

const bytes = (s: string): number[] => [...new TextEncoder().encode(s)];
const section = (id: number, payload: number[]): number[] => [
  id,
  ...leb(payload.length),
  ...payload,
];
const custom = (name: string, payload: number[]): number[] =>
  section(0, [...leb(bytes(name).length), ...bytes(name), ...payload]);
const wasm = (...sections: number[][]): Uint8Array =>
  Uint8Array.from([...HEADER, ...sections.flat()]);

/** A real SCMetaEntry, encoded by the Stellar SDK rather than by hand. */
const entry = (key: string, val: string): number[] => [
  ...xdr.ScMetaEntry.scMetaV0(new xdr.ScMetaV0({ key, val })).toXDR(),
];
const meta = (pairs: [string, string][]): number[] =>
  custom(
    CONTRACT_META_SECTION,
    pairs.flatMap(([k, v]) => entry(k, v)),
  );

const GOOD: [string, string][] = [
  ['rsver', '1.84.0'],
  ['rssdkver', '22.0.7#211569aa49c8d896877dfca1f2eb4fe9071121c8'],
  ['home_domain', 'example.com'],
  ['source_repo', 'github:example/token-contract'],
];

/** A fetch that serves one stellar.toml per host; any other request is a 404. */
function tomlServer(tomls: Record<string, string>): typeof fetch & { calls: string[] } {
  const calls: string[] = [];
  const impl = (async (input: string) => {
    calls.push(String(input));
    const host = new URL(String(input)).host;
    const toml = tomls[host];
    return toml === undefined ? new Response('', { status: 404 }) : new Response(toml);
  }) as unknown as typeof fetch & { calls: string[] };
  impl.calls = calls;
  return impl;
}

const rules = (r: Sep46Result): string[] => r.diagnostics.map((d) => d.rule).sort();
const offline = tomlServer({});

describe('customSections', () => {
  it('returns every section with exactly that name, in order', () => {
    const big = Array.from({ length: 200 }, (_, i) => i % 256); // needs a 2-byte size
    const module = wasm(
      section(1, [0x01, 0x60, 0x00, 0x00]),
      custom('contractmetav0', [1]),
      custom('contractenvmetav0', [2]),
      custom('contractspecv0', [3]),
      custom('contractmetav0', big),
    );
    expect(customSections(module, 'contractmetav0').map((s) => [...s])).toEqual([[1], big]);
  });

  it.each([
    ['a file that is too short', Uint8Array.from([0, 0x61]), 'no \\0asm header'],
    ['a file with the wrong magic', Uint8Array.from([1, 2, 3, 4, 1, 0, 0, 0]), 'no \\0asm header'],
    ['an unsupported version', Uint8Array.from([0, 0x61, 0x73, 0x6d, 2, 0, 0, 0]), 'version'],
    ['a section size that is cut off', wasm([0]), 'runs past the end of the module'],
    ['a section larger than the file', wasm([0, 10, 1]), 'section 0 at offset 8 runs past the end'],
    [
      'a size that overflows 32 bits',
      wasm([0, 0xff, 0xff, 0xff, 0xff, 0x7f]),
      'too large for 32 bits',
    ],
    ['a name longer than its section', wasm([0, 2, 5, 0x61]), 'name at offset 8 runs past it'],
  ])('rejects %s', (_name, module, message) => {
    expect(() => customSections(module, CONTRACT_META_SECTION)).toThrow(WasmSectionError);
    expect(() => customSections(module, CONTRACT_META_SECTION)).toThrow(message);
  });
});

describe('decodeMetaSection', () => {
  it('decodes entries the Stellar SDK encoded, keeping their offsets', () => {
    const section = Uint8Array.from([...entry('a', 'xyz'), ...entry('home_domain', 'example.com')]);
    expect(decodeMetaSection(section)).toEqual({
      entries: [
        { key: 'a', val: 'xyz', offset: 0 },
        { key: 'home_domain', val: 'example.com', offset: 20 },
      ],
    });
  });

  const good = entry('k', 'v');
  it.each([
    ['an entry cut off before its kind', [...good, 0, 0], 'cut off before its kind'],
    ['an unknown kind', [...good, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0], 'unknown SCMetaKind 1'],
    ['a key length that is cut off', [...good, 0, 0, 0, 0, 0, 0], 'key length is cut off'],
    [
      'a key longer than the section',
      [...good, 0, 0, 0, 0, 0, 0, 0, 9, 1],
      'key of 9 bytes runs past',
    ],
    ['non-zero padding', [...good, 0, 0, 0, 0, 0, 0, 0, 1, 0x61, 1, 0, 0], 'non-zero XDR padding'],
    [
      'a value that is not UTF-8',
      [...good, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, 0],
      'value is not valid UTF-8',
    ],
    [
      'a missing value',
      [...good, 0, 0, 0, 0, 0, 0, 0, 1, 0x61, 0, 0, 0],
      'value length is cut off',
    ],
  ])('stops at %s and keeps the entries before it', (_name, raw, reason) => {
    const decoded = decodeMetaSection(Uint8Array.from(raw));
    expect(decoded.entries).toEqual([{ key: 'k', val: 'v', offset: 0 }]);
    expect(decoded.error).toEqual({ offset: good.length, reason: expect.stringContaining(reason) });
  });
});

describe('format checks', () => {
  it.each([
    ['github:reflector-network/reflector-dao-contract', true],
    ['https://github.com/example/token-contract', true],
    ['https://gitlab.com/group/sub/project.git', true],
    ['http://github.com/example/token-contract', false],
    ['https://user:pass@github.com/example/repo', false],
    ['https://github.com/example', false],
    ['github:example', false],
    ['example/token-contract', false],
  ])('source_repo %s is valid: %s', (value, valid) => {
    expect(isValidSourceRepo(value)).toBe(valid);
  });

  it.each([
    ['example.com', true],
    ['anchor.Example.co.uk', true],
    ['https://example.com', false],
    ['example.com/path', false],
    ['example.com:443', false],
    ['localhost', false],
    ['-bad.example.com', false],
  ])('home_domain %s is a bare domain: %s', (value, valid) => {
    expect(isBareDomain(value)).toBe(valid);
  });
});

describe('Sep46ContractMetaValidator', () => {
  it('registers rule ids', () => {
    expect(sep46RuleIds).toContain('sep46/contract-not-listed');
    // The checks run through the validator, not the per-file lint pass.
    for (const rule of sep46Rules) expect(rule.run({} as never)).toBeUndefined();
  });

  it('passes complete, well-formed metadata offline', async () => {
    const r = await validateSep46ContractMeta(wasm(meta(GOOD)), offline);
    expect(r.diagnostics).toEqual([]);
    expect(r.ok).toBe(true);
    expect(r.sections).toBe(1);
    expect(r.entries.map((e) => e.key)).toEqual(GOOD.map(([k]) => k));
    expect(r.ownership).toBe('unproven');
    expect(offline.calls).toEqual([]);
  });

  it('reads split contractmetav0 sections as one, and ignores the env and spec sections', async () => {
    const lookalike = GOOD.flatMap(([k]) => entry(k, 'not meta'));
    const r = await validateSep46ContractMeta(
      wasm(
        custom('contractenvmetav0', lookalike),
        meta(GOOD.slice(0, 2)),
        custom('contractspecv0', lookalike),
        meta(GOOD.slice(2)),
      ),
      offline,
    );
    expect(r.diagnostics).toEqual([]);
    expect(r.sections).toBe(2);
    expect(r.entries.map((e) => [e.key, e.section])).toEqual([
      ['rsver', 0],
      ['rssdkver', 0],
      ['home_domain', 1],
      ['source_repo', 1],
    ]);
  });

  it('warns, without crashing, when there is no contractmetav0 section', async () => {
    const r = await validateSep46ContractMeta(
      wasm(custom('contractspecv0', [1, 2, 3, 4])),
      offline,
    );
    expect(r.diagnostics.map((d) => [d.rule, d.severity])).toEqual([
      ['sep46/missing-contractmeta', 'warning'],
    ]);
    expect(r.ok).toBe(true);
  });

  it('errors on a file that is not WASM', async () => {
    const r = await validateSep46ContractMeta(new TextEncoder().encode('not wasm'), offline);
    expect(rules(r)).toEqual(['sep46/invalid-wasm']);
    expect(r.ok).toBe(false);
  });

  it('errors on malformed XDR but still checks the entries it could read', async () => {
    const broken = custom(CONTRACT_META_SECTION, [
      ...GOOD.flatMap(([k, v]) => entry(k, v)),
      0,
      0,
      0,
      7,
    ]);
    const r = await validateSep46ContractMeta(wasm(broken), offline);
    expect(rules(r)).toEqual(['sep46/malformed-entry']);
    expect(r.diagnostics[0]?.message).toContain('unknown SCMetaKind 7');
    expect(r.entries).toHaveLength(4);
  });

  it('warns about each missing recommended key', async () => {
    const r = await validateSep46ContractMeta(wasm(meta([['rsver', '1.84.0']])), offline);
    expect(r.diagnostics.map((d) => d.suggestion)).toEqual([
      'Build with --meta home_domain=<domain>.',
      'Build with --meta source_repo=github:<user>/<repo>.',
    ]);
  });

  it('flags duplicates, as an error when they give a different origin', async () => {
    const r = await validateSep46ContractMeta(
      wasm(
        meta([
          ...GOOD,
          ['home_domain', 'other.example'],
          ['rsver', '1.85.0'],
          ['desc', 'a'],
          ['desc', 'a'],
        ]),
      ),
      offline,
    );
    const dupes = r.diagnostics.filter((d) => d.rule === 'sep46/duplicate-key');
    expect(dupes.map((d) => [d.path, d.severity])).toEqual([
      ['contractmetav0.rsver', 'warning'],
      ['contractmetav0.home_domain', 'error'],
      ['contractmetav0.desc', 'warning'],
    ]);
    expect(dupes[1]?.message).toContain('"example.com", "other.example"');
    expect(dupes[2]?.message).toBe('Key "desc" appears 2 times');
  });

  it('rejects a home_domain with a scheme, a bad source_repo and bad versions', async () => {
    const r = await validateSep46ContractMeta(
      wasm(
        meta([
          ['rsver', 'v1.84'],
          ['rssdkver', '22.0.7 (dirty)'],
          ['home_domain', 'https://example.com'],
          ['source_repo', 'ftp://example.com/repo'],
        ]),
      ),
      offline,
    );
    expect(r.diagnostics.map((d) => [d.rule, d.severity])).toEqual([
      ['sep46/invalid-home-domain', 'error'],
      ['sep46/invalid-source-repo', 'error'],
      ['sep46/invalid-version', 'warning'],
      ['sep46/invalid-version', 'warning'],
    ]);
  });

  it('errors when home_domain does not match the domain given', async () => {
    const r = await validateSep46ContractMeta(wasm(meta(GOOD)), offline, {
      domain: 'https://other.example/',
    });
    expect(rules(r)).toEqual(['sep46/home-domain-mismatch']);
    expect(r.ownership).toBe('contradicted');
  });

  it('matches the domain case-insensitively', async () => {
    const r = await validateSep46ContractMeta(wasm(meta(GOOD)), offline, { domain: 'EXAMPLE.com' });
    expect(r.diagnostics).toEqual([]);
    expect(r.ownership).toBe('unproven');
  });

  it('proves ownership when the claimed domain lists the contract', async () => {
    const server = tomlServer({
      'example.com': `[[CURRENCIES]]\ncode = "TKN"\ncontract = "${CONTRACT}"\n`,
    });
    const r = await validateSep46ContractMeta(wasm(meta(GOOD)), server, { contractId: CONTRACT });
    expect(r.diagnostics).toEqual([]);
    expect(r.ownership).toBe('proven');
    expect(server.calls).toEqual(['https://example.com/.well-known/stellar.toml']);
  });

  it('accepts the contract as the WEB_AUTH_CONTRACT_ID too', async () => {
    const server = tomlServer({ 'example.com': `WEB_AUTH_CONTRACT_ID = "${CONTRACT}"\n` });
    const r = await new Sep46ContractMetaValidator(server, {
      contractId: CONTRACT,
      domain: 'example.com',
    }).validate(wasm(meta(GOOD)));
    expect(r.ownership).toBe('proven');
  });

  it('errors when the domain does not list the contract', async () => {
    const server = tomlServer({ 'example.com': 'ACCOUNTS = []\n' });
    const r = await validateSep46ContractMeta(wasm(meta(GOOD)), server, { contractId: CONTRACT });
    expect(rules(r)).toEqual(['sep46/contract-not-listed']);
    expect(r.ownership).toBe('contradicted');
    expect(r.ok).toBe(false);
  });

  it('warns, and leaves ownership unproven, when stellar.toml cannot be read', async () => {
    const r = await validateSep46ContractMeta(wasm(meta(GOOD)), tomlServer({}), {
      contractId: CONTRACT,
    });
    expect(rules(r)).toEqual(['sep46/toml-unavailable']);
    expect(r.diagnostics[0]?.message).toContain('HTTP 404');
    expect(r.ownership).toBe('unproven');
  });

  it('cannot prove anything about a contract with no valid home_domain', async () => {
    const server = tomlServer({});
    const r = await validateSep46ContractMeta(
      wasm(meta([['source_repo', 'github:example/repo']])),
      server,
      { contractId: CONTRACT, domain: 'example.com' },
    );
    expect(r.ownership).toBe('unproven');
    expect(server.calls).toEqual([]);
  });

  it('honours rule overrides', async () => {
    const r = await validateSep46ContractMeta(wasm(custom('x', [])), offline, {
      rules: { 'sep46/missing-contractmeta': 'off' },
    });
    expect(r.diagnostics).toEqual([]);
  });
});

describe('renderSep46Report', () => {
  it('lists the entries, the ownership and each diagnostic', async () => {
    const r = await validateSep46ContractMeta(
      wasm(meta([['home_domain', 'example.com']])),
      offline,
      { domain: 'other.example' },
    );
    const text = renderSep46Report(r);
    expect(text).toContain('1 section(s), 1 entr(ies)');
    expect(text).toContain('home_domain = "example.com"');
    expect(text).toContain('ownership: contradicted');
    expect(text).toContain('[sep46/home-domain-mismatch]');
    expect(text.trimEnd().endsWith('FAILED')).toBe(true);
  });

  it('copes with a diagnostic without a suggestion', () => {
    const text = renderSep46Report({
      sections: 0,
      entries: [],
      ownership: 'unproven',
      ok: true,
      diagnostics: [{ rule: 'r', severity: 'warning', category: 'security', message: 'm' }],
    });
    expect(text.trimEnd().endsWith('OK')).toBe(true);
  });
});
