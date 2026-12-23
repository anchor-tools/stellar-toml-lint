import { describe, expect, it } from 'vitest';
import type { xdr } from '@stellar/stellar-base';
import {
  SEP50_EXTENSIONS,
  SEP50_RULES,
  Sep50NftAuditor,
  auditSep50Nft,
  renderSep50Report,
  sep50RuleIds,
  sep50Rules,
  type Sep50AuditResult,
  type Sep50MetadataReport,
} from '../../src/protocols/sep50NftAuditor.js';
import {
  eventEntry,
  fnEntry,
  moduleOf,
  sep50Entries,
  specWasm,
  tAddress,
  tBool,
  tString,
  tU32,
  tU64,
} from './specTestHelpers.js';

const COMPLIANT_WASM = specWasm(sep50Entries());

function codes(result: Sep50AuditResult): string[] {
  return result.diagnostics.map((diagnostic) => diagnostic.rule);
}

function removeFunction(entries: xdr.ScSpecEntry[], name: string): xdr.ScSpecEntry[] {
  return entries.filter(
    (entry) =>
      entry.switch().name !== 'scSpecEntryFunctionV0' ||
      entry.functionV0().name().toString() !== name,
  );
}

function replaceFunction(
  entries: xdr.ScSpecEntry[],
  name: string,
  replacement: xdr.ScSpecEntry,
): xdr.ScSpecEntry[] {
  return entries.map((entry) =>
    entry.switch().name === 'scSpecEntryFunctionV0' && entry.functionV0().name().toString() === name
      ? replacement
      : entry,
  );
}

function replaceEvent(
  entries: xdr.ScSpecEntry[],
  name: string,
  replacement: xdr.ScSpecEntry,
): xdr.ScSpecEntry[] {
  return entries.map((entry) =>
    entry.switch().name === 'scSpecEntryEventV0' && entry.eventV0().name().toString() === name
      ? replacement
      : entry,
  );
}

function jsonServer(body: unknown, status = 200): typeof fetch & { calls: string[] } {
  const calls: string[] = [];
  const impl = (async (input: string) => {
    calls.push(String(input));
    return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });
  }) as unknown as typeof fetch & { calls: string[] };
  impl.calls = calls;
  return impl;
}

const VALID_METADATA = {
  name: 'Example NFT',
  description: 'A test token',
  image: 'https://example.com/image.png',
  attributes: [
    { trait_type: 'Background', value: 'Blue' },
    { trait_type: 'Edition', value: 1 },
  ],
};

describe('Sep50NftAuditor spec checks', () => {
  it('accepts a compliant SEP-50 contract', async () => {
    const result = await new Sep50NftAuditor().auditSpec(COMPLIANT_WASM);
    expect(result.ok).toBe(true);
    expect(result.diagnostics).toEqual([]);
    expect(result.functions).toHaveLength(11);
    expect(result.functions.every((fn) => fn.present && fn.valid)).toBe(true);
    expect(result.extensions.every((extension) => !extension.present)).toBe(true);
  });

  it('reports invalid WASM and a missing spec section', async () => {
    const auditor = new Sep50NftAuditor();
    const invalid = await auditor.auditSpec(Buffer.from([1, 2, 3]));
    expect(invalid.ok).toBe(false);
    expect(codes(invalid)).toEqual([SEP50_RULES.invalidWasm]);
    const bare = await auditor.auditSpec(moduleOf());
    expect(bare.ok).toBe(false);
    expect(codes(bare)).toEqual([SEP50_RULES.specUnreadable]);
  });

  it('reports missing mandatory functions', async () => {
    const wasm = specWasm(removeFunction(sep50Entries(), 'approve_for_all'));
    const result = await new Sep50NftAuditor().auditSpec(wasm);
    expect(result.ok).toBe(false);
    expect(codes(result)).toEqual([SEP50_RULES.missingFunction]);
    expect(result.functions.find((fn) => fn.name === 'approve_for_all')).toEqual({
      name: 'approve_for_all',
      present: false,
      valid: false,
    });
  });

  it('reports non-standard token ID widths separately', async () => {
    const entries = replaceFunction(
      sep50Entries(),
      'owner_of',
      fnEntry('owner_of', [['token_id', tU64()]], [tAddress()]),
    );
    entries.splice(
      0,
      entries.length,
      ...replaceFunction(
        entries,
        'token_uri',
        fnEntry('token_uri', [['token_id', tU64()]], [tString()]),
      ),
    );
    const result = await new Sep50NftAuditor().auditSpec(specWasm(entries));
    expect(result.ok).toBe(false);
    expect(codes(result)).toEqual([SEP50_RULES.tokenIdWidth, SEP50_RULES.tokenIdWidth]);
    expect(result.diagnostics[0]?.message).toContain('u32 token IDs');
  });

  it('reports wrong argument counts, types and return types', async () => {
    const entries = replaceFunction(
      sep50Entries(),
      'transfer',
      fnEntry('transfer', [['from', tBool()]], [tU32()]),
    );
    const result = await new Sep50NftAuditor().auditSpec(specWasm(entries));
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain(SEP50_RULES.typeMismatch);
    expect(result.diagnostics.some((d) => d.message.includes('takes 1 argument'))).toBe(true);
    expect(result.diagnostics.some((d) => d.message.includes('returns u32'))).toBe(true);

    const wrongType = replaceFunction(
      sep50Entries(),
      'balance',
      fnEntry('balance', [['owner', tBool()]], [tU32()]),
    );
    const typeResult = await new Sep50NftAuditor().auditSpec(specWasm(wrongType));
    expect(codes(typeResult)).toEqual([SEP50_RULES.typeMismatch]);
  });

  it('validates standard event topic schemas', async () => {
    const auditor = new Sep50NftAuditor();
    const missing = await auditor.auditSpec(specWasm(sep50Entries({ includeEvents: false })));
    expect(missing.ok).toBe(false);
    expect(codes(missing).filter((code) => code === SEP50_RULES.missingEvent)).toHaveLength(4);

    const noTopics = replaceEvent(
      sep50Entries(),
      'transfer',
      eventEntry('transfer', [{ name: 'from', type: tAddress(), location: 'data' }]),
    );
    const noTopicsResult = await auditor.auditSpec(specWasm(noTopics));
    expect(codes(noTopicsResult)).toEqual([SEP50_RULES.eventSchema]);

    const dataParam = replaceEvent(
      sep50Entries(),
      'transfer',
      eventEntry(
        'transfer',
        [
          { name: 'from', type: tAddress(), location: 'data' },
          { name: 'to', type: tAddress(), location: 'topic' },
        ],
        { prefixTopics: ['transfer'] },
      ),
    );
    const dataResult = await auditor.auditSpec(specWasm(dataParam));
    expect(codes(dataResult)).toEqual([SEP50_RULES.eventSchema]);
    expect(dataResult.diagnostics[0]?.message).toContain('from in data');
  });

  it('audits optional extensions with warnings only', async () => {
    const enumerable = [
      ...sep50Entries(),
      fnEntry('total_supply', [], [tU32()]),
      fnEntry('token_by_index', [['index', tU32()]], [tU32()]),
      fnEntry('tokens_by_owner', [['owner', tAddress()]], [tU32()]),
    ];
    const complete = await new Sep50NftAuditor().auditSpec(specWasm(enumerable));
    expect(complete.ok).toBe(true);
    expect(complete.diagnostics).toEqual([]);
    expect(complete.extensions.find((item) => item.name === 'Enumerable')).toEqual({
      name: 'Enumerable',
      present: true,
      missing: [],
    });

    const incompleteEnumerable = await new Sep50NftAuditor().auditSpec(
      specWasm([...sep50Entries(), fnEntry('total_supply', [], [tU32()])]),
    );
    expect(incompleteEnumerable.ok).toBe(true);
    expect(codes(incompleteEnumerable)).toEqual([SEP50_RULES.extensionIncomplete]);
    expect(incompleteEnumerable.diagnostics[0]?.severity).toBe('warning');
    expect(
      incompleteEnumerable.extensions.find((item) => item.name === 'Enumerable')?.missing,
    ).toEqual(['token_by_index', 'token_by_owner']);

    const consecutiveComplete = [
      ...sep50Entries(),
      fnEntry('next_token_id', [], [tU32()]),
      fnEntry('mint_consecutive', [['to', tAddress()]], [tU32()]),
    ];
    const consecutive = await new Sep50NftAuditor().auditSpec(specWasm(consecutiveComplete));
    expect(consecutive.ok).toBe(true);
    expect(consecutive.extensions.find((item) => item.name === 'Consecutive')).toEqual({
      name: 'Consecutive',
      present: true,
      missing: [],
    });
    const consecutiveMissing = await new Sep50NftAuditor().auditSpec(
      specWasm([...sep50Entries(), fnEntry('mint_consecutive', [['to', tAddress()]], [tU32()])]),
    );
    expect(
      consecutiveMissing.extensions.find((item) => item.name === 'Consecutive')?.missing,
    ).toEqual(['next_token_id']);

    const burnableComplete = [
      ...sep50Entries(),
      fnEntry(
        'burn',
        [
          ['from', tAddress()],
          ['token_id', tU32()],
        ],
        [],
      ),
      fnEntry(
        'burn_from',
        [
          ['spender', tAddress()],
          ['from', tAddress()],
          ['token_id', tU32()],
        ],
        [],
      ),
    ];
    const burnable = await new Sep50NftAuditor().auditSpec(specWasm(burnableComplete));
    expect(burnable.ok).toBe(true);
    expect(burnable.diagnostics).toEqual([]);
    const burnOnly = await new Sep50NftAuditor().auditSpec(
      specWasm([
        ...sep50Entries(),
        fnEntry(
          'burn',
          [
            ['from', tAddress()],
            ['token_id', tU32()],
          ],
          [],
        ),
      ]),
    );
    expect(burnOnly.extensions.find((item) => item.name === 'Burnable')?.missing).toEqual([
      'burn_from',
    ]);
    expect(codes(burnOnly)).toEqual([SEP50_RULES.extensionIncomplete]);

    const royalties = await new Sep50NftAuditor().auditSpec(
      specWasm([...sep50Entries(), fnEntry('royalty_info', [['token_id', tU32()]], [tU32()])]),
    );
    expect(royalties.diagnostics).toEqual([]);
    expect(royalties.extensions.find((item) => item.name === 'Royalties')).toEqual({
      name: 'Royalties',
      present: true,
      missing: [],
    });
    const royaltiesAlt = await new Sep50NftAuditor().auditSpec(
      specWasm([...sep50Entries(), fnEntry('get_royalty', [['token_id', tU32()]], [tU32()])]),
    );
    expect(royaltiesAlt.diagnostics).toEqual([]);
    const royaltiesIncomplete = await new Sep50NftAuditor().auditSpec(
      specWasm([...sep50Entries(), fnEntry('set_default_royalty', [], [])]),
    );
    expect(
      royaltiesIncomplete.extensions.find((item) => item.name === 'Royalties')?.missing,
    ).toEqual(['royalty_info']);
    expect(codes(royaltiesIncomplete)).toEqual([SEP50_RULES.extensionIncomplete]);
    expect(SEP50_EXTENSIONS).toHaveLength(4);
  });

  it('honours rule overrides', async () => {
    const wasm = specWasm(removeFunction(sep50Entries(), 'approve_for_all'));
    const result = await new Sep50NftAuditor(fetch, {
      rules: { [SEP50_RULES.missingFunction]: 'off' },
    }).auditSpec(wasm);
    expect(result.ok).toBe(true);
    expect(result.diagnostics).toEqual([]);
  });
});

describe('Sep50NftAuditor metadata checks', () => {
  it('validates https metadata and reports reachable fields', async () => {
    const server = jsonServer(VALID_METADATA);
    const auditor = new Sep50NftAuditor(server);
    const report = await auditor.auditMetadata('https://metadata.example/token/1.json');
    expect(report.ok).toBe(true);
    expect(report.reachable).toBe(true);
    expect(report.resolvedUrl).toBe('https://metadata.example/token/1.json');
    expect(report.errors).toEqual([]);
    expect(report.fields).toEqual(VALID_METADATA);
    expect(server.calls).toEqual(['https://metadata.example/token/1.json']);

    const result = await auditor.audit(COMPLIANT_WASM, 'https://metadata.example/token/1.json');
    expect(result.ok).toBe(true);
    expect(result.metadata?.ok).toBe(true);
    expect(result.diagnostics).toEqual([]);

    const viaOptions = await new Sep50NftAuditor(jsonServer(VALID_METADATA), {
      metadataUrl: 'https://metadata.example/token/1.json',
    }).audit(COMPLIANT_WASM);
    expect(viaOptions.metadata?.ok).toBe(true);
  });

  it('resolves ipfs URIs through the configured gateway', async () => {
    const custom = jsonServer(VALID_METADATA);
    const report = await new Sep50NftAuditor(custom, {
      ipfsGateway: 'https://gateway.example/ipfs',
    }).auditMetadata('ipfs://QmHash/1.json');
    expect(report.resolvedUrl).toBe('https://gateway.example/ipfs/QmHash/1.json');
    expect(report.ok).toBe(true);

    const defaultGateway = jsonServer(VALID_METADATA);
    const second = await new Sep50NftAuditor(defaultGateway).auditMetadata('ipfs://ipfs/QmHash');
    expect(second.resolvedUrl).toBe('https://ipfs.io/ipfs/QmHash');
  });

  it.each([[''], ['not-a-url'], ['http://example.com/meta.json'], ['ipfs://']])(
    'rejects invalid metadata URI %j without fetching',
    async (url) => {
      const server = jsonServer(VALID_METADATA);
      const report = await new Sep50NftAuditor(server).auditMetadata(url);
      expect(report.ok).toBe(false);
      expect(report.reachable).toBe(false);
      expect(report.errors.map((error) => error.rule)).toEqual([SEP50_RULES.metadataUrlInvalid]);
      expect(server.calls).toEqual([]);
    },
  );

  it('reports unreachable metadata on network errors and HTTP failures', async () => {
    const offline = (async () => {
      throw new Error('boom');
    }) as unknown as typeof fetch;
    const failed = await new Sep50NftAuditor(offline).auditMetadata(
      'https://example.com/meta.json',
    );
    expect(failed.ok).toBe(false);
    expect(failed.reachable).toBe(false);
    expect(failed.errors[0]).toMatchObject({
      rule: SEP50_RULES.metadataUnreachable,
      severity: 'error',
    });
    expect(failed.errors[0]?.message).toContain('boom');

    const missing = await new Sep50NftAuditor(jsonServer('', 404)).auditMetadata(
      'https://example.com/meta.json',
    );
    expect(missing.reachable).toBe(false);
    expect(missing.errors[0]?.message).toContain('HTTP 404');
  });

  it('reports malformed metadata JSON and non-object payloads', async () => {
    const broken = await new Sep50NftAuditor(jsonServer('not json')).auditMetadata(
      'https://example.com/meta.json',
    );
    expect(broken.reachable).toBe(true);
    expect(broken.ok).toBe(false);
    expect(broken.errors[0]?.rule).toBe(SEP50_RULES.metadataInvalidJson);

    const array = await new Sep50NftAuditor(jsonServer([])).auditMetadata(
      'https://example.com/meta.json',
    );
    expect(array.ok).toBe(false);
    expect(array.errors[0]?.rule).toBe(SEP50_RULES.metadataInvalidJson);
    expect(array.errors[0]?.message).toContain('must be an object');
  });

  it('reports missing required fields', async () => {
    const report = await new Sep50NftAuditor(jsonServer({})).auditMetadata(
      'https://example.com/meta.json',
    );
    expect(report.ok).toBe(false);
    expect(report.errors).toHaveLength(4);
    expect(report.errors.every((error) => error.rule === SEP50_RULES.metadataMissingField)).toBe(
      true,
    );
    expect(report.errors.map((error) => error.field)).toEqual([
      'name',
      'description',
      'image',
      'attributes',
    ]);
  });

  it('reports invalid field types and image URI schemes', async () => {
    const invalid = await new Sep50NftAuditor(
      jsonServer({
        name: '',
        description: 5,
        image: 'ftp://example.com/image.png',
        attributes: ['bad'],
      }),
    ).auditMetadata('https://example.com/meta.json');
    expect(invalid.ok).toBe(false);
    expect(
      invalid.errors.filter((error) => error.rule === SEP50_RULES.metadataInvalidField),
    ).toHaveLength(4);
    expect(invalid.errors.find((error) => error.field === 'image')).toMatchObject({
      severity: 'warning',
    });

    const attributesType = await new Sep50NftAuditor(
      jsonServer({ ...VALID_METADATA, attributes: {} }),
    ).auditMetadata('https://example.com/meta.json');
    expect(attributesType.errors.some((error) => error.message.includes('must be an array'))).toBe(
      true,
    );
  });

  it('adds metadata failures to the audit diagnostics', async () => {
    const result = await auditSep50Nft(COMPLIANT_WASM, jsonServer('not json'), {
      metadataUrl: 'https://example.com/meta.json',
    });
    expect(result.ok).toBe(false);
    expect(codes(result)).toEqual([SEP50_RULES.metadataInvalidJson]);
    expect(result.metadata?.reachable).toBe(true);
  });

  it('keeps metadata as warnings when only the image scheme is non-standard', async () => {
    const report: Sep50MetadataReport = await new Sep50NftAuditor(
      jsonServer({ ...VALID_METADATA, image: 'ftp://example.com/image.png' }),
    ).auditMetadata('https://example.com/meta.json');
    expect(report.ok).toBe(true);
    expect(report.errors).toHaveLength(1);
    expect(report.errors[0]?.severity).toBe('warning');
  });
});

describe('Sep50NftAuditor reports and rules', () => {
  it('renders compliant and failing reports', async () => {
    const compliant = await new Sep50NftAuditor(jsonServer(VALID_METADATA)).audit(
      COMPLIANT_WASM,
      'https://metadata.example/token/1.json',
    );
    const text = renderSep50Report(compliant);
    expect(text).toContain('SEP-50 NFT conformance check');
    expect(text).toContain('core functions: 11/11 conforming');
    expect(text).toContain('metadata: https://metadata.example/token/1.json (reachable)');
    expect(text).toContain('OK');

    const failing = await new Sep50NftAuditor().auditSpec(
      specWasm(removeFunction(sep50Entries(), 'owner_of')),
    );
    const failingText = renderSep50Report(failing);
    expect(failingText).toContain('missing: owner_of');
    expect(failingText).toContain('FAILED');
  });

  it('includes extension summaries in reports', async () => {
    const withExtension = await new Sep50NftAuditor().auditSpec(
      specWasm([...sep50Entries(), fnEntry('total_supply', [], [tU32()])]),
    );
    const text = renderSep50Report(withExtension);
    expect(text).toContain('extension Enumerable: missing token_by_index, token_by_owner');

    const complete = await new Sep50NftAuditor().auditSpec(
      specWasm([
        ...sep50Entries(),
        fnEntry('total_supply', [], [tU32()]),
        fnEntry('token_by_index', [['index', tU32()]], [tU32()]),
        fnEntry('token_by_owner', [['owner', tAddress()]], [tU32()]),
      ]),
    );
    expect(renderSep50Report(complete)).toContain('extension Enumerable: complete');
  });

  it('keeps rule definitions inert', () => {
    for (const rule of sep50Rules) expect(rule.run({} as never)).toBeUndefined();
    expect(sep50RuleIds).toContain(SEP50_RULES.tokenIdWidth);
  });
});
