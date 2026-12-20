import { describe, expect, it } from 'vitest';
import { PassThrough } from 'node:stream';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Keypair, xdr } from '@stellar/stellar-base';
import {
  ScValDosError,
  ScValDosGuard,
  assertSafeScValXdr,
  createScValGuard,
  isSafeScValXdr,
  scanResultDiagnostics,
  scanScValXdr,
} from '../src/soroban/scValDosGuard.js';
import {
  ORACLE_FALLBACK_RULE,
  ORACLE_OUTLIER_RULE,
  ORACLE_QUORUM_RULE,
  ORACLE_STALE_FEED_RULE,
  auditOracleMedianizer,
  deviationBps,
  normalizePrice,
} from '../src/soroban/oracleMedianizerVerifier.js';
import {
  RESTORE_BATCH_LIMIT_RULE,
  RestoreFootprintPlanner,
  inspectLedgerKey,
  planRestore,
} from '../src/soroban/restoreFootprintPlanner.js';
import { StellarTomlMcpServer, inspectStrkey } from '../src/mcp/server.js';

const CONTRACT = 'CACTZSQPCQSSZ5YG3PI3N7WO6JEERKEUHTPILKB4MBANF2K4D2UHKDDU';

function i32(value: number): Buffer {
  const buf = Buffer.alloc(4);
  buf.writeInt32BE(value);
  return buf;
}

function lengthPrefixed(data: Buffer): Buffer {
  const pad = (4 - (data.length % 4)) % 4;
  return Buffer.concat([i32(data.length), data, Buffer.alloc(pad)]);
}

function u32Val(value: number): Buffer {
  return Buffer.concat([i32(3), i32(value)]);
}

function vecVal(items: Buffer[]): Buffer {
  return Buffer.concat([i32(16), i32(items.length), ...items]);
}

function mapVal(pairs: [Buffer, Buffer][]): Buffer {
  return Buffer.concat([
    i32(17),
    i32(pairs.length),
    ...pairs.flatMap(([key, value]) => [key, value]),
  ]);
}

function b64(bytes: Buffer): string {
  return bytes.toString('base64');
}

// ---------------------------------------------------------------------------
// ScVal DoS guard
// ---------------------------------------------------------------------------

describe('ScVal DoS guard', () => {
  it('accepts a safe scalar and vector', () => {
    const safe = scanScValXdr(b64(u32Val(42)));
    expect(safe.safe).toBe(true);
    expect(safe.nodeCount).toBe(1);
    expect(scanScValXdr(b64(vecVal([u32Val(1), u32Val(2)]))).nodeCount).toBe(3);
  });

  it('handles a 500-level nested ScvVec bomb iteratively without RangeError', () => {
    let nested = u32Val(1);
    for (let i = 0; i < 500; i++) nested = vecVal([nested]);
    const result = scanScValXdr(b64(nested));
    expect(result.safe).toBe(false);
    expect(result.findings.some((f) => f.kind === 'depth-exceeded')).toBe(true);
    expect(result.maxDepthSeen).toBeLessThanOrEqual(33);
  });

  it('enforces node and byte ceilings', () => {
    const many = vecVal(Array.from({ length: 20 }, () => u32Val(1)));
    const nodes = scanScValXdr(b64(many), { maxNodes: 5 });
    expect(nodes.safe).toBe(false);
    expect(nodes.findings.some((f) => f.kind === 'nodes-exceeded')).toBe(true);

    const bytes = scanScValXdr(b64(many), { maxBytes: 10 });
    expect(bytes.findings.some((f) => f.kind === 'bytes-exceeded')).toBe(true);
  });

  it('checks canonical map key ordering and duplicate keys', () => {
    const ascending = mapVal([
      [u32Val(1), u32Val(10)],
      [u32Val(2), u32Val(20)],
    ]);
    expect(scanScValXdr(b64(ascending)).safe).toBe(true);

    const descending = mapVal([
      [u32Val(2), u32Val(20)],
      [u32Val(1), u32Val(10)],
    ]);
    expect(scanScValXdr(b64(descending)).findings[0]?.kind).toBe('map-key-order');

    const duplicate = mapVal([
      [u32Val(1), u32Val(10)],
      [u32Val(1), u32Val(20)],
    ]);
    expect(scanScValXdr(b64(duplicate)).findings[0]?.kind).toBe('map-duplicate-key');
  });

  it('detects non-canonical bool, invalid UTF-8, oversized symbols and truncation', () => {
    const badBool = Buffer.concat([i32(0), i32(2)]);
    expect(scanScValXdr(b64(badBool)).findings[0]?.kind).toBe('non-canonical-bool');

    const badString = Buffer.concat([i32(14), lengthPrefixed(Buffer.from([0xff, 0xfe]))]);
    expect(scanScValXdr(b64(badString)).findings[0]?.kind).toBe('invalid-utf8');

    const longSymbol = Buffer.concat([i32(15), lengthPrefixed(Buffer.alloc(40, 0x61))]);
    expect(scanScValXdr(b64(longSymbol)).findings[0]?.kind).toBe('symbol-too-long');

    expect(scanScValXdr(b64(Buffer.from([0, 0]))).findings[0]?.kind).toBe('truncated');
    expect(scanScValXdr(b64(u32Val(1))).safe).toBe(true);
  });

  it('exposes helper, middleware, error, and diagnostics exports', () => {
    const guard = new ScValDosGuard({ maxDepth: 2 });
    expect(guard.scan(b64(u32Val(1))).safe).toBe(true);
    expect(() => guard.assertSafe(b64(vecVal([vecVal([vecVal([u32Val(1)])])])))).toThrow(
      ScValDosError,
    );
    expect(isSafeScValXdr(b64(u32Val(1)))).toBe(true);
    const factory = createScValGuard({ maxDepth: 1 });
    expect(factory(b64(vecVal([vecVal([u32Val(1)])]))).safe).toBe(false);
    expect(assertSafeScValXdr(b64(u32Val(1))).safe).toBe(true);
    const diagnostics = scanResultDiagnostics(scanScValXdr(b64(Buffer.from([1]))));
    expect(diagnostics[0]?.rule).toContain('scval');
  });
});

// ---------------------------------------------------------------------------
// Oracle medianizer
// ---------------------------------------------------------------------------

describe('oracle medianizer verifier', () => {
  const now = 1_000_000;
  const feed = (price: string, decimals = 1, age = 0, source = 'feed') => ({
    source,
    price,
    decimals,
    timestamp: now - age,
  });

  it('normalizes prices to 14 decimals exactly', () => {
    expect(normalizePrice(1, 7)).toBe(10n ** 7n);
    expect(normalizePrice('1234500', 14)).toBe(1234500n);
    expect(normalizePrice('123450000000000000000', 20)).toBe(123450000000000n);
    expect(deviationBps(105n, 100n)).toBe(500n);
    expect(deviationBps(100n, 0n)).toBe(10000n);
  });

  it('computes an odd and even median of a healthy quorum', () => {
    const odd = auditOracleMedianizer({
      now,
      minQuorum: 3,
      feeds: [
        feed('10000000', 7, 0, 'a'),
        feed('10100000', 7, 0, 'b'),
        feed('10200000', 7, 0, 'c'),
      ],
    });
    expect(odd.quorumMet).toBe(true);
    expect(odd.median).toBe(10100000n * 10n ** 7n);
    expect(odd.safe).toBe(true);

    const even = auditOracleMedianizer({
      now,
      minQuorum: 2,
      feeds: [feed('100', 0, 0, 'a'), feed('200', 0, 0, 'b')],
    });
    expect(even.median).toBe(15_000_000_000_000_000n);
  });

  it('filters stale feeds and reports quorum failure plus fallback', () => {
    const result = auditOracleMedianizer({
      now,
      minQuorum: 3,
      feeds: [feed('100', 0, 0, 'a'), feed('100', 0, 0, 'b'), feed('100', 0, 1000, 'stale')],
      fallbackFeeds: [feed('100', 0, 0, 'fallback-a')],
    });
    const rules = result.diagnostics.map((d) => d.rule);
    expect(rules).toContain(ORACLE_STALE_FEED_RULE);
    expect(rules).toContain(ORACLE_QUORUM_RULE);
    expect(result.fallbackActivated).toBe(true);
    expect(result.fallbackQuorumMet).toBe(false);
    expect(rules).toContain(ORACLE_FALLBACK_RULE);
  });

  it('flags flash-crash outliers above the circuit breaker threshold', () => {
    const result = auditOracleMedianizer({
      now,
      minQuorum: 3,
      maxDeviationBps: 500,
      feeds: [feed('100', 0, 0, 'a'), feed('101', 0, 0, 'b'), feed('200', 0, 0, 'flash')],
    });
    expect(result.diagnostics.map((d) => d.rule)).toContain(ORACLE_OUTLIER_RULE);
    expect(result.feeds.find((f) => f.source === 'flash')?.outlier).toBe(true);
  });

  it('uses weighted median when weights are provided', () => {
    const result = auditOracleMedianizer({
      now,
      minQuorum: 2,
      feeds: [{ ...feed('100', 0, 0, 'heavy'), weight: 10 }, feed('200', 0, 0, 'light')],
    });
    expect(result.median).toBe(100n * 10n ** 14n);
  });
});

// ---------------------------------------------------------------------------
// RestoreFootprint planner
// ---------------------------------------------------------------------------

function codeKey(hashByte: number): string {
  return xdr.LedgerKey.contractCode(
    new xdr.LedgerKeyContractCode({
      hash: Buffer.alloc(32, hashByte),
    }),
  ).toXDR('base64');
}

function instanceKey(): string {
  return xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: xdr.ScAddress.scAddressTypeContract(Buffer.alloc(32, 3) as unknown as xdr.Hash),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent(),
    }),
  ).toXDR('base64');
}

function dataKey(value: number): string {
  return xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: xdr.ScAddress.scAddressTypeContract(Buffer.alloc(32, 3) as unknown as xdr.Hash),
      key: xdr.ScVal.scvU32(value),
      durability: xdr.ContractDataDurability.persistent(),
    }),
  ).toXDR('base64');
}

describe('restore footprint planner', () => {
  it('inspects ledger key kinds', () => {
    expect(inspectLedgerKey(codeKey(1))).toBe('contract-code');
    expect(inspectLedgerKey(instanceKey())).toBe('contract-instance');
    expect(inspectLedgerKey(dataKey(1))).toBe('contract-data');
    expect(inspectLedgerKey('not-xdr')).toBe('other');
  });

  it('plans a single-key restore with exact fee estimation', () => {
    const plan = planRestore([{ keyXdr: dataKey(1), byteSize: 100 }], {
      writeLedgerEntryFeeStroops: 1000,
      rentPerByteStroops: 2,
      baseFeeStroops: 100,
    });
    expect(plan.batches).toHaveLength(1);
    expect(plan.batches[0]?.entryCount).toBe(1);
    expect(plan.batches[0]?.writeBytes).toBe(100);
    expect(plan.batches[0]?.feeStroops).toBe(100n + 1000n + 200n);
    expect(plan.totalFeeStroops).toBe(1300n);
    expect(plan.withinLimits).toBe(true);
  });

  it('splits a large 200-key restore within footprint and byte limits', () => {
    const keys = Array.from({ length: 200 }, (_, index) => ({
      keyXdr: dataKey(index),
      byteSize: 100,
    }));
    const plan = planRestore(keys, { maxEntriesPerBatch: 50, maxWriteBytesPerBatch: 5000 });
    expect(plan.batches).toHaveLength(4);
    expect(plan.batches.every((batch) => batch.entryCount <= 50)).toBe(true);
    expect(plan.batches.every((batch) => batch.writeBytes <= 5000)).toBe(true);
    expect(plan.batches.every((batch) => batch.withinLimits)).toBe(true);

    const byteSplit = planRestore(keys, { maxEntriesPerBatch: 1000, maxWriteBytesPerBatch: 250 });
    expect(byteSplit.batches.every((batch) => batch.writeBytes <= 250)).toBe(true);
  });

  it('orders WASM code and instance before dependent persistent keys', () => {
    const plan = planRestore([
      { keyXdr: dataKey(1), byteSize: 10, kind: 'contract-data' },
      { keyXdr: instanceKey(), byteSize: 10, kind: 'contract-instance' },
      { keyXdr: codeKey(1), byteSize: 10, kind: 'contract-code' },
    ]);
    expect(plan.batches[0]?.entries.map((entry) => entry.kind)).toEqual([
      'contract-code',
      'contract-instance',
      'contract-data',
    ]);
  });

  it('reports a limit violation when an entry exceeds the byte ceiling alone', () => {
    const plan = planRestore([{ keyXdr: dataKey(1), byteSize: 1000 }], {
      maxWriteBytesPerBatch: 100,
    });
    expect(plan.withinLimits).toBe(false);
    expect(plan.diagnostics.map((d) => d.rule)).toContain(RESTORE_BATCH_LIMIT_RULE);
  });

  it('renders a Markdown restoration plan', () => {
    const planner = new RestoreFootprintPlanner();
    const plan = planner.plan([{ keyXdr: codeKey(2), byteSize: 50 }]);
    const markdown = planner.toMarkdown(plan);
    expect(markdown).toContain('# RestoreFootprint restoration plan');
    expect(markdown).toContain('## Batch 1');
    expect(markdown).toContain('contract-code');
  });
});

// ---------------------------------------------------------------------------
// MCP server
// ---------------------------------------------------------------------------

describe('StellarTomlMcpServer', () => {
  const server = new StellarTomlMcpServer({ rootDir: '/tmp/does-not-matter' });

  it('handles initialize, tools/list and resources/list', async () => {
    await expect(server.handleRequest('initialize')).resolves.toMatchObject({
      protocolVersion: '2024-11-05',
      serverInfo: { name: 'stellar-toml-lint' },
    });
    const tools = (await server.handleRequest('tools/list')) as {
      tools: { name: string }[];
    };
    expect(tools.tools.map((tool) => tool.name)).toEqual([
      'lint_stellar_toml',
      'explain_rule',
      'autofix_toml',
      'diff_stellar_toml',
      'inspect_strkey',
    ]);
    const resources = (await server.handleRequest('resources/list')) as {
      resources: { uri: string }[];
    };
    expect(resources.resources.map((r) => r.uri)).toContain('stellar-toml-lint://rules');
    expect(resources.resources.map((r) => r.uri)).toContain(
      'stellar-toml-lint://presets/anchor-sep24',
    );
    expect(resources.resources.map((r) => r.uri)).toContain(
      'stellar-toml-lint://schema/stellar-toml',
    );
  });

  it('serves rule, preset and schema resources', async () => {
    const rules = (await server.handleRequest('resources/read', {
      uri: 'stellar-toml-lint://rules',
    })) as { contents: { text: string }[] };
    expect(rules.contents[0]?.text).toContain('general/');
    const preset = (await server.handleRequest('resources/read', {
      uri: 'stellar-toml-lint://presets/issuer',
    })) as { contents: { text: string }[] };
    expect(preset.contents[0]?.text).toContain('issuer');
    const schema = (await server.handleRequest('resources/read', {
      uri: 'stellar-toml-lint://schema/stellar-toml',
    })) as { contents: { text: string }[] };
    expect(schema.contents[0]?.text).toContain('"type"');
    await expect(
      server.handleRequest('resources/read', { uri: 'stellar-toml-lint://nope' }),
    ).rejects.toThrow();
  });

  it('lints, explains rules, autofixes and diffs through tools/call', async () => {
    const lintResult = (await server.handleRequest('tools/call', {
      name: 'lint_stellar_toml',
      arguments: { source: 'VERSION = "1.0.0"\n' },
    })) as { content: { text: string }[]; isError?: boolean };
    expect(lintResult.isError).toBeUndefined();
    expect(lintResult.content[0]?.text).toContain('diagnostics');

    const explain = (await server.handleRequest('tools/call', {
      name: 'explain_rule',
      arguments: { rule: 'general/network-passphrase' },
    })) as { content: { text: string }[] };
    expect(explain.content[0]?.text).toContain('network-passphrase');

    const missing = (await server.handleRequest('tools/call', {
      name: 'explain_rule',
      arguments: { rule: 'no/such-rule' },
    })) as { isError?: boolean };
    expect(missing.isError).toBe(true);

    const fixed = (await server.handleRequest('tools/call', {
      name: 'autofix_toml',
      arguments: { source: 'VERSION = "1.0.0"\n' },
    })) as { content: { text: string }[] };
    expect(fixed.content[0]?.text).toContain('changed');

    const diff = (await server.handleRequest('tools/call', {
      name: 'diff_stellar_toml',
      arguments: { before: 'VERSION = "1.0.0"\n', after: 'VERSION = "2.0.0"\n' },
    })) as { content: { text: string }[] };
    expect(diff.content[0]?.text).toContain('2.0.0');
  });

  it('inspects strkeys', async () => {
    const publicKey = Keypair.random().publicKey();
    const valid = (await server.handleRequest('tools/call', {
      name: 'inspect_strkey',
      arguments: { value: publicKey },
    })) as { content: { text: string }[] };
    expect(valid.content[0]?.text).toContain('ed25519-public-key');

    const contractResult = inspectStrkey(CONTRACT);
    expect(contractResult.valid).toBe(true);
    expect(contractResult.type).toBe('contract');
    expect(inspectStrkey('not-a-key').valid).toBe(false);
    expect(inspectStrkey('not-a-key').type).toBeNull();
  });

  it('blocks path traversal and rejects malformed JSON-RPC frames', async () => {
    const traversal = (await server.handleRequest('tools/call', {
      name: 'lint_stellar_toml',
      arguments: { path: '../etc/passwd' },
    })) as { isError?: boolean; content: { text: string }[] };
    expect(traversal.isError).toBe(true);
    expect(traversal.content[0]?.text).toContain('sandbox');

    expect(await server.handleLine('not-json')).toContain('-32700');
    expect(
      await server.handleLine(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'nope' })),
    ).toContain('-32601');
    expect(
      await server.handleLine(
        JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'nope' } }),
      ),
    ).toContain('-32601');
  });

  it('reads a sandboxed file and writes only JSON-RPC to the output stream', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'toml-mcp-'));
    try {
      await writeFile(join(dir, 'stellar.toml'), 'VERSION = "1.0.0"\n', 'utf8');
      const input = new PassThrough();
      const output = new PassThrough();
      const streamed = new StellarTomlMcpServer({ input, output, rootDir: dir });
      const chunks: string[] = [];
      output.on('data', (chunk: Buffer) => chunks.push(chunk.toString('utf8')));
      streamed.start();
      input.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'lint_stellar_toml', arguments: { path: 'stellar.toml' } },
        }) + '\n',
      );
      await new Promise((resolve) => setTimeout(resolve, 50));
      const text = chunks.join('');
      expect(text.trimEnd().split('\n')).toHaveLength(1);
      const parsed = JSON.parse(text) as { jsonrpc: string; id: number; result: unknown };
      expect(parsed.jsonrpc).toBe('2.0');
      expect(parsed.id).toBe(1);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
