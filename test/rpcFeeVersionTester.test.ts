import { describe, expect, it } from 'vitest';
import { Keypair } from '@stellar/stellar-base';
import {
  FEE_PERCENTILES,
  RpcFeeVersionMatrixTester,
  analyzeTomlRequirements,
  renderFeeVersionJson,
  renderFeeVersionMarkdown,
} from '../src/horizon/rpcFeeVersionTester.js';
import type {
  RpcFeeVersionMatrixReport,
  RpcProviderSource,
} from '../src/horizon/rpcFeeVersionTester.js';

function feeDistribution(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const all: Record<string, unknown> = {
    min: '100',
    mode: '200',
    max: '1000',
    ledgerCount: 5,
  };
  for (let i = 0; i < FEE_PERCENTILES.length; i++) {
    all[FEE_PERCENTILES[i]!] = String(100 + i * 50);
  }
  return { ...all, ...overrides };
}

function feeStats(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    sorobanInclusionFee: feeDistribution(),
    inclusionFee: feeDistribution(),
    latestLedger: 123,
    ...overrides,
  };
}

function versionInfo(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: '22.0.0',
    commit_hash: 'abcdef1234567890',
    captive_core_version: '22.0.0',
    protocol_version: 22,
    ...overrides,
  };
}

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function rpcFetch(
  handler: (url: string, method: string, init?: RequestInit) => Response | Promise<Response>,
): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    let method = 'unknown';
    try {
      const parsed = JSON.parse(String(init?.body ?? '{}')) as { method?: string };
      method = parsed.method ?? 'unknown';
    } catch {
      // Leave method unknown for malformed-body tests.
    }
    return handler(url, method, init);
  }) as typeof fetch;
}

function okFetch(url: string, method: string): Response {
  if (method === 'getFeeStats') return jsonResponse({ jsonrpc: '2.0', id: 1, result: feeStats() });
  return jsonResponse({ jsonrpc: '2.0', id: 1, result: versionInfo({ protocol_version: 23 }) });
}

describe('analyzeTomlRequirements', () => {
  it('derives protocol requirements from contract currencies and web auth contract IDs', () => {
    const contract = Keypair.random().publicKey();
    const toml = `SIGNING_KEY="${contract}"\nWEB_AUTH_CONTRACT_ID="CACTZSQPCQSSZ5YG3PI3N7WO6JEERKEUHTPILKB4MBANF2K4D2UHKDDU"\n[[CURRENCIES]]\ncode="USDX"\ncontract="CACTZSQPCQSSZ5YG3PI3N7WO6JEERKEUHTPILKB4MBANF2K4D2UHKDDU"\n[[CURRENCIES]]\ncode="XLM"\n`;
    const result = analyzeTomlRequirements(toml);
    expect(result.requiredProtocolVersion).toBe(22);
    expect(result.features).toEqual(['CURRENCIES[0].contract', 'WEB_AUTH_CONTRACT_ID']);
  });

  it('returns no requirements for non-Soroban or invalid TOML', () => {
    expect(analyzeTomlRequirements('not = [valid')).toEqual({
      requiredProtocolVersion: 0,
      features: [],
    });
    expect(analyzeTomlRequirements('VERSION="2.7.0"')).toEqual({
      requiredProtocolVersion: 0,
      features: [],
    });
    expect(analyzeTomlRequirements('[[CURRENCIES]]\ncode="USD"\ncontract=""\n')).toEqual({
      requiredProtocolVersion: 0,
      features: [],
    });
  });
});

describe('RpcFeeVersionMatrixTester', () => {
  it('validates compliant RPC v22 and v23 providers over JSON-RPC', async () => {
    const tester = new RpcFeeVersionMatrixTester({
      fetchImpl: rpcFetch((url, method) => {
        if (url.includes('v23')) {
          if (method === 'getFeeStats') {
            return jsonResponse({ result: feeStats() });
          }
          return jsonResponse({
            result: versionInfo({
              version: '23.0.0',
              captive_core_version: '23.0.0',
              protocol_version: 23,
            }),
          });
        }
        return okFetch(url, method);
      }),
      headers: { 'x-test': '1' },
    });

    const report = await tester.run(['https://rpc-v22.example', 'https://rpc-v23.example'], {
      stellarToml:
        '[[CURRENCIES]]\ncontract="CACTZSQPCQSSZ5YG3PI3N7WO6JEERKEUHTPILKB4MBANF2K4D2UHKDDU"\n',
    });
    expect(report.ok).toBe(true);
    expect(report.requiredProtocolVersion).toBe(20);
    expect(report.requiredFeatures).toEqual(['CURRENCIES[0].contract']);
    expect(report.providers).toHaveLength(2);
    expect(report.providers[0]?.name).toBe('rpc-v22.example');
    expect(report.providers[1]?.versionInfo?.protocolVersion).toBe(23);
    expect(report.providers[0]?.feeStats?.sorobanInclusionFee.p50).toBe('300');
  });

  it('accepts fixture providers and explicit minimum protocol versions', async () => {
    const tester = new RpcFeeVersionMatrixTester({
      fetchImpl: rpcFetch(() => {
        throw new Error('fixture should not fetch');
      }),
    });
    const report = await tester.run(
      [
        {
          name: 'fixture-a',
          feeStats: feeStats({ ledgerCount: '10' }),
          versionInfo: {
            version: '23.1.0-beta.1+build.5',
            commit_hash: 'abcdef1234567890',
            captive_core_version: '23.0.0',
            protocolVersion: 23,
          },
        },
        {
          feeStats: feeStats({
            sorobanInclusionFee: feeDistribution({ ledgerCount: undefined }),
          }),
          versionInfo: {
            version: versionInfo().version,
            commitHash: 'abcdef1234567890',
            captiveCoreVersion: '23.0.0',
            protocolVersion: '23',
          },
        },
      ],
      { minProtocolVersion: 22 },
    );
    expect(report.ok).toBe(true);
    expect(report.requiredProtocolVersion).toBe(22);
    expect(report.providers[0]?.deprecationNotes.length).toBe(1);
    expect(report.providers[1]?.deprecationNotes.length).toBe(3);
    expect(report.providers[1]?.versionInfo?.fieldStyle).toBe('camelCase');
  });

  it('accepts mixed snake_case and camelCase version fields and reports disagreements', async () => {
    const tester = new RpcFeeVersionMatrixTester();
    const provider: RpcProviderSource = {
      name: 'mixed',
      feeStats: feeStats(),
      versionInfo: {
        ...versionInfo(),
        commitHash: 'deadbeefdeadbeef',
        captiveCoreVersion: '22.0.0',
        protocolVersion: 22,
      },
    };
    const report = await tester.testProvider(provider);
    expect(report.ok).toBe(false);
    expect(report.versionInfo?.fieldStyle).toBe('mixed');
    expect(report.issues.some((issue) => issue.kind === 'variant-mismatch')).toBe(true);
  });

  it('reports invalid fee formats, non-monotonic percentiles, and bad ledger counts', async () => {
    const tester = new RpcFeeVersionMatrixTester();
    const badFees = feeStats({
      ledgerCount: -1,
      sorobanInclusionFee: feeDistribution({
        min: '-1',
        p10: '01',
        p20: 20,
        p30: '50',
        p40: '40',
        mode: '2000',
        ledgerCount: 100_001,
      }),
      inclusionFee: feeDistribution({ min: '100', mode: '5000', max: '1000' }),
    });
    const report = await tester.testProvider({
      name: 'bad-fees',
      feeStats: badFees,
      versionInfo: versionInfo(),
    });
    const kinds = report.issues.map((issue) => issue.kind);
    expect(report.ok).toBe(false);
    expect(kinds).toContain('invalid-fee-format');
    expect(kinds).toContain('non-monotonic');
    expect(kinds).toContain('invalid-ledger-count');
    expect(report.feeStats).toBeUndefined();
  });

  it('reports missing fee fields and non-object fee fixtures', async () => {
    const tester = new RpcFeeVersionMatrixTester();
    const missing = await tester.testProvider({
      name: 'missing-fee',
      feeStats: { sorobanInclusionFee: {}, inclusionFee: feeDistribution() },
      versionInfo: versionInfo(),
    });
    expect(missing.issues.some((issue) => issue.kind === 'missing-field')).toBe(true);

    const notObject = await tester.testProvider({
      name: 'bad-fee',
      feeStats: [],
      versionInfo: versionInfo(),
    });
    expect(notObject.issues[0]?.kind).toBe('invalid-response');

    const noDistribution = await tester.testProvider({
      name: 'no-dist',
      feeStats: { inclusionFee: feeDistribution() },
      versionInfo: versionInfo(),
    });
    expect(noDistribution.issues[0]?.kind).toBe('missing-field');
  });

  it('validates version schema and protocol requirements', async () => {
    const tester = new RpcFeeVersionMatrixTester();
    const report = await tester.testProvider(
      {
        name: 'old-rpc',
        feeStats: feeStats({
          sorobanInclusionFee: feeDistribution({ ledgerCount: undefined }),
        }),
        versionInfo: {
          version: 'v22',
          commit_hash: 'xyz',
          captive_core_version: 'bad',
          protocol_version: -1,
        },
      },
      22,
    );
    const kinds = report.issues.map((issue) => issue.kind);
    expect(kinds).toContain('invalid-semver');
    expect(kinds).toContain('invalid-commit-hash');
    expect(kinds).toContain('invalid-protocol-version');

    const old = await tester.testProvider(
      {
        name: 'old-protocol',
        feeStats: feeStats(),
        versionInfo: versionInfo({ protocol_version: 19 }),
      },
      22,
    );
    expect(old.issues.some((issue) => issue.kind === 'protocol-too-old')).toBe(true);
    expect(old.ok).toBe(false);

    const missing = await tester.testProvider({
      name: 'missing-version',
      feeStats: feeStats(),
      versionInfo: {},
    });
    expect(missing.issues.filter((issue) => issue.kind === 'missing-field')).toHaveLength(4);

    const notObject = await tester.testProvider({
      name: 'bad-version',
      feeStats: feeStats(),
      versionInfo: 'nope',
    });
    expect(notObject.issues.some((issue) => issue.kind === 'invalid-response')).toBe(true);
  });

  it('handles network, HTTP, invalid JSON, and JSON-RPC error responses', async () => {
    const tester = new RpcFeeVersionMatrixTester({
      fetchImpl: rpcFetch((url, method) => {
        if (url.includes('network')) throw 'connection refused';
        if (url.includes('invalid-json')) return new Response('not json', { status: 200 });
        if (url.includes('http-error')) return jsonResponse({ result: {} }, 500);
        if (url.includes('array')) return jsonResponse([]);
        if (url.includes('rpc-error-primitive')) return jsonResponse({ error: 'boom' });
        if (url.includes('rpc-error')) {
          return jsonResponse({ error: { code: -32601, message: 'Method not found' } });
        }
        if (url.includes('no-result')) return jsonResponse({ jsonrpc: '2.0', id: 1 });
        if (url.includes('empty-error')) return jsonResponse({ error: {} });
        if (method === 'getFeeStats') return jsonResponse({ result: feeStats() });
        return jsonResponse({ result: versionInfo() });
      }),
    });

    const urls = [
      'https://network.example',
      'https://invalid-json.example',
      'https://http-error.example',
      'https://array.example',
      'https://rpc-error.example',
      'https://rpc-error-primitive.example',
      'https://no-result.example',
      'https://empty-error.example',
      'not a url',
    ];
    const report = await tester.run(urls);
    expect(report.ok).toBe(false);
    const kinds = report.providers.flatMap((provider) =>
      provider.issues.map((issue) => issue.kind),
    );
    expect(kinds).toContain('network-error');
    expect(kinds).toContain('invalid-response');
    expect(kinds).toContain('rpc-error');
    expect(kinds).toContain('network-error');
  });

  it('reports providers with neither URL nor fixtures, and empty provider lists', async () => {
    const tester = new RpcFeeVersionMatrixTester();
    const report = await tester.run([{ name: 'empty-provider' }]);
    expect(report.ok).toBe(false);
    expect(report.providers[0]?.issues).toHaveLength(2);

    const empty = await tester.run([]);
    expect(empty.ok).toBe(false);
    expect(empty.providers).toEqual([]);
  });

  it('renders Markdown and JSON reports with issue details', async () => {
    const tester = new RpcFeeVersionMatrixTester();
    const providerA = await tester.testProvider({
      name: 'provider|pipe\nline',
      feeStats: feeStats({
        inclusionFee: feeDistribution({ ledgerCount: undefined }),
      }),
      versionInfo: {
        version: '23.0.0',
        commit_hash: 'abcdef1234567890',
        captive_core_version: '23.0.0',
        protocolVersion: 23,
      },
    });
    const providerB = await tester.testProvider({
      name: 'broken',
      feeStats: undefined,
      versionInfo: versionInfo(),
    });
    const report: RpcFeeVersionMatrixReport = {
      ok: false,
      requiredProtocolVersion: 20,
      requiredFeatures: ['CURRENCIES[0].contract'],
      providers: [
        providerA,
        providerB,
        {
          name: 'no-field',
          ok: false,
          deprecationNotes: [],
          issues: [
            {
              kind: 'network-error',
              provider: 'no-field',
              message: 'provider timed out',
            },
          ],
        },
      ],
    };
    const markdown = renderFeeVersionMarkdown(report);
    expect(markdown).toContain('# Soroban RPC fee and version compatibility matrix');
    expect(markdown).toContain('sorobanInclusionFee');
    expect(markdown).toContain('provider\\|pipe');
    expect(markdown).toContain('camelCase');
    expect(markdown).toContain('Issues and notes');
    expect(markdown).toContain('missing-field');
    expect(markdown).toContain('—');

    const json = renderFeeVersionJson(report);
    expect(JSON.parse(json).ok).toBe(false);
    expect(json.endsWith('\n')).toBe(true);
  });

  it('renders "None." when a report has no issues or notes', () => {
    const markdown = renderFeeVersionMarkdown({
      ok: true,
      requiredProtocolVersion: 0,
      requiredFeatures: [],
      providers: [
        {
          name: 'clean',
          ok: true,
          deprecationNotes: [],
          issues: [],
        },
      ],
    });
    expect(markdown).toContain('- None.');
    expect(markdown).toContain('none');
  });
});
