import { afterEach, describe, expect, it } from 'vitest';
import {
  JSON_RPC_INVALID_PARAMS,
  JSON_RPC_INVALID_REQUEST,
  JSON_RPC_METHOD_NOT_FOUND,
  JSON_RPC_PARSE_ERROR,
  JsonRpcLintServer,
} from '../src/rpc/jsonRpcServer.js';

describe('JsonRpcLintServer', () => {
  const servers: JsonRpcLintServer[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const srv = servers.pop()!;
      await srv.stop();
    }
  });

  async function startServer(
    options: ConstructorParameters<typeof JsonRpcLintServer>[0] = {},
  ): Promise<{ url: string; server: JsonRpcLintServer }> {
    const server = new JsonRpcLintServer({ port: 0, ...options });
    servers.push(server);
    const bound = await server.start();
    return { url: `http://${bound.host}:${bound.port}`, server };
  }

  it('handles single RPC calls for lint, fix, diff, parse, listRules, and health', async () => {
    const { url, server } = await startServer();
    // Calling start() again returns existing bound address
    const secondStart = await server.start();
    expect(secondStart.port).toBeGreaterThan(0);

    const toml = 'NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"\n';

    const lintRes = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'toml.lint',
        params: { content: toml },
      }),
    });
    expect(lintRes.status).toBe(200);
    const lintBody = (await lintRes.json()) as { result: { diagnostics: unknown[] }; id: number };
    expect(lintBody.id).toBe(1);
    expect(Array.isArray(lintBody.result.diagnostics)).toBe(true);

    const fixRes = await fetch(url, {
      method: 'POST',
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'toml.fix',
        params: { content: toml },
      }),
    });
    const fixBody = (await fixRes.json()) as { result: { fixed: string; changed: boolean } };
    expect(typeof fixBody.result.fixed).toBe('string');

    const diffRes = await fetch(url, {
      method: 'POST',
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'toml.diff',
        params: { before: 'a = 1\n', after: 'a = 2\n' },
      }),
    });
    const diffBody = (await diffRes.json()) as { result: { unified: string; lines: unknown[] } };
    expect(diffBody.result.unified).toContain('-a = 1');
    expect(diffBody.result.unified).toContain('+a = 2');

    const parseRes = await fetch(url, {
      method: 'POST',
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'toml.parse',
        params: { content: 'VERSION = "2.0.0"' },
      }),
    });
    const parseBody = (await parseRes.json()) as { result: { parsed: { VERSION: string } } };
    expect(parseBody.result.parsed.VERSION).toBe('2.0.0');

    const rulesRes = await fetch(url, {
      method: 'POST',
      body: JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'toml.listRules' }),
    });
    const rulesBody = (await rulesRes.json()) as { result: { count: number; rules: unknown[] } };
    expect(rulesBody.result.count).toBeGreaterThan(0);

    const healthRes = await fetch(url, {
      method: 'POST',
      body: JSON.stringify({ jsonrpc: '2.0', id: 'h1', method: 'server.health' }),
    });
    const healthBody = (await healthRes.json()) as {
      result: { status: string; methods: string[] };
    };
    expect(healthBody.result.status).toBe('ok');
    expect(healthBody.result.methods).toContain('toml.lint');
  });

  it('handles parallel batch requests and notifications', async () => {
    const { url } = await startServer();

    const batchRes = await fetch(url, {
      method: 'POST',
      body: JSON.stringify([
        { jsonrpc: '2.0', id: 1, method: 'server.health' },
        { jsonrpc: '2.0', method: 'server.health' }, // notification
        { jsonrpc: '2.0', id: 2, method: 'unknown.method' },
      ]),
    });
    expect(batchRes.status).toBe(200);
    const batchBody = (await batchRes.json()) as {
      id: number;
      result?: unknown;
      error?: { code: number };
    }[];
    expect(batchBody).toHaveLength(2);
    expect(batchBody[0]!.id).toBe(1);
    expect(batchBody[1]!.error?.code).toBe(JSON_RPC_METHOD_NOT_FOUND);

    // Single notification -> 204
    const notifRes = await fetch(url, {
      method: 'POST',
      body: JSON.stringify({ jsonrpc: '2.0', method: 'server.health' }),
    });
    expect(notifRes.status).toBe(204);

    // All-notification batch -> 204
    const notifBatchRes = await fetch(url, {
      method: 'POST',
      body: JSON.stringify([
        { jsonrpc: '2.0', method: 'server.health' },
        { jsonrpc: '2.0', method: 'unknown.method' },
      ]),
    });
    expect(notifBatchRes.status).toBe(204);
  });

  it('returns standard JSON-RPC 2.0 error codes for malformed JSON, invalid requests, and invalid params', async () => {
    const { url } = await startServer({ maxBatchSize: 2 });

    // Parse error -32700
    const parseErrRes = await fetch(url, { method: 'POST', body: '{bad json' });
    const parseErr = (await parseErrRes.json()) as { error: { code: number } };
    expect(parseErr.error.code).toBe(JSON_RPC_PARSE_ERROR);

    // Empty batch -> -32600
    const emptyBatchRes = await fetch(url, { method: 'POST', body: '[]' });
    const emptyBatch = (await emptyBatchRes.json()) as { error: { code: number } };
    expect(emptyBatch.error.code).toBe(JSON_RPC_INVALID_REQUEST);

    // Batch exceeds maxBatchSize -> -32600
    const bigBatchRes = await fetch(url, {
      method: 'POST',
      body: JSON.stringify([
        { jsonrpc: '2.0', id: 1, method: 'server.health' },
        { jsonrpc: '2.0', id: 2, method: 'server.health' },
        { jsonrpc: '2.0', id: 3, method: 'server.health' },
      ]),
    });
    const bigBatch = (await bigBatchRes.json()) as { error: { code: number } };
    expect(bigBatch.error.code).toBe(JSON_RPC_INVALID_REQUEST);

    // Non-object payload -> -32600
    const primRes = await fetch(url, { method: 'POST', body: '42' });
    expect(((await primRes.json()) as { error: { code: number } }).error.code).toBe(
      JSON_RPC_INVALID_REQUEST,
    );

    // Missing jsonrpc 2.0 -> -32600
    const badVerRes = await fetch(url, {
      method: 'POST',
      body: JSON.stringify({ jsonrpc: '1.0', id: 1, method: 'server.health' }),
    });
    expect(((await badVerRes.json()) as { error: { code: number } }).error.code).toBe(
      JSON_RPC_INVALID_REQUEST,
    );

    // Invalid params -> -32602
    for (const method of ['toml.lint', 'toml.fix', 'toml.diff', 'toml.parse']) {
      const r = await fetch(url, {
        method: 'POST',
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: {} }),
      });
      expect(((await r.json()) as { error: { code: number } }).error.code).toBe(
        JSON_RPC_INVALID_PARAMS,
      );
    }

    // Invalid TOML syntax in toml.parse -> -32602
    const badTomlRes = await fetch(url, {
      method: 'POST',
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'toml.parse',
        params: { content: 'invalid = [unclosed' },
      }),
    });
    expect(((await badTomlRes.json()) as { error: { code: number } }).error.code).toBe(
      JSON_RPC_INVALID_PARAMS,
    );
  });

  it('enforces HTTP 405, bearer token auth (401), and payload size cap (413)', async () => {
    const { url } = await startServer({
      bearerToken: 'secret-token-123',
      maxBodyBytes: 128,
    });

    // Non-POST -> 405
    const getRes = await fetch(url, { method: 'GET' });
    expect(getRes.status).toBe(405);

    // Missing/wrong auth -> 401
    const unauthRes = await fetch(url, {
      method: 'POST',
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'server.health' }),
    });
    expect(unauthRes.status).toBe(401);

    const wrongTokenRes = await fetch(url, {
      method: 'POST',
      headers: { Authorization: 'Bearer wrong' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'server.health' }),
    });
    expect(wrongTokenRes.status).toBe(401);

    // Valid auth -> 200
    const okRes = await fetch(url, {
      method: 'POST',
      headers: { Authorization: 'Bearer secret-token-123' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'server.health' }),
    });
    expect(okRes.status).toBe(200);

    // Oversized body -> 413
    const largeRes = await fetch(url, {
      method: 'POST',
      headers: { Authorization: 'Bearer secret-token-123' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'toml.lint',
        params: { content: 'A'.repeat(500) },
      }),
    });
    expect(largeRes.status).toBe(413);
  });
});
