import * as http from 'node:http';
import * as crypto from 'node:crypto';
import { parse } from 'smol-toml';
import { lint } from '../lint.js';
import { applyFixes } from '../fix.js';
import { diffLines, formatUnifiedDiff } from '../line-diff.js';
import { allRules } from '../rules/index.js';
import type { LintOptions } from '../types.js';

export const JSON_RPC_PARSE_ERROR = -32700;
export const JSON_RPC_INVALID_REQUEST = -32600;
export const JSON_RPC_METHOD_NOT_FOUND = -32601;
export const JSON_RPC_INVALID_PARAMS = -32602;
export const JSON_RPC_INTERNAL_ERROR = -32603;

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  method: string;
  params?: Record<string, unknown> | unknown[];
  id?: string | number | null;
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  result?: unknown;
  error?: JsonRpcErrorObject;
  id: string | number | null;
}

export interface JsonRpcServerOptions {
  host?: string;
  port?: number;
  maxBodyBytes?: number;
  maxBatchSize?: number;
  bearerToken?: string;
}

export const RPC_METHODS = [
  'toml.lint',
  'toml.fix',
  'toml.diff',
  'toml.parse',
  'toml.listRules',
  'server.health',
] as const;

function makeError(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown,
): JsonRpcResponse {
  return {
    jsonrpc: '2.0',
    error: data !== undefined ? { code, message, data } : { code, message },
    id,
  };
}

function makeResult(id: string | number | null, result: unknown): JsonRpcResponse {
  return {
    jsonrpc: '2.0',
    result,
    id,
  };
}

function constantTimeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export class JsonRpcLintServer {
  private readonly host: string;
  private readonly port: number;
  private readonly maxBodyBytes: number;
  private readonly maxBatchSize: number;
  private readonly bearerToken?: string;
  private readonly startedAt: number;
  private server: http.Server | null = null;

  constructor(options: JsonRpcServerOptions = {}) {
    this.host = options.host ?? '127.0.0.1';
    this.port = options.port ?? 0;
    this.maxBodyBytes = options.maxBodyBytes ?? 1024 * 1024;
    this.maxBatchSize = options.maxBatchSize ?? 50;
    this.bearerToken = options.bearerToken;
    this.startedAt = Date.now();
  }

  public async start(): Promise<{ host: string; port: number }> {
    if (this.server) {
      const addr = this.server.address();
      if (addr && typeof addr === 'object') {
        return { host: addr.address, port: addr.port };
      }
    }

    this.server = http.createServer((req, res) => {
      void this.handleHttpRequest(req, res);
    });

    await new Promise<void>((resolve, reject) => {
      this.server!.once('error', reject);
      this.server!.listen(this.port, this.host, () => {
        this.server!.removeListener('error', reject);
        resolve();
      });
    });

    const addr = this.server.address();
    if (!addr || typeof addr === 'string') {
      return { host: this.host, port: this.port };
    }
    return { host: addr.address, port: addr.port };
  }

  public async stop(): Promise<void> {
    if (!this.server) return;
    const srv = this.server;
    this.server = null;
    await new Promise<void>((resolve, reject) => {
      srv.close((err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  private checkAuth(req: http.IncomingMessage): boolean {
    if (!this.bearerToken) return true;
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) return false;
    const token = header.slice('Bearer '.length);
    return constantTimeEquals(token, this.bearerToken);
  }

  private readBody(req: http.IncomingMessage): Promise<{ body: string; tooLarge: boolean }> {
    return new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      let total = 0;
      let tooLarge = false;

      req.on('data', (chunk: Buffer) => {
        total += chunk.length;
        if (total > this.maxBodyBytes) {
          tooLarge = true;
          req.destroy();
          resolve({ body: '', tooLarge: true });
          return;
        }
        chunks.push(chunk);
      });

      req.on('end', () => {
        if (!tooLarge) {
          resolve({ body: Buffer.concat(chunks).toString('utf8'), tooLarge: false });
        }
      });

      req.on('error', (err) => {
        if (!tooLarge) reject(err);
      });
    });
  }

  private async handleHttpRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    if (req.method !== 'POST') {
      res.writeHead(405, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Method Not Allowed. Use POST.' }));
      return;
    }

    if (!this.checkAuth(req)) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }

    const contentLength = req.headers['content-length'];
    if (contentLength && Number(contentLength) > this.maxBodyBytes) {
      res.writeHead(413, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Payload Too Large' }));
      return;
    }

    const { body, tooLarge } = await this.readBody(req);
    if (tooLarge) {
      res.writeHead(413, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Payload Too Large' }));
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(makeError(null, JSON_RPC_PARSE_ERROR, 'Parse error')));
      return;
    }

    if (Array.isArray(parsed)) {
      if (parsed.length === 0) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(makeError(null, JSON_RPC_INVALID_REQUEST, 'Invalid Request')));
        return;
      }
      if (parsed.length > this.maxBatchSize) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify(
            makeError(
              null,
              JSON_RPC_INVALID_REQUEST,
              `Batch size ${parsed.length} exceeds maximum of ${this.maxBatchSize}`,
            ),
          ),
        );
        return;
      }

      const responses = (await Promise.all(parsed.map((item) => this.dispatchSingle(item)))).filter(
        (r): r is JsonRpcResponse => r !== null,
      );

      if (responses.length === 0) {
        res.writeHead(204);
        res.end();
        return;
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(responses));
      return;
    }

    const response = await this.dispatchSingle(parsed);
    if (response === null) {
      res.writeHead(204);
      res.end();
      return;
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(response));
  }

  public async dispatchSingle(payload: unknown): Promise<JsonRpcResponse | null> {
    if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
      return makeError(null, JSON_RPC_INVALID_REQUEST, 'Invalid Request');
    }

    const req = payload as Record<string, unknown>;
    const hasId = Object.prototype.hasOwnProperty.call(req, 'id');
    const rawId = req.id;
    const id: string | number | null =
      typeof rawId === 'string' || typeof rawId === 'number' || rawId === null ? rawId : null;

    if (req.jsonrpc !== '2.0' || typeof req.method !== 'string' || req.method.length === 0) {
      return makeError(id, JSON_RPC_INVALID_REQUEST, 'Invalid Request');
    }

    const params =
      req.params !== undefined && typeof req.params === 'object' && req.params !== null
        ? (req.params as Record<string, unknown>)
        : {};

    try {
      const result = this.executeMethod(req.method, params);
      if (!hasId) return null;
      return makeResult(id, result);
    } catch (err) {
      if (!hasId) return null;
      if (err instanceof RpcMethodError) {
        return makeError(id, err.code, err.message, err.data);
      }
      const message = err instanceof Error ? err.message : 'Internal error';
      return makeError(id, JSON_RPC_INTERNAL_ERROR, message);
    }
  }

  private executeMethod(method: string, params: Record<string, unknown>): unknown {
    switch (method) {
      case 'toml.lint': {
        if (typeof params.content !== 'string') {
          throw new RpcMethodError(JSON_RPC_INVALID_PARAMS, 'Missing string parameter "content"');
        }
        const options =
          typeof params.options === 'object' && params.options !== null
            ? (params.options as LintOptions)
            : {};
        return lint(params.content, options);
      }

      case 'toml.fix': {
        if (typeof params.content !== 'string') {
          throw new RpcMethodError(JSON_RPC_INVALID_PARAMS, 'Missing string parameter "content"');
        }
        const lintResult = lint(params.content);
        const fixed = applyFixes(params.content, lintResult.diagnostics);
        return {
          fixed,
          changed: fixed !== params.content,
          diagnosticsCount: lintResult.diagnostics.length,
        };
      }

      case 'toml.diff': {
        if (typeof params.before !== 'string' || typeof params.after !== 'string') {
          throw new RpcMethodError(
            JSON_RPC_INVALID_PARAMS,
            'Missing string parameters "before" and "after"',
          );
        }
        const lines = diffLines(params.before, params.after);
        const unified = formatUnifiedDiff('stellar.toml', params.before, params.after);
        return { lines, unified };
      }

      case 'toml.parse': {
        if (typeof params.content !== 'string') {
          throw new RpcMethodError(JSON_RPC_INVALID_PARAMS, 'Missing string parameter "content"');
        }
        try {
          return { parsed: parse(params.content) };
        } catch (err) {
          throw new RpcMethodError(
            JSON_RPC_INVALID_PARAMS,
            `TOML parse failed: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }

      case 'toml.listRules': {
        return {
          count: allRules.length,
          rules: allRules.map((r) => ({
            id: r.id,
            description: r.description,
          })),
        };
      }

      case 'server.health': {
        return {
          status: 'ok',
          uptimeMs: Date.now() - this.startedAt,
          methods: [...RPC_METHODS],
        };
      }

      default:
        throw new RpcMethodError(JSON_RPC_METHOD_NOT_FOUND, `Method not found: ${method}`);
    }
  }
}

class RpcMethodError extends Error {
  public readonly code: number;
  public readonly data?: unknown;

  constructor(code: number, message: string, data?: unknown) {
    super(message);
    this.code = code;
    this.data = data;
  }
}
