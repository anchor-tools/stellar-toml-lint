/**
 * Model Context Protocol (MCP) server for stellar-toml-lint.
 *
 * Speaks JSON-RPC 2.0 over stdio with newline-delimited messages and exposes
 * typed tools (`lint_stellar_toml`, `explain_rule`, `autofix_toml`,
 * `diff_stellar_toml`, `inspect_strkey`) plus read-only resources for the
 * rule catalog, presets, and the stellar.toml JSON Schema.
 *
 * No third-party MCP SDK is required. Stdout carries only JSON-RPC frames;
 * any diagnostics go to stderr.
 */
import { readFile } from 'node:fs/promises';
import { resolve, relative, isAbsolute } from 'node:path';
import type { Readable, Writable } from 'node:stream';
import { StrKey } from '@stellar/stellar-base';
import { lint } from '../lint.js';
import { allRules } from '../rules/index.js';
import { PRESETS, PRESET_NAMES, resolvePreset } from '../presets.js';
import { applyFixes } from '../fix.js';
import { diffLines, formatUnifiedDiff } from '../line-diff.js';
import { getTomlJsonSchema } from '../schema.js';
import type { Diagnostic, RuleOverrides } from '../types.js';

export const MCP_PROTOCOL_VERSION = '2024-11-05';
export const MCP_SERVER_NAME = 'stellar-toml-lint';

export class JsonRpcError extends Error {
  readonly code: number;
  readonly data?: unknown;

  constructor(code: number, message: string, data?: unknown) {
    super(message);
    this.name = 'JsonRpcError';
    this.code = code;
    this.data = data;
  }
}

export interface McpServerOptions {
  /** Directory tools may read files from (default: process.cwd()). */
  rootDir?: string;
  input?: Readable;
  output?: Writable;
  /** Optional stderr-like sink for logs; stdout is never used for logs. */
  log?: (message: string) => void;
  version?: string;
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

function toolResult(payload: unknown, isError = false): Record<string, unknown> {
  return {
    content: [
      {
        type: 'text',
        text: typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2),
      },
    ],
    ...(isError ? { isError: true } : {}),
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function requireString(args: Record<string, unknown>, key: string): string {
  const value = args[key];
  if (typeof value !== 'string' || value.length === 0) {
    throw new JsonRpcError(-32602, `Argument "${key}" must be a non-empty string.`);
  }
  return value;
}

function optionalString(args: Record<string, unknown>, key: string): string | undefined {
  const value = args[key];
  if (value === undefined) return undefined;
  if (typeof value !== 'string') {
    throw new JsonRpcError(-32602, `Argument "${key}" must be a string.`);
  }
  return value;
}

function rulesOverrides(args: Record<string, unknown>): RuleOverrides | undefined {
  const value = args.rules;
  if (value === undefined) return undefined;
  if (!isRecord(value)) {
    throw new JsonRpcError(-32602, 'Argument "rules" must be an object of rule overrides.');
  }
  const overrides: RuleOverrides = {};
  for (const [key, severity] of Object.entries(value)) {
    if (
      severity !== 'off' &&
      severity !== 'error' &&
      severity !== 'warning' &&
      severity !== 'info'
    ) {
      throw new JsonRpcError(-32602, `Invalid severity override for "${key}".`);
    }
    overrides[key] = severity;
  }
  return overrides;
}

export class StellarTomlMcpServer {
  private readonly rootDir: string;
  private readonly input: Readable;
  private readonly output: Writable;
  private readonly log?: (message: string) => void;
  private readonly version: string;
  private buffer = '';

  constructor(options: McpServerOptions = {}) {
    this.rootDir = resolve(options.rootDir ?? process.cwd());
    this.input = options.input ?? process.stdin;
    this.output = options.output ?? process.stdout;
    this.log = options.log;
    this.version = options.version ?? '0.1.0';
  }

  /** Resolves a tool-supplied file path inside the sandbox root. */
  private resolveSandboxPath(input: string): string {
    if (input.includes('\u0000')) {
      throw new JsonRpcError(-32602, 'Path contains a null byte.');
    }
    if (isAbsolute(input)) {
      const candidate = resolve(input);
      const rel = relative(this.rootDir, candidate);
      if (rel.startsWith('..') || isAbsolute(rel)) {
        throw new JsonRpcError(-32602, 'Path escapes the sandbox root directory.');
      }
      return candidate;
    }
    const candidate = resolve(this.rootDir, input);
    const rel = relative(this.rootDir, candidate);
    if (rel.startsWith('..') || isAbsolute(rel)) {
      throw new JsonRpcError(-32602, 'Path escapes the sandbox root directory.');
    }
    return candidate;
  }

  private async readSource(args: Record<string, unknown>): Promise<string> {
    const source = optionalString(args, 'source');
    if (source !== undefined) return source;
    const path = requireString(args, 'path');
    const safe = this.resolveSandboxPath(path);
    return readFile(safe, 'utf8');
  }

  private lintOptions(args: Record<string, unknown>): {
    rules?: RuleOverrides;
    strict?: boolean;
  } {
    const options: { rules?: RuleOverrides; strict?: boolean } = {};
    const preset = optionalString(args, 'preset');
    if (preset !== undefined) {
      const resolved = resolvePreset(preset);
      options.rules = { ...resolved.rules };
    }
    const overrides = rulesOverrides(args);
    if (overrides !== undefined) {
      options.rules = { ...(options.rules ?? {}), ...overrides };
    }
    if (args.strict === true) options.strict = true;
    else if (args.strict !== undefined && args.strict !== false) {
      throw new JsonRpcError(-32602, 'Argument "strict" must be a boolean.');
    }
    return options;
  }

  tools(): McpToolDefinition[] {
    return [
      {
        name: 'lint_stellar_toml',
        description: 'Lint a stellar.toml source string or sandboxed file path against SEP-1.',
        inputSchema: {
          type: 'object',
          properties: {
            source: { type: 'string', description: 'Raw stellar.toml content.' },
            path: { type: 'string', description: 'Sandboxed path to a stellar.toml file.' },
            preset: { type: 'string', enum: [...PRESET_NAMES] },
            rules: { type: 'object', description: 'Per-rule severity overrides.' },
            strict: { type: 'boolean' },
          },
          additionalProperties: false,
        },
      },
      {
        name: 'explain_rule',
        description: 'Explain one SEP-1 lint rule by id.',
        inputSchema: {
          type: 'object',
          properties: {
            rule: { type: 'string', description: 'Rule id, e.g. general/network-passphrase.' },
          },
          required: ['rule'],
          additionalProperties: false,
        },
      },
      {
        name: 'autofix_toml',
        description: 'Apply mechanically safe fixes to a stellar.toml source string.',
        inputSchema: {
          type: 'object',
          properties: {
            source: { type: 'string' },
            path: { type: 'string' },
            preset: { type: 'string', enum: [...PRESET_NAMES] },
          },
          additionalProperties: false,
        },
      },
      {
        name: 'diff_stellar_toml',
        description: 'Return a unified diff between two stellar.toml source strings.',
        inputSchema: {
          type: 'object',
          properties: {
            before: { type: 'string' },
            after: { type: 'string' },
          },
          required: ['before', 'after'],
          additionalProperties: false,
        },
      },
      {
        name: 'inspect_strkey',
        description: 'Validate and decode a Stellar strkey (G, S, M, C).',
        inputSchema: {
          type: 'object',
          properties: { value: { type: 'string' } },
          required: ['value'],
          additionalProperties: false,
        },
      },
    ];
  }

  resources(): { uri: string; name: string; description: string; mimeType: string }[] {
    return [
      {
        uri: 'stellar-toml-lint://rules',
        name: 'SEP-1 rule catalog',
        description: 'Every built-in rule id with its category, severity, and description.',
        mimeType: 'application/json',
      },
      ...PRESET_NAMES.map((name) => ({
        uri: `stellar-toml-lint://presets/${name}`,
        name: `Preset ${name}`,
        description: PRESETS[name].summary,
        mimeType: 'application/json',
      })),
      {
        uri: 'stellar-toml-lint://schema/stellar-toml',
        name: 'stellar.toml JSON Schema',
        description: 'JSON Schema for the parsed stellar.toml document.',
        mimeType: 'application/json',
      },
    ];
  }

  private async callTool(
    name: string,
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    switch (name) {
      case 'lint_stellar_toml': {
        const source = await this.readSource(args);
        const result = lint(source, this.lintOptions(args));
        return toolResult({
          ok: result.ok,
          counts: result.counts,
          diagnostics: result.diagnostics,
        });
      }
      case 'explain_rule': {
        const ruleId = requireString(args, 'rule');
        const rule = allRules.find((item) => item.id === ruleId);
        if (rule === undefined) {
          return toolResult(`Unknown rule "${ruleId}".`, true);
        }
        return toolResult({
          id: rule.id,
          category: rule.category,
          severity: rule.severity,
          description: rule.description,
        });
      }
      case 'autofix_toml': {
        const source = await this.readSource(args);
        const result = lint(source, this.lintOptions(args));
        const fixed = applyFixes(source, result.diagnostics as Diagnostic[]);
        return toolResult({ changed: fixed !== source, source: fixed });
      }
      case 'diff_stellar_toml': {
        const before = requireString(args, 'before');
        const after = requireString(args, 'after');
        const diff = diffLines(before, after);
        return toolResult({
          changed: diff.some((line) => line.op !== 'context'),
          diff: formatUnifiedDiff('stellar.toml', before, after),
        });
      }
      case 'inspect_strkey': {
        const value = requireString(args, 'value');
        return toolResult(inspectStrkey(value));
      }
      default:
        throw new JsonRpcError(-32601, `Unknown tool "${name}".`);
    }
  }

  /** Handles one parsed JSON-RPC message and returns the response object. */
  async handleRequest(method: string, params: Record<string, unknown> = {}): Promise<unknown> {
    switch (method) {
      case 'initialize':
        return {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: { tools: {}, resources: {} },
          serverInfo: { name: MCP_SERVER_NAME, version: this.version },
        };
      case 'notifications/initialized':
      case 'initialized':
        return undefined;
      case 'ping':
        return {};
      case 'tools/list':
        return { tools: this.tools() };
      case 'tools/call': {
        const name = requireString(params, 'name');
        const rawArgs = params.arguments ?? {};
        if (!isRecord(rawArgs)) {
          throw new JsonRpcError(-32602, 'Argument "arguments" must be an object.');
        }
        try {
          return await this.callTool(name, rawArgs);
        } catch (error) {
          if (error instanceof JsonRpcError) {
            if (error.code === -32601) throw error;
            return toolResult(error.message, true);
          }
          return toolResult(error instanceof Error ? error.message : String(error), true);
        }
      }
      case 'resources/list':
        return { resources: this.resources() };
      case 'resources/read': {
        const uri = requireString(params, 'uri');
        const text = this.readResource(uri);
        return {
          contents: [{ uri, mimeType: 'application/json', text }],
        };
      }
      default:
        throw new JsonRpcError(-32601, `Method not found: ${method}`);
    }
  }

  private readResource(uri: string): string {
    if (uri === 'stellar-toml-lint://rules') {
      return JSON.stringify(
        allRules.map((rule) => ({
          id: rule.id,
          category: rule.category,
          severity: rule.severity,
          description: rule.description,
        })),
        null,
        2,
      );
    }
    if (uri === 'stellar-toml-lint://schema/stellar-toml') {
      return JSON.stringify(getTomlJsonSchema(), null, 2);
    }
    const prefix = 'stellar-toml-lint://presets/';
    if (uri.startsWith(prefix)) {
      const name = uri.slice(prefix.length);
      const preset = PRESETS[name as keyof typeof PRESETS];
      if (preset === undefined) {
        throw new JsonRpcError(-32602, `Unknown preset resource "${name}".`);
      }
      return JSON.stringify(preset, null, 2);
    }
    throw new JsonRpcError(-32602, `Unknown resource "${uri}".`);
  }

  /** Processes one raw JSON-RPC line and returns the serialized response. */
  async handleLine(raw: string): Promise<string | undefined> {
    let message: unknown;
    try {
      message = JSON.parse(raw);
    } catch {
      return JSON.stringify({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error' },
      });
    }
    if (!isRecord(message)) {
      return JSON.stringify({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid Request' },
      });
    }
    const request = message as JsonRpcRequest;
    const id = request.id ?? null;
    const isNotification = request.id === undefined;
    if (typeof request.method !== 'string') {
      return JSON.stringify({
        jsonrpc: '2.0',
        id,
        error: { code: -32600, message: 'Invalid Request' },
      });
    }
    try {
      const params = isRecord(request.params) ? request.params : {};
      const result = await this.handleRequest(request.method, params);
      if (isNotification) return undefined;
      if (result === undefined) return undefined;
      return JSON.stringify({ jsonrpc: '2.0', id, result });
    } catch (error) {
      if (isNotification) return undefined;
      const code = error instanceof JsonRpcError ? error.code : -32603;
      const messageText = error instanceof Error ? error.message : 'Internal error';
      return JSON.stringify({
        jsonrpc: '2.0',
        id,
        error: {
          code,
          message: messageText,
          ...(error instanceof JsonRpcError && error.data !== undefined
            ? { data: error.data }
            : {}),
        },
      });
    }
  }

  /** Attaches the server to its input stream. */
  start(): void {
    this.input.setEncoding?.('utf8');
    this.input.on('data', (chunk: string | Buffer) => {
      this.buffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      let newline = this.buffer.indexOf('\n');
      while (newline >= 0) {
        const line = this.buffer.slice(0, newline).trim();
        this.buffer = this.buffer.slice(newline + 1);
        if (line.length > 0) void this.processLine(line);
        newline = this.buffer.indexOf('\n');
      }
    });
  }

  private async processLine(line: string): Promise<void> {
    const response = await this.handleLine(line);
    if (response !== undefined) this.output.write(response + '\n');
  }

  /** Logs to the configured sink (never stdout). */
  private warn(message: string): void {
    if (this.log !== undefined) this.log(message);
  }
}

export interface StrkeyInspection {
  valid: boolean;
  value: string;
  type: string | null;
  payloadHex?: string;
  error?: string;
}

/** Validates and decodes a Stellar strkey. */
export function inspectStrkey(value: string): StrkeyInspection {
  const has = (method: string): boolean =>
    typeof (StrKey as unknown as Record<string, unknown>)[method] === 'function';
  try {
    if (has('isValidEd25519PublicKey') && StrKey.isValidEd25519PublicKey(value)) {
      return {
        valid: true,
        value,
        type: 'ed25519-public-key',
        payloadHex: Buffer.from(StrKey.decodeEd25519PublicKey(value)).toString('hex'),
      };
    }
    if (has('isValidEd25519SecretSeed') && StrKey.isValidEd25519SecretSeed(value)) {
      return { valid: true, value, type: 'ed25519-secret-seed' };
    }
    if (has('isValidMed25519PublicKey') && StrKey.isValidMed25519PublicKey(value)) {
      return {
        valid: true,
        value,
        type: 'muxed-account',
        payloadHex: Buffer.from(
          StrKey.decodeMed25519PublicKey(value) as unknown as Uint8Array,
        ).toString('hex'),
      };
    }
    if (has('isValidContract') && StrKey.isValidContract(value)) {
      return {
        valid: true,
        value,
        type: 'contract',
        payloadHex: Buffer.from(StrKey.decodeContract(value)).toString('hex'),
      };
    }
    if (has('isValidSignedPayload') && StrKey.isValidSignedPayload(value)) {
      return { valid: true, value, type: 'signed-payload' };
    }
    return { valid: false, value, type: null, error: 'Not a valid Stellar strkey.' };
  } catch (error) {
    return {
      valid: false,
      value,
      type: null,
      error: error instanceof Error ? error.message : 'Invalid strkey.',
    };
  }
}
