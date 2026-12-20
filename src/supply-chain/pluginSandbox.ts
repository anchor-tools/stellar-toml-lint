/**
 * Capability manifests and a `node:vm` sandbox for third-party lint plugins.
 *
 * Security boundaries, in order of strength:
 *
 * 1. **Static capability review.** Before a line runs, the plugin source is
 *    scanned for imports of high-risk built-ins (`child_process`, `fs`, `net`,
 *    …), `process.env`, `eval` and the `Function` constructor. An import is
 *    refused unless the manifest declares the matching capability.
 * 2. **A deny-by-default capability manifest.** `plugin.capabilities.json` is
 *    strict: every field is required, unknown fields are refused, and a missing
 *    file means no network, no filesystem reads, no environment variables. The
 *    only capabilities ever exposed are bounded proxies (`fetch`, `readFile`,
 *    `process.env`) that check every request against that manifest.
 * 3. **A hardened `node:vm` realm.** The plugin runs in its own context with
 *    code generation from strings disabled, frozen intrinsics, no Node
 *    built-ins, no `require`, no `process` beyond the environment proxy, and a
 *    hard `maxExecutionMs` timeout on module evaluation and every rule hook.
 *
 * `node:vm` is deliberately *not* claimed as an operating-system boundary.
 * Node documents that `vm` is not a security mechanism against hostile code.
 * This module is defense in depth for the common accident and supply-chain
 * compromise cases; a plugin that must be treated as fully hostile belongs in a
 * separate process or container, with the same manifest enforced there.
 */

import { readFileSync } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { join, resolve, sep } from 'node:path';
import { createContext, Script, type Context } from 'node:vm';
import { errorMessage, isRecord } from '../protocols/verifierSupport.js';
import type { AstVisitor, SemanticRule } from '../engine/semanticRuleEngine.js';

/** The manifest file looked up beside a sandboxed plugin. */
export const CAPABILITY_MANIFEST_FILENAME = 'plugin.capabilities.json';

/** Timeout used when a manifest is absent or a manifest omits one. */
export const DEFAULT_MAX_EXECUTION_MS = 5_000;

/** Upper bound accepted for `maxExecutionMs`, so a manifest cannot disable the timeout. */
export const MAX_EXECUTION_MS_CAP = 300_000;

/** The deny-all manifest used when `--sandbox-plugins` has no manifest file. */
export const DENY_ALL_CAPABILITIES: PluginCapabilityManifest = Object.freeze({
  allowNetwork: Object.freeze([]),
  allowReadPaths: Object.freeze([]),
  allowEnv: Object.freeze([]),
  maxExecutionMs: DEFAULT_MAX_EXECUTION_MS,
});

/**
 * The strict capability schema. Every field is required; the loader never fills
 * in a permissive default. `allowNetwork` entries are hostnames, optionally
 * `*.example.com`; `allowReadPaths` are files or directory prefixes relative to
 * the plugin directory; `allowEnv` names individual variables.
 */
export interface PluginCapabilityManifest {
  readonly allowNetwork: readonly string[];
  readonly allowReadPaths: readonly string[];
  readonly allowEnv: readonly string[];
  readonly maxExecutionMs: number;
}

/** Why a plugin was refused, or which capability it tried to exceed. */
export type PluginViolationCode =
  | 'manifest-invalid'
  | 'unapproved-import'
  | 'process-env'
  | 'eval'
  | 'function-constructor'
  | 'network-denied'
  | 'read-path-denied'
  | 'env-denied'
  | 'timeout'
  | 'syntax-error'
  | 'runtime-error';

/** One source-scan result, with the line that caused it. */
export interface PluginStaticFinding {
  readonly code: PluginViolationCode;
  readonly message: string;
  readonly line: number;
  readonly specifier?: string;
}

/** Options accepted by {@link PluginCapabilityViolationError}. */
export interface PluginViolationOptions {
  origin?: string;
  line?: number;
  findings?: readonly PluginStaticFinding[];
  cause?: unknown;
}

/** The explicit diagnostic every rejected plugin surfaces. */
export class PluginCapabilityViolationError extends Error {
  readonly code: PluginViolationCode;
  readonly origin: string | undefined;
  readonly line: number | undefined;
  readonly findings: readonly PluginStaticFinding[];

  constructor(code: PluginViolationCode, message: string, options: PluginViolationOptions = {}) {
    super(options.origin === undefined ? message : `${options.origin}: ${message}`, {
      cause: options.cause,
    });
    this.name = 'PluginCapabilityViolationError';
    this.code = code;
    this.origin = options.origin;
    this.line = options.line;
    this.findings = options.findings ?? [];
  }
}

function invalidManifest(message: string): PluginCapabilityViolationError {
  return new PluginCapabilityViolationError('manifest-invalid', message);
}

function stringArray(value: Record<string, unknown>, field: string): string[] {
  const raw = value[field];
  if (!Array.isArray(raw)) {
    throw invalidManifest(
      `Plugin capability manifest field "${field}" must be an array of strings.`,
    );
  }
  const entries: string[] = [];
  for (const entry of raw) {
    if (typeof entry !== 'string' || entry.trim() === '') {
      throw invalidManifest(
        `Plugin capability manifest field "${field}" must contain non-empty strings.`,
      );
    }
    entries.push(entry);
  }
  return entries;
}

/**
 * Validates a strict capability manifest, accepting either a parsed object or
 * JSON text. Unknown fields are refused rather than ignored: a typo such as
 * `allowNetworks` must not silently become deny-all while looking granted.
 */
export function parsePluginCapabilityManifest(input: unknown): PluginCapabilityManifest {
  let value = input;
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value) as unknown;
    } catch (error) {
      throw invalidManifest(`Plugin capability manifest is not valid JSON: ${errorMessage(error)}`);
    }
  }
  if (!isRecord(value)) {
    throw invalidManifest('Plugin capability manifest must be a JSON object.');
  }

  const knownFields = ['allowNetwork', 'allowReadPaths', 'allowEnv', 'maxExecutionMs'] as const;
  for (const field of Object.keys(value)) {
    if (!knownFields.includes(field as (typeof knownFields)[number])) {
      throw invalidManifest(`Unknown plugin capability manifest field "${field}".`);
    }
  }
  const missing = knownFields.filter((field) => !(field in value));
  if (missing.length > 0) {
    throw invalidManifest(`Missing plugin capability manifest field(s): ${missing.join(', ')}.`);
  }

  const allowNetwork = stringArray(value, 'allowNetwork').map((entry) =>
    entry.trim().toLowerCase(),
  );
  for (const host of allowNetwork) {
    if (!/^(?:\*\.[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?|[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)$/.test(host)) {
      throw invalidManifest(
        `allowNetwork entry "${host}" must be a hostname or a "*.example.com" wildcard without a scheme, port or path.`,
      );
    }
  }

  const allowReadPaths = stringArray(value, 'allowReadPaths');
  const allowEnv = stringArray(value, 'allowEnv');
  for (const name of allowEnv) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
      throw invalidManifest(`allowEnv entry "${name}" is not a valid environment variable name.`);
    }
  }

  const maxExecutionMs = value['maxExecutionMs'];
  if (
    typeof maxExecutionMs !== 'number' ||
    !Number.isInteger(maxExecutionMs) ||
    maxExecutionMs < 1 ||
    maxExecutionMs > MAX_EXECUTION_MS_CAP
  ) {
    throw invalidManifest(
      `Plugin capability manifest field "maxExecutionMs" must be an integer between 1 and ${MAX_EXECUTION_MS_CAP}.`,
    );
  }

  return { allowNetwork, allowReadPaths, allowEnv, maxExecutionMs };
}

/**
 * Reads `plugin.capabilities.json` from a plugin directory. A missing file is
 * the documented deny-all default; a present but malformed file is a hard
 * error, because silently running with fewer permissions is confusing and
 * silently running with guessed permissions is unsafe.
 */
export async function loadPluginCapabilities(directory: string): Promise<PluginCapabilityManifest> {
  const manifestPath = join(directory, CAPABILITY_MANIFEST_FILENAME);
  let info;
  try {
    info = await stat(manifestPath);
  } catch {
    return DENY_ALL_CAPABILITIES;
  }
  if (!info.isFile()) {
    throw invalidManifest(`Plugin capability manifest "${manifestPath}" is not a file.`);
  }
  return parsePluginCapabilityManifest(await readFile(manifestPath, 'utf8'));
}

interface SourceViews {
  /** Comments removed; string literals intact, for import specifier extraction. */
  readonly code: string;
  /** Comments removed and string contents blanked, for identifier scanning. */
  readonly bare: string;
  /** 1 for source positions inside a string literal. */
  readonly strings: Uint8Array;
}

/**
 * Builds two comment-free views of the source. Masking strings in the `bare`
 * view keeps a description such as `"avoid eval()"` from failing a plugin,
 * while the `code` view still lets the import scanner read quoted specifiers.
 * This is a lexical heuristic, not a JavaScript parser: the runtime realm and
 * disabled string code generation are the enforcement of last resort.
 */
function buildSourceViews(source: string): SourceViews {
  let code = '';
  let bare = '';
  const strings = new Uint8Array(source.length);
  let index = 0;
  while (index < source.length) {
    const character = source[index] as string;
    const next = source[index + 1];

    if (character === '/' && next === '/') {
      let end = index + 2;
      while (end < source.length && source[end] !== '\n' && source[end] !== '\r') end++;
      const mask = ' '.repeat(end - index);
      code += mask;
      bare += mask;
      index = end;
      continue;
    }

    if (character === '/' && next === '*') {
      let end = index + 2;
      while (end < source.length && !(source[end] === '*' && source[end + 1] === '/')) end++;
      const stop = end < source.length ? end + 2 : source.length;
      const segment = source.slice(index, stop).replace(/[^\r\n]/g, ' ');
      code += segment;
      bare += segment;
      index = stop;
      continue;
    }

    if (character === '"' || character === "'" || character === '`') {
      let end = index + 1;
      while (end < source.length) {
        const current = source[end] as string;
        if (current === '\\') {
          end += 2;
          continue;
        }
        if (current === character) {
          end++;
          break;
        }
        end++;
      }
      const segment = source.slice(index, end);
      const closed = segment.length > 1 && segment.endsWith(character);
      strings.fill(1, index, end);
      code += segment;
      bare += `${character}${segment
        .slice(1, closed ? -1 : undefined)
        .replace(/[^\r\n]/g, ' ')}${closed ? character : ''}`;
      index = end;
      continue;
    }

    code += character;
    bare += character;
    index++;
  }
  return { code, bare, strings };
}

const HIGH_RISK_BUILTINS: Readonly<Record<string, 'never' | 'allowReadPaths' | 'allowNetwork'>> = {
  child_process: 'never',
  fs: 'allowReadPaths',
  net: 'allowNetwork',
  http: 'allowNetwork',
  https: 'allowNetwork',
  tls: 'allowNetwork',
  dgram: 'allowNetwork',
  worker_threads: 'never',
  vm: 'never',
  module: 'never',
};

const IMPORT_SPECIFIER_PATTERN =
  /\b(?:from\s+|import\s*\(\s*|require\s*\(\s*|import\s+)(['"])([^'"]+)\1/g;
const PROCESS_ENV_PATTERN = /\bprocess\s*\.\s*env\b/g;
const EVAL_PATTERN = /\beval\s*\(/g;
const FUNCTION_CONSTRUCTOR_PATTERN = /\bnew\s+Function\s*\(|\bFunction\s*\(/g;

function lineAt(source: string, index: number): number {
  let line = 1;
  for (let position = 0; position < index; position++) {
    if (source[position] === '\n') line++;
  }
  return line;
}

/**
 * Scans plugin source before execution. Findings are returned rather than
 * thrown so a caller can report every problem at once; the enforcer turns them
 * into a {@link PluginCapabilityViolationError}.
 */
export function scanPluginSource(
  source: string,
  manifest: PluginCapabilityManifest = DENY_ALL_CAPABILITIES,
): PluginStaticFinding[] {
  const views = buildSourceViews(source);
  const findings: PluginStaticFinding[] = [];

  for (const match of views.code.matchAll(IMPORT_SPECIFIER_PATTERN)) {
    if (views.strings[match.index as number] === 1) continue;
    const specifier = match[2] as string;
    const bareSpecifier = specifier.startsWith('node:') ? specifier.slice(5) : specifier;
    const builtin = bareSpecifier.split('/')[0] as string;
    const requirement = HIGH_RISK_BUILTINS[builtin];
    if (requirement === undefined) continue;
    if (requirement === 'never' || manifest[requirement].length === 0) {
      const message =
        requirement === 'never'
          ? `Import of high-risk built-in "${specifier}" is never permitted for sandboxed plugins.`
          : `Import of high-risk built-in "${specifier}" is undeclared; add it to ${requirement} in ${CAPABILITY_MANIFEST_FILENAME}.`;
      findings.push({
        code: 'unapproved-import',
        message,
        line: lineAt(source, match.index as number),
        specifier,
      });
    }
  }

  for (const match of views.bare.matchAll(PROCESS_ENV_PATTERN)) {
    if (manifest.allowEnv.length > 0) continue;
    findings.push({
      code: 'process-env',
      message: `Direct process.env access is undeclared; declare allowEnv in ${CAPABILITY_MANIFEST_FILENAME} and use the env capability proxy.`,
      line: lineAt(source, match.index as number),
    });
  }

  for (const match of views.bare.matchAll(EVAL_PATTERN)) {
    findings.push({
      code: 'eval',
      message: 'Dynamic code execution with eval() is not permitted for sandboxed plugins.',
      line: lineAt(source, match.index as number),
    });
  }

  for (const match of views.bare.matchAll(FUNCTION_CONSTRUCTOR_PATTERN)) {
    findings.push({
      code: 'function-constructor',
      message:
        'Dynamic code construction with the Function constructor is not permitted for sandboxed plugins.',
      line: lineAt(source, match.index as number),
    });
  }

  return findings.sort((left, right) => left.line - right.line);
}

/**
 * Rewrites the small ESM surface a rule plugin uses (`export default`,
 * `export const rules = …`, exported function declarations and export lists)
 * into assignments the VM wrapper can collect. CommonJS `module.exports` and
 * `exports.x` already work inside that wrapper.
 */
export function transformPluginExports(source: string): string {
  const assignments: string[] = [];
  let output = source;
  output = output.replace(/\bexport\s+default\b/g, '__esmExports.default =');
  output = output.replace(
    /\bexport\s+(const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/g,
    (_match, kind: string, name: string) => {
      assignments.push(`__esmExports[${JSON.stringify(name)}] = ${name};`);
      return `${kind} ${name} =`;
    },
  );
  output = output.replace(/\bexport\s+function\s+([A-Za-z_$][\w$]*)/g, (_match, name: string) => {
    assignments.push(`__esmExports[${JSON.stringify(name)}] = ${name};`);
    return `function ${name}`;
  });
  output = output.replace(/\bexport\s*\{([^}]*)\}\s*;?/g, (_match, list: string) => {
    for (const part of list.split(',')) {
      const trimmed = part.trim();
      if (trimmed === '') continue;
      const [local = '', exported = local] = trimmed.split(/\s+as\s+/);
      assignments.push(`__esmExports[${JSON.stringify(exported.trim())}] = ${local.trim()};`);
    }
    return '';
  });
  return `${output}\n${assignments.join('\n')}`;
}

const SANDBOX_BOOTSTRAP = String.raw`
(function () {
  'use strict';
  const capFetch = globalThis.__stellarCapFetch;
  const capReadFile = globalThis.__stellarCapReadFile;
  const capEnvGet = globalThis.__stellarCapEnvGet;
  delete globalThis.__stellarCapFetch;
  delete globalThis.__stellarCapReadFile;
  delete globalThis.__stellarCapEnvGet;

  const noop = () => undefined;
  Object.defineProperty(globalThis, 'console', {
    value: Object.freeze({ log: noop, info: noop, warn: noop, error: noop, debug: noop }),
    writable: false,
    configurable: false,
    enumerable: true,
  });

  const fetchFn = (input, init) => capFetch(input, init);
  const readFileFn = (path) => capReadFile(path);
  const envProxy = new Proxy(Object.create(null), {
    get(_target, key) {
      return capEnvGet(key);
    },
  });
  const capabilities = Object.freeze({
    network: Object.freeze({ fetch: fetchFn }),
    fs: Object.freeze({ readFile: readFileFn }),
    env: envProxy,
  });
  const definitions = {
    fetch: fetchFn,
    readFile: readFileFn,
    env: envProxy,
    process: Object.freeze({ env: envProxy }),
    capabilities,
  };
  for (const name of Object.keys(definitions)) {
    Object.defineProperty(globalThis, name, {
      value: definitions[name],
      writable: false,
      configurable: false,
      enumerable: true,
    });
  }

  const freeze = Object.freeze;
  const intrinsics = [
    'Object', 'Array', 'Function', 'String', 'Number', 'Boolean', 'Symbol',
    'Error', 'TypeError', 'RangeError', 'SyntaxError', 'EvalError',
    'JSON', 'Math', 'Reflect', 'Promise', 'Date', 'RegExp', 'Map', 'Set',
    'WeakMap', 'WeakSet',
  ];
  for (const name of intrinsics) {
    const value = globalThis[name];
    if ((typeof value === 'object' && value !== null) || typeof value === 'function') {
      freeze(value);
      if (value.prototype) freeze(value.prototype);
    }
  }
})();
`;

function nullPrototype<T extends (...args: never[]) => unknown>(fn: T): T {
  Object.setPrototypeOf(fn, null);
  return fn;
}

function isNetworkHostAllowed(allowed: readonly string[], hostname: string): boolean {
  const host = hostname.toLowerCase();
  for (const entry of allowed) {
    if (entry.startsWith('*.')) {
      if (host.endsWith(entry.slice(1))) return true;
    } else if (host === entry) {
      return true;
    }
  }
  return false;
}

function isReadPathAllowed(allowed: readonly string[], baseDir: string, target: string): boolean {
  for (const entry of allowed) {
    const root = resolve(baseDir, entry);
    if (target === root || target.startsWith(`${root}${sep}`)) return true;
  }
  return false;
}

function errorDetail(error: unknown): string {
  return isRecord(error) && typeof error['message'] === 'string' ? error['message'] : String(error);
}

type VmContext = ReturnType<typeof createContext>;

/**
 * Runs one script in the sandbox realm with the manifest's timeout. Host
 * capability violations pass through untouched; VM syntax errors, runtime
 * errors and timeouts become explicit {@link PluginCapabilityViolationError}s.
 */
function runVmScript(
  context: VmContext,
  source: string,
  filename: string,
  timeoutMs: number,
  origin: string,
): unknown {
  try {
    const script = new Script(source, { filename });
    return script.runInContext(context, { timeout: timeoutMs, breakOnSigint: false });
  } catch (error) {
    if (error instanceof PluginCapabilityViolationError) throw error;
    if (isRecord(error) && error['code'] === 'ERR_SCRIPT_EXECUTION_TIMEOUT') {
      throw new PluginCapabilityViolationError(
        'timeout',
        `Plugin exceeded the ${timeoutMs}ms execution time limit.`,
        { origin, cause: error },
      );
    }
    if (isRecord(error) && error['name'] === 'SyntaxError') {
      throw new PluginCapabilityViolationError(
        'syntax-error',
        `Plugin syntax error: ${errorDetail(error)}`,
        {
          origin,
          cause: error,
        },
      );
    }
    throw new PluginCapabilityViolationError(
      'runtime-error',
      `Plugin execution failed: ${errorDetail(error)}`,
      { origin, cause: error },
    );
  }
}

const SANDBOX_FUNCTION_KEY = '__stellarSandboxFunction';
const SANDBOX_ARGUMENTS_KEY = '__stellarSandboxArguments';

/** Invokes a plugin function inside the realm, so its hooks share the timeout. */
function invokeSandboxFunction(
  context: VmContext,
  fn: unknown,
  args: readonly unknown[],
  timeoutMs: number,
  origin: string,
): unknown {
  if (typeof fn !== 'function') {
    throw new PluginCapabilityViolationError('runtime-error', 'Plugin export is not callable.', {
      origin,
    });
  }
  const internals = context as unknown as Record<string, unknown>;
  internals[SANDBOX_FUNCTION_KEY] = fn;
  internals[SANDBOX_ARGUMENTS_KEY] = args;
  try {
    return runVmScript(
      context,
      `(function () {
'use strict';
const __fn = globalThis[${JSON.stringify(SANDBOX_FUNCTION_KEY)}];
const __args = globalThis[${JSON.stringify(SANDBOX_ARGUMENTS_KEY)}];
return __fn(...__args);
})();`,
      `<sandbox-call:${origin}>`,
      timeoutMs,
      origin,
    );
  } finally {
    delete internals[SANDBOX_FUNCTION_KEY];
    delete internals[SANDBOX_ARGUMENTS_KEY];
  }
}

const VISITOR_HOOKS = [
  'visitDocument',
  'visitTable',
  'visitCurrency',
  'visitKeyValue',
  'leaveDocument',
  'leaveTable',
  'leaveCurrency',
  'leaveKeyValue',
] as const;

/** Options for a sandboxed plugin load. A missing manifest means deny-all. */
export interface PluginSandboxOptions {
  /** Parsed manifest object or JSON text. Omitted means {@link DENY_ALL_CAPABILITIES}. */
  manifest?: unknown;
  /** Label used in diagnostics, usually the plugin path. */
  origin?: string;
  /** Directory relative read paths resolve against. */
  baseDir?: string;
  /** Environment source for the bounded `process.env` proxy. */
  env?: Readonly<Record<string, string | undefined>>;
  /** Network transport behind the host-allowlisted `fetch` proxy. */
  fetchImpl?: (url: string, init?: unknown) => unknown;
}

/** The result of evaluating one plugin module in the sandbox. */
export interface SandboxExecution {
  readonly origin: string;
  readonly manifest: PluginCapabilityManifest;
  /** Normalised module namespace: `default` and/or `rules`. */
  readonly namespace: Record<string, unknown>;
  /** Raw rule-shaped exports, before validation or ownership checks. */
  readonly candidates: readonly unknown[];
  /** Wraps a validated rule so `create` and every visitor hook run in the realm. */
  wrap(rule: SemanticRule): SemanticRule;
}

/**
 * Loads and runs one pure JavaScript rule plugin under a capability manifest.
 *
 * The enforcer deliberately does not import modules: the caller reads the
 * source, so package resolution stays in `ruleLoader` and this module stays
 * free of ambient `import()` authority.
 */
export class PluginSandboxEnforcer {
  readonly manifest: PluginCapabilityManifest;
  private readonly origin: string;
  private readonly baseDir: string;
  private readonly env: Readonly<Record<string, string | undefined>>;
  private readonly fetchImpl: (url: string, init?: unknown) => unknown;

  constructor(options: PluginSandboxOptions = {}) {
    this.manifest =
      options.manifest === undefined
        ? DENY_ALL_CAPABILITIES
        : parsePluginCapabilityManifest(options.manifest);
    this.origin = options.origin ?? '<plugin>';
    this.baseDir = options.baseDir ?? process.cwd();
    this.env = options.env ?? process.env;
    this.fetchImpl =
      options.fetchImpl ?? ((url, init) => fetch(url, init as RequestInit | undefined));
  }

  private buildFetch(origin: string): (input: unknown, init?: unknown) => unknown {
    const manifest = this.manifest;
    const transport = this.fetchImpl;
    return nullPrototype((input: unknown, init?: unknown): unknown => {
      const target = typeof input === 'string' ? input : String(input);
      let url: URL;
      try {
        url = new URL(target);
      } catch {
        throw new PluginCapabilityViolationError(
          'network-denied',
          `Invalid network URL "${target}".`,
          { origin },
        );
      }
      if (!isNetworkHostAllowed(manifest.allowNetwork, url.hostname)) {
        throw new PluginCapabilityViolationError(
          'network-denied',
          `Network access to host "${url.hostname}" is not declared in allowNetwork.`,
          { origin },
        );
      }
      return transport(url.href, init);
    });
  }

  private buildReadFile(origin: string): (path: unknown) => string {
    const manifest = this.manifest;
    const baseDir = this.baseDir;
    return nullPrototype((path: unknown): string => {
      if (typeof path !== 'string' || path.length === 0) {
        throw new PluginCapabilityViolationError(
          'read-path-denied',
          'readFile(path) requires a non-empty string path.',
          { origin },
        );
      }
      const target = resolve(baseDir, path);
      if (!isReadPathAllowed(manifest.allowReadPaths, baseDir, target)) {
        throw new PluginCapabilityViolationError(
          'read-path-denied',
          `Read access to "${path}" is not declared in allowReadPaths.`,
          { origin },
        );
      }
      return readFileSync(target, 'utf8');
    });
  }

  private buildEnvGet(origin: string): (name: unknown) => string | undefined {
    const manifest = this.manifest;
    const env = this.env;
    return nullPrototype((name: unknown): string | undefined => {
      if (typeof name !== 'string' || !manifest.allowEnv.includes(name)) {
        throw new PluginCapabilityViolationError(
          'env-denied',
          `Environment variable "${String(name)}" is not declared in allowEnv.`,
          { origin },
        );
      }
      return env[name];
    });
  }

  private createContext(origin: string): VmContext {
    const globals = Object.create(null) as Record<string, unknown>;
    globals['__stellarCapFetch'] = this.buildFetch(origin);
    globals['__stellarCapReadFile'] = this.buildReadFile(origin);
    globals['__stellarCapEnvGet'] = this.buildEnvGet(origin);
    const context = createContext(globals, {
      name: origin,
      codeGeneration: { strings: false, wasm: false },
    });
    runVmScript(
      context,
      SANDBOX_BOOTSTRAP,
      `<sandbox-bootstrap:${origin}>`,
      Math.max(this.manifest.maxExecutionMs, 1_000),
      origin,
    );
    return context;
  }

  /**
   * Statically checks, compiles and evaluates a plugin module. The returned
   * namespace can be inspected directly; call {@link SandboxExecution.wrap}
   * before handing a validated rule to the engine.
   */
  execute(source: string, filename?: string): SandboxExecution {
    const origin = filename ?? this.origin;
    const findings = scanPluginSource(source, this.manifest);
    if (findings.length > 0) {
      const first = findings[0] as PluginStaticFinding;
      throw new PluginCapabilityViolationError(
        first.code,
        findings.map((finding) => finding.message).join(' '),
        { origin, line: first.line, findings },
      );
    }

    const context = this.createContext(origin);
    const body = transformPluginExports(source);
    const moduleSource = `(function () {
'use strict';
var __esmExports = {};
var module = { exports: __esmExports };
var exports = module.exports;
${body}
var __cjs = module.exports;
if (__cjs === __esmExports) { return __esmExports; }
var __namespace = {};
if (__cjs !== null && (typeof __cjs === 'object' || typeof __cjs === 'function')) {
  for (var __key in __cjs) { __namespace[__key] = __cjs[__key]; }
}
__namespace.default = __cjs;
for (var __export in __esmExports) { __namespace[__export] = __esmExports[__export]; }
return __namespace;
})()`;
    const result = runVmScript(context, moduleSource, origin, this.manifest.maxExecutionMs, origin);
    if (!isRecord(result)) {
      throw new PluginCapabilityViolationError(
        'runtime-error',
        'Plugin module did not produce an exports object.',
        { origin },
      );
    }

    const candidates: unknown[] = [];
    for (const value of [result['default'], result['rules']]) {
      if (Array.isArray(value)) candidates.push(...value);
      else if (value !== undefined && value !== null) candidates.push(value);
    }

    const timeoutMs = this.manifest.maxExecutionMs;
    return {
      origin,
      manifest: this.manifest,
      namespace: result,
      candidates,
      wrap: (rule: SemanticRule): SemanticRule => ({
        id: rule.id,
        category: rule.category,
        severity: rule.severity,
        description: rule.description,
        create: (ctx) => {
          const visitor = invokeSandboxFunction(context, rule.create, [ctx], timeoutMs, origin);
          if (!isRecord(visitor)) return visitor as AstVisitor;
          const wrapped: Record<string, unknown> = {};
          for (const hook of VISITOR_HOOKS) {
            const handler = visitor[hook];
            if (typeof handler === 'function') {
              wrapped[hook] = (...args: unknown[]): void => {
                invokeSandboxFunction(context, handler, args, timeoutMs, origin);
              };
            }
          }
          return wrapped as AstVisitor;
        },
      }),
    };
  }
}

/** Convenience wrapper around {@link PluginSandboxEnforcer}. */
export function executePluginInSandbox(
  source: string,
  options: PluginSandboxOptions = {},
): SandboxExecution {
  return new PluginSandboxEnforcer(options).execute(source);
}
