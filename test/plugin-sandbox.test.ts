import { afterAll, describe, expect, it, vi } from 'vitest';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  CAPABILITY_MANIFEST_FILENAME,
  DEFAULT_MAX_EXECUTION_MS,
  DENY_ALL_CAPABILITIES,
  MAX_EXECUTION_MS_CAP,
  PluginCapabilityViolationError,
  PluginSandboxEnforcer,
  executePluginInSandbox,
  loadPluginCapabilities,
  parsePluginCapabilityManifest,
  scanPluginSource,
  transformPluginExports,
} from '../src/supply-chain/pluginSandbox.js';
import {
  assertSemanticRule,
  type PluginContext,
  type PluginReport,
  type SemanticRule,
} from '../src/engine/semanticRuleEngine.js';
import { PluginLoadError, loadPluginRules } from '../src/engine/ruleLoader.js';

const temps: string[] = [];

afterAll(async () => {
  await Promise.all(temps.map((dir) => rm(dir, { recursive: true, force: true })));
});

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'stellar-plugin-sandbox-'));
  temps.push(dir);
  return dir;
}

function manifest(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    allowNetwork: [],
    allowReadPaths: [],
    allowEnv: [],
    maxExecutionMs: 1_000,
    ...overrides,
  };
}

function ruleSource(body: string): string {
  return `export default {
  id: 'acme/sandboxed',
  category: 'general',
  severity: 'warning',
  description: 'A sandboxed rule.',
  create: ${body},
};`;
}

function context(messages: string[]): PluginContext {
  return {
    doc: {},
    source: '',
    options: {},
    ast: { kind: 'document', path: '', name: '', values: {} },
    locate: () => undefined,
    report: (finding: PluginReport) => messages.push(finding.message),
  } as unknown as PluginContext;
}

function sandboxedRule(
  source: string,
  options: Parameters<typeof executePluginInSandbox>[1] = {},
): SemanticRule {
  const execution = executePluginInSandbox(source, options);
  const candidate = execution.candidates[0];
  return execution.wrap(assertSemanticRule(candidate, 'test plugin'));
}

describe('plugin capability manifests', () => {
  it('accepts strict manifests as objects or JSON, normalising hosts', () => {
    const parsed = parsePluginCapabilityManifest(
      JSON.stringify({
        allowNetwork: ['API.Anchor.Example', '*.anchor.example'],
        allowReadPaths: ['policies', 'data/policy.json'],
        allowEnv: ['PUBLIC_VALUE', '_PRIVATE'],
        maxExecutionMs: 250,
      }),
    );
    expect(parsed).toEqual({
      allowNetwork: ['api.anchor.example', '*.anchor.example'],
      allowReadPaths: ['policies', 'data/policy.json'],
      allowEnv: ['PUBLIC_VALUE', '_PRIVATE'],
      maxExecutionMs: 250,
    });
    expect(parsePluginCapabilityManifest(manifest())).toEqual({
      allowNetwork: [],
      allowReadPaths: [],
      allowEnv: [],
      maxExecutionMs: 1_000,
    });
    expect(DENY_ALL_CAPABILITIES).toEqual({
      allowNetwork: [],
      allowReadPaths: [],
      allowEnv: [],
      maxExecutionMs: DEFAULT_MAX_EXECUTION_MS,
    });
  });

  it('rejects malformed JSON, non-objects, unknown and missing fields', () => {
    const cases: Array<[unknown, RegExp]> = [
      ['{', /not valid JSON/],
      ['null', /must be a JSON object/],
      [[], /must be a JSON object/],
      [{ allowNetwork: [], allowReadPaths: [], allowEnv: [] }, /Missing/],
      [
        { ...manifest(), allowNetworks: [] },
        /Unknown plugin capability manifest field "allowNetworks"/,
      ],
      [manifest({ allowNetwork: 'api.anchor.example' }), /"allowNetwork" must be an array/],
      [manifest({ allowReadPaths: [42] }), /"allowReadPaths" must contain non-empty strings/],
      [manifest({ allowEnv: [''] }), /"allowEnv" must contain non-empty strings/],
    ];
    for (const [input, pattern] of cases) {
      expect(() => parsePluginCapabilityManifest(input)).toThrow(pattern);
    }
    try {
      parsePluginCapabilityManifest(manifest({ allowEnv: [''] }));
    } catch (error) {
      expect(error).toBeInstanceOf(PluginCapabilityViolationError);
      expect((error as PluginCapabilityViolationError).code).toBe('manifest-invalid');
    }
  });

  it('rejects network entries with a scheme, port, path or invalid wildcard', () => {
    for (const host of [
      '*',
      '*.',
      'https://api.anchor.example',
      'api.anchor.example:443',
      '-bad',
    ]) {
      expect(() => parsePluginCapabilityManifest(manifest({ allowNetwork: [host] }))).toThrow(
        /allowNetwork entry/,
      );
    }
  });

  it('rejects invalid environment names and out-of-range timeouts', () => {
    for (const name of ['1BAD', 'WITH-DASH', 'WITH SPACE']) {
      expect(() => parsePluginCapabilityManifest(manifest({ allowEnv: [name] }))).toThrow(
        /allowEnv entry/,
      );
    }
    for (const timeout of ['1000', 1.5, 0, MAX_EXECUTION_MS_CAP + 1]) {
      expect(() => parsePluginCapabilityManifest(manifest({ maxExecutionMs: timeout }))).toThrow(
        /maxExecutionMs/,
      );
    }
    expect(
      parsePluginCapabilityManifest(manifest({ maxExecutionMs: MAX_EXECUTION_MS_CAP }))
        .maxExecutionMs,
    ).toBe(MAX_EXECUTION_MS_CAP);
    expect(parsePluginCapabilityManifest(manifest({ maxExecutionMs: 1 })).maxExecutionMs).toBe(1);
  });

  it('defaults to deny-all when no manifest file exists, and reads a real file', async () => {
    const empty = await tempDir();
    expect(await loadPluginCapabilities(empty)).toBe(DENY_ALL_CAPABILITIES);

    const dir = await tempDir();
    await writeFile(
      join(dir, CAPABILITY_MANIFEST_FILENAME),
      JSON.stringify(manifest({ allowEnv: ['PUBLIC_VALUE'], maxExecutionMs: 50 })),
    );
    expect(await loadPluginCapabilities(dir)).toEqual({
      allowNetwork: [],
      allowReadPaths: [],
      allowEnv: ['PUBLIC_VALUE'],
      maxExecutionMs: 50,
    });

    const invalid = await tempDir();
    await writeFile(join(invalid, CAPABILITY_MANIFEST_FILENAME), '{');
    await expect(loadPluginCapabilities(invalid)).rejects.toThrow(/not valid JSON/);

    const directoryManifest = await tempDir();
    await mkdir(join(directoryManifest, CAPABILITY_MANIFEST_FILENAME));
    await expect(loadPluginCapabilities(directoryManifest)).rejects.toThrow(/is not a file/);
  });
});

describe('plugin static source scanning', () => {
  it('ignores comments and string literals while finding real high-risk code', () => {
    const source = [
      'const ratio = a / b;',
      "const single = 'eval( and process.env';",
      'const double = "require(\'node:fs\')";',
      'const template = `new Function( ${ratio} )`;',
      'const escaped = "a\\"b";',
      "// require('node:child_process') and eval(",
      '/* process.env',
      '   new Function() */',
      'const real = eval("1");',
    ].join('\n');
    const findings = scanPluginSource(source);
    expect(findings.map((finding) => [finding.code, finding.line])).toEqual([['eval', 9]]);
  });

  it('flags high-risk built-ins, process.env, eval and Function constructors with lines', () => {
    const source = [
      "const cp = require('child_process');",
      "import fs from 'node:fs';",
      "import('node:net');",
      'const token = process.env.SECRET;',
      'eval("x");',
      'new Function("return 1");',
      'Function("return 2");',
      'const benign = "require(\'node:child_process\')";',
    ].join('\n');
    const findings = scanPluginSource(source);
    expect(findings.map((finding) => [finding.code, finding.line])).toEqual([
      ['unapproved-import', 1],
      ['unapproved-import', 2],
      ['unapproved-import', 3],
      ['process-env', 4],
      ['eval', 5],
      ['function-constructor', 6],
      ['function-constructor', 7],
    ]);
    expect(findings[0]?.specifier).toBe('child_process');
    expect(findings[1]?.specifier).toBe('node:fs');
    expect(findings[0]?.message).toContain('never permitted');
    expect(findings[1]?.message).toContain('allowReadPaths');
    expect(findings[2]?.message).toContain('allowNetwork');
  });

  it('allows declared fs, net and process.env capabilities but never child_process or code generation', () => {
    const source = [
      "import fs from 'node:fs/promises';",
      "const net = require('node:net');",
      'const token = process.env.PUBLIC_VALUE;',
      "require('child_process');",
      'eval("x");',
      'Function("x");',
    ].join('\n');
    const findings = scanPluginSource(
      source,
      parsePluginCapabilityManifest(
        manifest({
          allowReadPaths: ['policies'],
          allowNetwork: ['api.anchor.example'],
          allowEnv: ['PUBLIC_VALUE'],
        }),
      ),
    );
    expect(findings.map((finding) => finding.code)).toEqual([
      'unapproved-import',
      'eval',
      'function-constructor',
    ]);
  });

  it('passes over unrelated imports and unterminated comments or strings', () => {
    expect(scanPluginSource("import path from 'node:path';")).toEqual([]);
    expect(scanPluginSource('/* unterminated comment')).toEqual([]);
    expect(scanPluginSource('const value = "unterminated')).toEqual([]);
    expect(scanPluginSource('const value = 1;')).toEqual([]);
  });
});

describe('plugin ESM export transformation', () => {
  it('rewrites default, declaration, function and export-list syntax', () => {
    const source = [
      'export default 1;',
      'export const rules = [];',
      'export let count = 1;',
      'export var flag = true;',
      'export function helper() { return 1; }',
      'export { helper, count as renamed, };',
    ].join('\n');
    const transformed = transformPluginExports(source);
    expect(transformed).toContain('__esmExports.default = 1;');
    expect(transformed).toContain('const rules = [];');
    expect(transformed).toContain('__esmExports["rules"] = rules;');
    expect(transformed).toContain('let count = 1;');
    expect(transformed).toContain('var flag = true;');
    expect(transformed).toContain('function helper()');
    expect(transformed).toContain('__esmExports["helper"] = helper;');
    expect(transformed).toContain('__esmExports["renamed"] = count;');
  });

  it('skips empty entries in export lists', () => {
    expect(transformPluginExports('export { a, , b };')).toContain('__esmExports["a"] = a;');
  });
});

describe('PluginSandboxEnforcer execution and capabilities', () => {
  it('constructs a deny-all enforcer by default and exposes explicit error metadata', () => {
    const error = new PluginCapabilityViolationError('runtime-error', 'plain failure');
    expect(error.name).toBe('PluginCapabilityViolationError');
    expect(error.message).toBe('plain failure');
    expect(error.origin).toBeUndefined();
    expect(error.findings).toEqual([]);

    const enforcer = new PluginSandboxEnforcer();
    expect(enforcer.manifest).toBe(DENY_ALL_CAPABILITIES);
    const execution = enforcer.execute(ruleSource('() => ({})'));
    const rule = execution.wrap(assertSemanticRule(execution.candidates[0], 'test'));
    expect(rule.id).toBe('acme/sandboxed');
    expect(rule.create(context([]))).toEqual({});
  });

  it('executes benign default-export rules and wraps visitor hooks', () => {
    const messages: string[] = [];
    const source = ruleSource(`() => ({
      visitTable(node) { if (node === undefined) throw new Error('hook ran'); },
    })`);
    const rule = sandboxedRule(source);
    expect(rule.id).toBe('acme/sandboxed');
    const visitor = rule.create(context(messages));
    expect(() => visitor.visitTable?.(undefined as never)).toThrow(/hook ran/);
    try {
      visitor.visitTable?.(undefined as never);
    } catch (error) {
      expect(error).toBeInstanceOf(PluginCapabilityViolationError);
      expect((error as PluginCapabilityViolationError).code).toBe('runtime-error');
    }
  });

  it('normalises ESM rules, CJS direct exports, arrays and empty exports', () => {
    const ruleA = `{
      id: 'acme/a', category: 'general', severity: 'warning', description: 'A',
      create: () => ({}),
    }`;
    const ruleB = `{
      id: 'acme/b', category: 'general', severity: 'error', description: 'B',
      create: () => ({}),
    }`;
    const arrayExecution = executePluginInSandbox(
      `const a = ${ruleA};\nconst b = ${ruleB};\nexport const rules = [a, b];\nexport default null;`,
    );
    expect(arrayExecution.candidates).toHaveLength(2);
    expect(arrayExecution.wrap(assertSemanticRule(arrayExecution.candidates[0], 'test')).id).toBe(
      'acme/a',
    );

    const cjsExecution = executePluginInSandbox(`module.exports = ${ruleA};`);
    expect(cjsExecution.candidates).toHaveLength(1);
    expect(cjsExecution.wrap(assertSemanticRule(cjsExecution.candidates[0], 'test')).id).toBe(
      'acme/a',
    );

    const emptyExecution = executePluginInSandbox('');
    expect(emptyExecution.candidates).toEqual([]);
    const nullDefault = executePluginInSandbox('export default null;');
    expect(nullDefault.candidates).toEqual([]);
  });

  it('returns non-object visitors untouched and rejects non-callable exports', () => {
    const execution = executePluginInSandbox(ruleSource('() => null'));
    const wrapped = execution.wrap(assertSemanticRule(execution.candidates[0], 'test'));
    expect(wrapped.create(context([]))).toBeNull();

    const broken: SemanticRule = {
      id: 'acme/broken',
      category: 'general',
      severity: 'warning',
      description: 'Broken',
      create: 'not a function' as unknown as SemanticRule['create'],
    };
    expect(() => execution.wrap(broken).create(context([]))).toThrow(
      /Plugin export is not callable/,
    );
  });

  it('converts syntax errors, runtime throws, primitive throws and invalid module results', () => {
    expect(() => executePluginInSandbox('export default {')).toThrowError(
      expect.objectContaining({ code: 'syntax-error' }),
    );
    expect(() => executePluginInSandbox('throw new Error("boom");')).toThrowError(/boom/);
    expect(() => executePluginInSandbox('throw "primitive boom";')).toThrowError(/primitive boom/);
    expect(() => executePluginInSandbox('return null;')).toThrowError(
      /did not produce an exports object/,
    );
    expect(() => executePluginInSandbox('eval("1")')).toThrowError(
      expect.objectContaining({ code: 'eval' }),
    );
    expect(() => new PluginSandboxEnforcer().execute('eval("1")', 'explicit.js')).toThrowError(
      expect.objectContaining({ code: 'eval', origin: 'explicit.js' }),
    );
  });

  it('kills infinite loops from module evaluation, create and visitor hooks', () => {
    const options = { manifest: manifest({ maxExecutionMs: 50 }) };
    expect(() => executePluginInSandbox('while (true) {}', options)).toThrowError(
      expect.objectContaining({ code: 'timeout' }),
    );

    const createRule = sandboxedRule(ruleSource('() => { while (true) {} }'), options);
    expect(() => createRule.create(context([]))).toThrowError(/execution time limit/);

    const hookRule = sandboxedRule(
      ruleSource('() => ({ visitDocument() { while (true) {} } })'),
      options,
    );
    const visitor = hookRule.create(context([]));
    expect(() => visitor.visitDocument?.({} as never)).toThrowError(
      expect.objectContaining({ code: 'timeout' }),
    );
  });

  it('denies network access by default and rejects invalid URLs and undeclared hosts', () => {
    expect(() => executePluginInSandbox('fetch("https://api.anchor.example/data");')).toThrowError(
      expect.objectContaining({ code: 'network-denied' }),
    );
    expect(() => executePluginInSandbox('fetch("not a url");')).toThrowError(/Invalid network URL/);
    expect(() => executePluginInSandbox('fetch(42);')).toThrowError(/Invalid network URL/);

    const wildcardDenied = {
      manifest: manifest({ allowNetwork: ['*.anchor.example'] }),
    };
    expect(() =>
      executePluginInSandbox('fetch("https://anchor.example/");', wildcardDenied),
    ).toThrowError(expect.objectContaining({ code: 'network-denied' }));
  });

  it('allows declared exact and wildcard hosts through the network proxy', () => {
    const calls: Array<[string, unknown]> = [];
    const options = {
      manifest: manifest({ allowNetwork: ['API.Anchor.Example', '*.anchor.example'] }),
      origin: 'network-plugin.js',
      fetchImpl: (url: string, init?: unknown) => {
        calls.push([url, init]);
        return 'ok';
      },
    };
    const source = ruleSource(`(ctx) => {
      const exact = fetch('https://api.anchor.example/a', { method: 'POST' });
      const wildcard = fetch('https://sub.anchor.example/b');
      const viaCapability = capabilities.network.fetch('https://api.anchor.example/c');
      ctx.report({ message: exact + wildcard + viaCapability });
      return {};
    }`);
    const messages: string[] = [];
    const rule = sandboxedRule(source, options);
    rule.create(context(messages));
    expect(messages).toEqual(['okokok']);
    expect(calls.map(([url]) => url)).toEqual([
      'https://api.anchor.example/a',
      'https://sub.anchor.example/b',
      'https://api.anchor.example/c',
    ]);
    expect(calls[0]?.[1]).toEqual({ method: 'POST' });
  });

  it('uses the host fetch transport by default when a host is declared', () => {
    const stub = vi.fn(() => 'stubbed-response');
    vi.stubGlobal('fetch', stub);
    try {
      const messages: string[] = [];
      const rule = sandboxedRule(
        ruleSource(`(ctx) => {
          ctx.report({ message: String(fetch('https://api.anchor.example/default')) });
          return {};
        }`),
        { manifest: manifest({ allowNetwork: ['api.anchor.example'] }) },
      );
      rule.create(context(messages));
      expect(messages).toEqual(['stubbed-response']);
      expect(stub).toHaveBeenCalledWith('https://api.anchor.example/default', undefined);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('enforces allowReadPaths for exact files, directory prefixes and invalid paths', async () => {
    const dir = await tempDir();
    await writeFile(join(dir, 'policy.json'), '{"allowed":true}\n');
    await mkdir(join(dir, 'nested'));
    await writeFile(join(dir, 'nested', 'child.txt'), 'child\n');
    await writeFile(join(dir, 'secret.txt'), 'secret\n');

    const report = (readPath: string): string =>
      ruleSource(`(ctx) => {
        ctx.report({ message: readFile(${JSON.stringify(readPath)}) });
        return {};
      }`);

    const exactMessages: string[] = [];
    sandboxedRule(report('policy.json'), {
      manifest: manifest({ allowReadPaths: ['policy.json'] }),
      baseDir: dir,
    }).create(context(exactMessages));
    expect(exactMessages).toEqual(['{"allowed":true}\n']);

    const prefixMessages: string[] = [];
    sandboxedRule(report('nested/child.txt'), {
      manifest: manifest({ allowReadPaths: ['nested'] }),
      baseDir: dir,
    }).create(context(prefixMessages));
    expect(prefixMessages).toEqual(['child\n']);

    const envRule = report('secret.txt');
    const exactRule = sandboxedRule(envRule, {
      manifest: manifest({ allowReadPaths: ['policy.json'] }),
      baseDir: dir,
    });
    expect(() => exactRule.create(context([]))).toThrowError(
      expect.objectContaining({ code: 'read-path-denied' }),
    );

    const siblingRule = sandboxedRule(report('nested-sibling.txt'), {
      manifest: manifest({ allowReadPaths: ['nested'] }),
      baseDir: dir,
    });
    expect(() => siblingRule.create(context([]))).toThrowError(/not declared in allowReadPaths/);

    for (const literal of ['42', '""']) {
      const invalidRule = sandboxedRule(ruleSource(`() => { readFile(${literal}); return {}; }`), {
        manifest: manifest({ allowReadPaths: ['nested'] }),
        baseDir: dir,
      });
      expect(() => invalidRule.create(context([]))).toThrowError(
        expect.objectContaining({ code: 'read-path-denied' }),
      );
    }
  });

  it('bounds process.env access through the allowEnv proxy', () => {
    const options = {
      manifest: manifest({ allowEnv: ['PUBLIC_VALUE', 'MISSING_VALUE'] }),
      env: { PUBLIC_VALUE: 'visible', SECRET_TOKEN: 'hidden' },
    };
    const messages: string[] = [];
    const rule = sandboxedRule(
      ruleSource(`(ctx) => {
        ctx.report({
          message: process.env.PUBLIC_VALUE + ':' + String(process.env.MISSING_VALUE),
        });
        return {};
      }`),
      options,
    );
    rule.create(context(messages));
    expect(messages).toEqual(['visible:undefined']);

    const denied = sandboxedRule(
      ruleSource('() => { process.env.SECRET_TOKEN; return {}; }'),
      options,
    );
    expect(() => denied.create(context([]))).toThrowError(
      expect.objectContaining({ code: 'env-denied' }),
    );

    expect(() =>
      executePluginInSandbox(`const key = Symbol('secret'); process.env[key];`, options),
    ).toThrowError(expect.objectContaining({ code: 'env-denied' }));

    expect(() => executePluginInSandbox('const value = process.env.SECRET;')).toThrowError(
      expect.objectContaining({ code: 'process-env' }),
    );
  });

  it('rejects undeclared high-risk imports before running any plugin code', () => {
    const error = (() => {
      try {
        executePluginInSandbox("require('node:child_process');\nwhile (true) {}", {
          manifest: manifest(),
        });
        return undefined;
      } catch (caught) {
        return caught as PluginCapabilityViolationError;
      }
    })();
    expect(error).toBeInstanceOf(PluginCapabilityViolationError);
    expect(error?.code).toBe('unapproved-import');
    expect(error?.line).toBe(1);
    expect(error?.findings).toHaveLength(1);
    expect(error?.message).toContain('never permitted');
  });
});

describe('loadPluginRules sandbox mode', () => {
  it('loads a benign rule with deny-all capabilities when no manifest exists', async () => {
    const dir = await tempDir();
    await writeFile(join(dir, 'benign.mjs'), ruleSource('() => ({ visitTable() {} })'));
    const rules = await loadPluginRules({ dirs: [dir], sandbox: true });
    expect(rules.map((rule) => rule.id)).toEqual(['acme/sandboxed']);
  });

  it('reads plugin.capabilities.json and allows declared capabilities', async () => {
    const dir = await tempDir();
    await writeFile(
      join(dir, CAPABILITY_MANIFEST_FILENAME),
      JSON.stringify(manifest({ allowEnv: ['PUBLIC_VALUE'] })),
    );
    await writeFile(
      join(dir, 'declared.mjs'),
      ruleSource(`() => {
        const value = process.env.PUBLIC_VALUE;
        return { visitTable() { return value; } };
      }`),
    );
    const rules = await loadPluginRules({ dirs: [dir], sandbox: true });
    expect(rules.map((rule) => rule.id)).toEqual(['acme/sandboxed']);
  });

  it('rejects a sandboxed high-risk import and an invalid manifest', async () => {
    const dir = await tempDir();
    await writeFile(
      join(dir, 'child.mjs'),
      `import cp from 'node:child_process';\n${ruleSource('() => ({})')}`,
    );
    const importError = await loadPluginRules({ dirs: [dir], sandbox: true }).then(
      () => undefined,
      (error: unknown) => error,
    );
    expect(importError).toBeInstanceOf(PluginCapabilityViolationError);
    expect((importError as PluginCapabilityViolationError).code).toBe('unapproved-import');

    const invalid = await tempDir();
    await writeFile(join(invalid, CAPABILITY_MANIFEST_FILENAME), '{');
    await writeFile(join(invalid, 'rule.mjs'), ruleSource('() => ({})'));
    const manifestError = await loadPluginRules({ dirs: [invalid], sandbox: true }).then(
      () => undefined,
      (error: unknown) => error,
    );
    expect(manifestError).toBeInstanceOf(PluginCapabilityViolationError);
    expect((manifestError as PluginCapabilityViolationError).code).toBe('manifest-invalid');
  });

  it('loads sandboxed --plugin file paths and reports missing packages', async () => {
    const dir = await tempDir();
    const file = join(dir, 'single.mjs');
    await writeFile(file, ruleSource('() => ({})'));
    const rules = await loadPluginRules({ modules: [file], sandbox: true });
    expect(rules.map((rule) => rule.id)).toEqual(['acme/sandboxed']);

    const missing = await loadPluginRules({
      modules: ['definitely-missing-stellar-plugin-package'],
      sandbox: true,
    }).then(
      () => undefined,
      (error: unknown) => error,
    );
    expect(missing).toBeInstanceOf(PluginLoadError);
    expect((missing as Error).message).toContain('Could not resolve plugin');
  });
});
