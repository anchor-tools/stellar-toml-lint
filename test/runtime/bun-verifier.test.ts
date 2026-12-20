import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  BUN_COMPILE_TARGETS,
  BUN_NODE_COMPAT,
  BunCompatibilityVerifier,
  benchmarkBinary,
  codeOnly,
  detectBun,
  nodeCommandRunner,
  normalizeBuiltin,
  planBunCompile,
  renderBunReport,
  type CommandRunner,
} from '../../src/runtime/bunVerifier.js';

const PACKAGE_JSON = JSON.parse(readFileSync('package.json', 'utf8'));
const verifier = new BunCompatibilityVerifier();

describe('normalizeBuiltin', () => {
  it('prefixes bare built-ins and ignores everything else', () => {
    expect(normalizeBuiltin('fs')).toBe('node:fs');
    expect(normalizeBuiltin('node:tls')).toBe('node:tls');
    expect(normalizeBuiltin('bun:sqlite')).toBeUndefined();
    expect(normalizeBuiltin('smol-toml')).toBeUndefined();
    // `test` and `sqlite` only exist with the prefix.
    expect(normalizeBuiltin('test')).toBeUndefined();
  });
});

describe('codeOnly', () => {
  it('blanks comments and string contents but keeps offsets', () => {
    const source = "call('process.binding');\n// setFips()\nprocess.binding('x');";
    const code = codeOnly(source);
    expect(code).toHaveLength(source.length);
    expect(code).not.toContain("'process.binding'");
    expect(code).not.toContain('setFips');
    expect(code).toContain('process.binding(');
  });
});

describe('BunCompatibilityVerifier.auditPackageJson', () => {
  it("passes this package's exports, with bun-condition hints only", () => {
    const findings = verifier.auditPackageJson(PACKAGE_JSON);
    expect(findings.every((finding) => finding.severity === 'info')).toBe(true);
    expect(findings.filter((finding) => finding.kind === 'bun-condition')).toHaveLength(
      Object.keys(PACKAGE_JSON.exports).length,
    );
  });

  it('accepts a bun condition and an engines.bun range', () => {
    expect(
      verifier.auditPackageJson({
        engines: { bun: '>=1.1' },
        exports: {
          '.': { bun: './src/index.ts', import: './dist/index.js', default: './dist/index.js' },
        },
      }),
    ).toEqual([]);
  });

  it('flags malformed exports', () => {
    expect(verifier.auditPackageJson(null)).toEqual([
      expect.objectContaining({ severity: 'error', message: 'package.json is not an object.' }),
    ]);
    expect(verifier.auditPackageJson({ engines: { bun: '1' } })).toEqual([
      expect.objectContaining({ kind: 'exports', severity: 'warning' }),
    ]);

    const findings = verifier.auditPackageJson({
      engines: { bun: '1' },
      exports: {
        '.': { default: './a.js', import: './b.js', bun: './c.ts' },
        './cjs': { require: './d.cjs' },
        './bad': 'lib/e.js',
        './null': null,
      },
    });
    expect(findings.map((finding) => [finding.kind, finding.severity, finding.specifier])).toEqual([
      ['exports', 'error', '.'],
      ['exports', 'warning', './cjs'],
      ['bun-condition', 'info', './cjs'],
      ['exports', 'error', './bad'],
    ]);
  });

  it('reads sugar forms of exports as the "." entry', () => {
    expect(
      verifier
        .auditPackageJson({ engines: { bun: '1' }, exports: './index.js' })
        .map((finding) => finding.kind),
    ).toEqual([]);
    expect(
      verifier
        .auditPackageJson({ engines: { bun: '1' }, exports: { import: 'index.js' } })
        .map((finding) => [finding.kind, finding.specifier]),
    ).toEqual([
      ['exports', '.'],
      ['bun-condition', '.'],
    ]);
  });
});

describe('BunCompatibilityVerifier.auditSources', () => {
  it('classifies built-ins as full, partial, missing or unknown', () => {
    const { findings, builtins } = verifier.auditSources([
      {
        path: 'a.ts',
        source: [
          "import { readFile } from 'node:fs/promises';",
          "import tls from 'tls';",
          "import { connect } from 'node:tls';",
          "import repl from 'node:repl';",
          "import x from 'node:fancy';",
          "import { parse } from 'smol-toml';",
        ].join('\n'),
      },
      { path: 'b.ts', source: "import { connect } from 'node:tls';" },
    ]);
    expect(
      findings.map((finding) => [finding.kind, finding.severity, finding.specifier, finding.line]),
    ).toEqual([
      ['partial-builtin', 'info', 'node:tls', 2],
      ['missing-builtin', 'error', 'node:repl', 4],
      ['unknown-builtin', 'info', 'node:fancy', 5],
      ['partial-builtin', 'info', 'node:tls', 1],
    ]);
    expect(builtins).toEqual([
      { specifier: 'node:fancy', support: 'unknown', files: ['a.ts'] },
      { specifier: 'node:fs/promises', support: 'full', files: ['a.ts'] },
      { specifier: 'node:repl', support: 'missing', files: ['a.ts'] },
      { specifier: 'node:tls', support: 'partial', files: ['a.ts', 'b.ts'] },
    ]);
  });

  it('flags calls into APIs Bun is missing, but not mentions in strings or comments', () => {
    const { findings } = verifier.auditSources([
      {
        path: 'crypto.ts',
        source: "import crypto from 'node:crypto';\n\ncrypto.setFips(true);\n",
      },
      {
        path: 'tls.ts',
        source:
          "import tls from 'node:tls';\n// tls.createSecurePair is gone\nconst m = 'createSecurePair';\n",
      },
      { path: 'proc.ts', source: "const b = process.binding('fs');\n" },
      { path: 'unimported.ts', source: 'setFips(true);\n' },
    ]);
    expect(
      findings
        .filter((finding) => finding.kind === 'missing-api')
        .map((finding) => [finding.path, finding.line, finding.message]),
    ).toEqual([
      ['crypto.ts', 3, 'node:crypto setFips is not implemented by Bun and throws when called.'],
      ['proc.ts', 1, 'node:process binding is not implemented by Bun and throws when called.'],
    ]);
  });

  it('accepts a custom matrix', () => {
    const custom = new BunCompatibilityVerifier({
      matrix: { 'node:fs': { support: 'missing' } },
      missingApis: [],
    });
    expect(custom.auditSources([{ path: 'a.ts', source: "import 'node:fs';" }]).findings).toEqual([
      expect.objectContaining({
        kind: 'missing-builtin',
        message: 'node:fs is not implemented by Bun.',
      }),
    ]);
  });
});

describe('BunCompatibilityVerifier.verify', () => {
  it('this repository is compatible with Bun', () => {
    const report = verifier.verify({
      packageJson: PACKAGE_JSON,
      files: [{ path: 'src/tls.ts', source: readFileSync('src/tls.ts', 'utf8') }],
    });
    expect(report.ok).toBe(true);
    expect(report.counts.error).toBe(0);
  });

  it('fails on errors, and on warnings in strict mode', () => {
    const files = [{ path: 'a.ts', source: "import 'node:trace_events';" }];
    expect(verifier.verify({ files }).ok).toBe(false);

    const warnOnly = { packageJson: { engines: { bun: '1' } }, files: [] };
    expect(verifier.verify(warnOnly).ok).toBe(true);
    expect(new BunCompatibilityVerifier({ strict: true }).verify(warnOnly)).toMatchObject({
      ok: false,
      counts: { error: 0, warning: 1, info: 0 },
    });
  });

  it('renders a readable report', () => {
    const text = renderBunReport(
      verifier.verify({
        packageJson: { exports: './index.js' },
        files: [
          { path: 'a.ts', source: "import 'node:crypto';\nimport 'node:fs';\nimport 'node:repl';" },
        ],
      }),
    );
    expect(text).toContain('Built-ins: 3 imported, 1 fully supported by Bun.');
    expect(text).toContain('partial  node:crypto (1 files)');
    expect(text).toContain('error   a.ts:3  node:repl is not implemented by Bun.');
    expect(text).toContain('info    package.json  engines has no "bun" range');
    expect(text).not.toContain('node:crypto is partially implemented');
    expect(text).toMatch(/1 errors, 0 warnings, \d+ info — NOT compatible with Bun\.\n$/);

    const empty = renderBunReport(verifier.verify({ files: [] }));
    expect(empty).toBe(
      'Bun runtime compatibility\n\nBuilt-ins: 0 imported, 0 fully supported by Bun.\n\n0 errors, 0 warnings, 0 info — compatible with Bun.\n',
    );
  });

  it('keeps the matrix in node: form', () => {
    expect(Object.keys(BUN_NODE_COMPAT).every((key) => key.startsWith('node:'))).toBe(true);
  });
});

describe('compile harness', () => {
  it('plans one bun build --compile per release target', () => {
    expect(Object.keys(BUN_COMPILE_TARGETS)).toEqual(['linux-x64', 'darwin-arm64', 'windows-x64']);
    expect(planBunCompile('linux-x64')).toEqual({
      target: 'linux-x64',
      bunTarget: 'bun-linux-x64',
      outfile: 'release/stellar-toml-lint-bun-linux-x64',
      args: [
        'build',
        'dist/cli.js',
        '--compile',
        '--target=bun-linux-x64',
        '--minify',
        '--outfile',
        'release/stellar-toml-lint-bun-linux-x64',
      ],
    });
    expect(
      planBunCompile('windows-x64', { entry: 'src/cli.ts', outDir: 'out', minify: false }).args,
    ).toEqual([
      'build',
      'src/cli.ts',
      '--compile',
      '--target=bun-windows-x64',
      '--outfile',
      'out/stellar-toml-lint-bun-windows-x64.exe',
    ]);
    expect(() => planBunCompile('solaris-sparc')).toThrow(/Unknown Bun target "solaris-sparc"/);
  });

  it('detects Bun, and treats a missing or broken bun as absent', async () => {
    const answer =
      (result: Awaited<ReturnType<CommandRunner>> | Error): CommandRunner =>
      async () => {
        if (result instanceof Error) throw result;
        return result;
      };
    expect(await detectBun(answer({ code: 0, stdout: '1.2.3\n', stderr: '' }))).toBe('1.2.3');
    expect(await detectBun(answer({ code: 1, stdout: '1.2.3', stderr: '' }))).toBeNull();
    expect(await detectBun(answer({ code: 0, stdout: 'garbage', stderr: '' }))).toBeNull();
    expect(
      await detectBun(answer(Object.assign(new Error('spawn bun ENOENT'), { code: 'ENOENT' }))),
    ).toBeNull();
  });

  it('runs real commands and reports a missing executable as absent', async () => {
    const run = nodeCommandRunner();
    const ok = await run(process.execPath, ['-e', 'process.stdout.write("hi")']);
    expect(ok).toEqual({ code: 0, stdout: 'hi', stderr: '' });
    const failed = await run(process.execPath, ['-e', 'process.exit(3)']);
    expect(failed.code).toBe(3);
    await expect(run('stellar-toml-lint-no-such-binary', [])).rejects.toThrow(/ENOENT/);
    // On a Node-only machine this is null; with Bun installed it is a version.
    const version = await detectBun();
    expect(version === null || /^\d+\.\d+\.\d+/.test(version)).toBe(true);
  });

  it('benchmarks startup latency and size with injected clocks', async () => {
    const times = [0, 30, 100, 110, 200, 220, 300, 340];
    const calls: string[][] = [];
    const result = await benchmarkBinary('./bin', {
      runs: 4,
      run: async (command, args) => {
        calls.push([command, ...args]);
        return { code: 0, stdout: '0.1.0', stderr: '' };
      },
      now: () => times.shift() as number,
      sizeOf: async () => 1234,
    });
    expect(calls).toHaveLength(4);
    expect(calls[0]).toEqual(['./bin', '--version']);
    // Samples: 30, 10, 20, 40 → median of 20 and 30.
    expect(result).toEqual({
      binary: './bin',
      sizeBytes: 1234,
      runs: 4,
      startupMs: { median: 25, min: 10, max: 40 },
    });
  });

  it('benchmarks a real executable with the default runner, clock and stat', async () => {
    const result = await benchmarkBinary(process.execPath, { runs: 1 });
    expect(result.runs).toBe(1);
    expect(result.sizeBytes).toBeGreaterThan(0);
    expect(result.startupMs.median).toBeGreaterThan(0);
    expect(result.startupMs.median).toBe(result.startupMs.min);
  });

  it('defaults to five runs', async () => {
    let calls = 0;
    const result = await benchmarkBinary('./bin', {
      run: async () => {
        calls++;
        return { code: 0, stdout: '', stderr: '' };
      },
      sizeOf: async () => 1,
    });
    expect(calls).toBe(5);
    expect(result.runs).toBe(5);
  });

  it('fails a benchmark whose binary does not start cleanly', async () => {
    await expect(
      benchmarkBinary('./bin', {
        runs: 0,
        run: async () => ({ code: 127, stdout: '', stderr: 'boom\n' }),
        sizeOf: async () => 0,
      }),
    ).rejects.toThrow('./bin --version exited with 127: boom');
  });
});

describe('audit-bun-compat CLI and the Bun smoke shim', () => {
  const built = (args: string[]) =>
    spawnSync(process.execPath, ['dist/cli.js', ...args], { encoding: 'utf8' });

  it('audits this repository and exits 0', () => {
    const run = built(['audit-bun-compat']);
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain('compatible with Bun.');
    const json = JSON.parse(built(['audit-bun-compat', '--json']).stdout);
    expect(json.ok).toBe(true);
    expect(json.builtins.length).toBeGreaterThan(0);
  });

  it('exits 1 on an incompatible package, scanning dist when src is absent', () => {
    const root = mkdtempSync(join(tmpdir(), 'bun-compat-'));
    writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'x', exports: './index.js' }));
    mkdirSync(join(root, 'dist', 'nested'), { recursive: true });
    mkdirSync(join(root, 'dist', 'node_modules'), { recursive: true });
    writeFileSync(join(root, 'dist', 'nested', 'repl.js'), "import 'node:repl';\n");
    writeFileSync(join(root, 'dist', 'nested', 'repl.test.js'), "import 'node:trace_events';\n");
    writeFileSync(join(root, 'dist', 'node_modules', 'dep.js'), "import 'node:trace_events';\n");
    writeFileSync(join(root, 'dist', 'types.d.ts'), "import 'node:trace_events';\n");
    const run = built(['audit-bun-compat', '--root', root, '--strict']);
    expect(run.status).toBe(1);
    expect(run.stdout).toContain('dist/nested/repl.js:1  node:repl is not implemented by Bun.');
    expect(run.stdout).not.toContain('trace_events');
  });

  it('exits 2 on bad usage or an unreadable root', () => {
    const bad = built(['audit-bun-compat', '--nope']);
    expect(bad.status).toBe(2);
    expect(bad.stderr).toContain('Usage: stellar-toml-lint audit-bun-compat');
    const missing = built(['audit-bun-compat', '--root', join(tmpdir(), 'no-such-dir-xyz')]);
    expect(missing.status).toBe(2);
  });

  it('the smoke shim passes under Node (zero regression for Node >= 20)', () => {
    const run = spawnSync(process.execPath, ['scripts/bun-smoke-test.mjs'], { encoding: 'utf8' });
    expect(run.status, run.stdout).toBe(0);
    expect(run.stdout).toContain(`6/6 passed on node ${process.versions.node}`);
  });

  it('the compile harness skips cleanly when bun is not on PATH', () => {
    const run = spawnSync(
      process.execPath,
      ['scripts/build-bun-binary.mjs', '--target', 'linux-x64'],
      {
        encoding: 'utf8',
        env: { ...process.env, PATH: '' },
      },
    );
    expect(run.status).toBe(0);
    expect(run.stdout).toContain('bun: not found on PATH — skipping compile.');
    expect(run.stdout).toContain('--target=bun-linux-x64');
    const unknown = spawnSync(
      process.execPath,
      ['scripts/build-bun-binary.mjs', '--target', 'nope'],
      {
        encoding: 'utf8',
      },
    );
    expect(unknown.status).toBe(2);
  });
});
