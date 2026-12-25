import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { execFile, spawn } from 'node:child_process';
import { createServer } from 'node:http';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', 'dist', 'cli.js');
const fixture = (name: string): string => join(here, 'fixtures', name);

/** Runs the built CLI in `cwd`, capturing the exit code instead of throwing. */
async function cli(
  args: string[],
  cwd = process.cwd(),
): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await run('node', [CLI, ...args], {
      cwd,
      env: { ...process.env, NO_COLOR: '1' },
    });
    return { code: 0, stdout, stderr };
  } catch (error) {
    const e = error as { code?: number; stdout?: string; stderr?: string };
    return { code: e.code ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'cli-analytics-'));
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

// These exercise the built artifact, so they depend on `npm run build`.
describe('spec-matrix', () => {
  it('prints every minor transition by default', async () => {
    const { code, stdout } = await cli(['spec-matrix']);
    expect(code).toBe(0);
    expect(stdout).toContain('SEP-1 2.0.0 -> 2.1.0');
    expect(stdout).toContain('SEP-1 2.6.0 -> 2.7.0');
  });

  it('compares two revisions in every format', async () => {
    const text = await cli(['spec-matrix', '--compare', '2.0.0..2.6.0']);
    expect(text.code).toBe(0);
    expect(text.stdout).toContain('ANCHOR_QUOTE_SERVER (2.4.0)');
    expect(text.stdout).toContain('AUTH_SERVER (2.3.0)');
    expect(text.stdout).not.toContain('WEB_AUTH_FOR_CONTRACTS_ENDPOINT');

    const json = await cli(['spec-matrix', '--compare', '2.0.0..2.6.0', '--format', 'json']);
    const [matrix] = JSON.parse(json.stdout);
    expect(matrix.added.map((c: { field: string }) => c.field)).toContain('HORIZON_URL');

    const markdown = await cli([
      'spec-matrix',
      '--compare',
      '2.0.0..2.6.0',
      '--format',
      'markdown',
    ]);
    expect(markdown.stdout).toContain('| Revision | Added | Modified | Deprecated |');
  });

  it('rejects bad ranges and formats with a usage error', async () => {
    expect((await cli(['spec-matrix', '--compare', '2.0.0'])).code).toBe(2);
    expect((await cli(['spec-matrix', '--compare', '2.0.0..2.6.1'])).stderr).toContain(
      'Unknown SEP-1 revision',
    );
    expect((await cli(['spec-matrix', '--format', 'xml'])).code).toBe(2);
  });

  it('checks a stellar.toml against its declared VERSION', async () => {
    const leaky = join(dir, 'leaky.toml');
    await writeFile(leaky, 'VERSION="2.0.0"\nANCHOR_QUOTE_SERVER="https://q.example.com"\n');
    const bad = await cli(['spec-matrix', '--check', leaky]);
    expect(bad.code).toBe(1);
    expect(bad.stdout).toContain('ANCHOR_QUOTE_SERVER was introduced in SEP-1 2.4.0');
    expect(bad.stdout).toContain('Suggested: VERSION="2.4.0"');

    const json = await cli(['spec-matrix', '--check', leaky, '--format', 'json']);
    expect(JSON.parse(json.stdout).suggestedVersion).toBe('2.4.0');

    const fine = join(dir, 'fine.toml');
    await writeFile(fine, 'VERSION="2.4.0"\nANCHOR_QUOTE_SERVER="https://q.example.com"\n');
    const ok = await cli(['spec-matrix', '--check', fine]);
    expect(ok.code).toBe(0);
    expect(ok.stdout).not.toContain('Suggested');
  });

  it('surfaces forward leakage from a normal lint run', async () => {
    const leaky = join(dir, 'leaky.toml');
    await writeFile(leaky, 'VERSION="2.0.0"\nANCHOR_QUOTE_SERVER="https://q.example.com"\n');
    expect((await cli([leaky])).stdout).toContain('general/version-forward-leak');
  });
});

describe('--snapshot and --update-snapshots', () => {
  let toml: string;
  beforeEach(async () => {
    toml = join(dir, 'stellar.toml');
    await cp(fixture('broken.toml'), toml);
  });

  it('needs a baseline before it can compare', async () => {
    const result = await cli(['--snapshot', 'baseline.json', 'stellar.toml'], dir);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain('--update-snapshots');
  });

  it('accepts a baseline, fails on a new finding and reports resolved ones as stale', async () => {
    const update = await cli(
      ['--update-snapshots', '--snapshot', 'baseline.json', 'stellar.toml'],
      dir,
    );
    expect(update.code).toBe(0);
    expect(update.stderr).toContain('Created snapshot baseline.json');
    const saved = await readFile(join(dir, 'baseline.json'), 'utf8');
    expect(saved).toContain('"stellar.toml"');
    expect(saved).not.toContain(dir);
    expect(saved).not.toContain('\\\\');

    // The file is full of errors, yet a matching baseline passes.
    const plain = await cli(['stellar.toml'], dir);
    expect(plain.code).toBe(1);
    const match = await cli(['--snapshot', 'baseline.json', 'stellar.toml'], dir);
    expect(match.code).toBe(0);
    expect(match.stderr).toContain('matches');

    const original = await readFile(toml, 'utf8');
    await writeFile(toml, `${original}\nANCHOR_QUOTE_SERVER="http://insecure.example.com"\n`);
    const regression = await cli(['--snapshot', 'baseline.json', 'stellar.toml'], dir);
    expect(regression.code).toBe(1);
    expect(regression.stderr).toContain('New findings not in baseline.json');
    expect(regression.stderr).toContain('@@');

    await writeFile(toml, original);
    const baseline = JSON.parse(saved);
    baseline.files['stellar.toml'].push({
      line: 1,
      column: 1,
      rule: 'gone/finding',
      severity: 'warning',
      anchor: '',
      message: 'fixed since',
    });
    await writeFile(join(dir, 'baseline.json'), JSON.stringify(baseline));
    const stale = await cli(['--snapshot', 'baseline.json', 'stellar.toml'], dir);
    expect(stale.code).toBe(0);
    expect(stale.stderr).toContain('Stale snapshot entries');
  });

  it('writes .stellartoml-snapshots.json by default', async () => {
    const update = await cli(['--update-snapshots', 'stellar.toml'], dir);
    expect(update.code).toBe(0);
    expect(
      JSON.parse(await readFile(join(dir, '.stellartoml-snapshots.json'), 'utf8')).version,
    ).toBe(1);
    expect(
      (await cli(['--snapshot', '.stellartoml-snapshots.json', 'stellar.toml'], dir)).code,
    ).toBe(0);
  });

  it('requires a value for --snapshot', async () => {
    expect((await cli(['stellar.toml', '--snapshot'], dir)).code).toBe(2);
  });
});

describe('chaos-proxy', () => {
  let upstream: Server;
  let upstreamUrl: string;
  beforeEach(async () => {
    upstream = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('upstream ok');
    });
    await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', resolve));
    upstreamUrl = `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`;
  });
  afterEach(async () => {
    await new Promise<void>((resolve) => upstream.close(() => resolve()));
  });

  it('requires --upstream and --config and validates --port and --seed', async () => {
    expect((await cli(['chaos-proxy'])).code).toBe(2);
    const config = join(dir, 'faults.json');
    await writeFile(config, JSON.stringify({ rules: [] }));
    expect(
      (await cli(['chaos-proxy', '--upstream', upstreamUrl, '--config', config, '--port', '99999']))
        .code,
    ).toBe(2);
    expect(
      (await cli(['chaos-proxy', '--upstream', upstreamUrl, '--config', config, '--seed', 'x']))
        .code,
    ).toBe(2);
    await writeFile(config, JSON.stringify({ rules: [{ status: 200 }] }));
    const invalid = await cli(['chaos-proxy', '--upstream', upstreamUrl, '--config', config]);
    expect(invalid.code).toBe(2);
    expect(invalid.stderr).toContain('400-599');
  });

  it('serves on 127.0.0.1, injects the configured faults and shuts down on a signal', async () => {
    const config = join(dir, 'faults.json');
    await writeFile(
      config,
      JSON.stringify({ seed: 5, rules: [{ match: { path: '/down' }, status: 503 }] }),
    );
    const child = spawn(
      'node',
      [
        CLI,
        'chaos-proxy',
        '--upstream',
        upstreamUrl,
        '--config',
        config,
        '--port',
        '0',
        '--seed',
        '9',
      ],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    const exited = new Promise<number | null>((resolve) =>
      child.on('exit', (code) => resolve(code)),
    );
    try {
      const url = await new Promise<string>((resolve, reject) => {
        let out = '';
        child.stdout.on('data', (chunk: Buffer) => {
          out += chunk.toString();
          const match = /listening on (http:\/\/127\.0\.0\.1:\d+)/.exec(out);
          if (match?.[1]) resolve(match[1]);
        });
        child.on('exit', () => reject(new Error(`exited early: ${out}`)));
      });
      expect(await (await fetch(`${url}/fine`)).text()).toBe('upstream ok');
      expect((await fetch(`${url}/down`)).status).toBe(503);
      const metrics = (await (await fetch(`${url}/__chaos/metrics`)).json()) as {
        seed: number;
        faultsInjected: { status: number };
      };
      expect(metrics.seed).toBe(9);
      expect(metrics.faultsInjected.status).toBe(1);
    } finally {
      child.kill('SIGTERM');
    }
    await exited;
  });
});

describe('audit-zero-rtt', () => {
  it('requires a domain and a valid format', async () => {
    expect((await cli(['audit-zero-rtt'])).code).toBe(2);
    expect((await cli(['audit-zero-rtt', '--domain', 'a.example', '--format', 'xml'])).code).toBe(
      2,
    );
  });

  it('reports an unreachable domain without failing the build', async () => {
    const json = await cli([
      'audit-zero-rtt',
      '--domain',
      'localhost:1',
      '--format',
      'json',
      '--timeout',
      '1500',
    ]);
    expect(json.code).toBe(0);
    const report = JSON.parse(json.stdout);
    expect(report.diagnostics[0].rule).toBe('zero-rtt/unreachable');
    const text = await cli(['audit-zero-rtt', '--domain', 'localhost:1', '--timeout', '1500']);
    expect(text.stdout).toContain('TLS 1.3 0-RTT replay audit for localhost:1');
  });
});
