import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';

// Several tests start many CLI processes at once; give them room on a busy machine.
vi.setConfig({ testTimeout: 120_000, hookTimeout: 60_000 });

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', 'dist', 'cli.js');

let dir: string;
const servers: Server[] = [];

async function cli(
  args: string[],
  cwd = dir,
): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await run('node', [CLI, ...args], {
      cwd,
      env: { ...process.env, NO_COLOR: '1' },
      maxBuffer: 8 * 1024 * 1024,
    });
    return { code: 0, stdout, stderr };
  } catch (error) {
    const e = error as { code?: number; stdout?: string; stderr?: string };
    return { code: e.code ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

async function serve(
  handler: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<string> {
  const server = createServer(handler);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

const BODY_A = 'VERSION = "2.0.0"\nSIGNING_KEY = "GAAA"\n';
const BODY_B = 'VERSION = "2.0.0"\nSIGNING_KEY = "GBBB"\n';
const CACHE = { 'cache-control': 'public, max-age=300', etag: '"v1"' };

const BAD_TOML = `VERSION = "2.0.0"
NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"
TRANSFER_SERVER = "http://anchor.example.org"
`;

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), 'enterprise-cli-'));
  await writeFile(join(dir, 'bad.toml'), BAD_TOML);
  await writeFile(
    join(dir, 'stale.toml'),
    `NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"\n# stellar-toml-lint-disable-next-line general/version\nA = 1\n# stellar-toml-lint-disable\n`,
  );
  await writeFile(
    join(dir, 'clean.toml'),
    'NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"\n',
  );
  await writeFile(
    join(dir, 'hosts.toml'),
    `NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"\nTRANSFER_SERVER_SEP0024 = "https://sep24.anchor.test/sep24"\nWEB_AUTH_ENDPOINT = "https://auth.anchor.test/auth"\n`,
  );
  await writeFile(
    join(dir, 'report.json'),
    JSON.stringify({
      file: 'a.toml',
      diagnostics: [
        {
          rule: 'security/secret-stellar-seed',
          severity: 'error',
          position: { line: 2, column: 1 },
        },
      ],
      checks: [{ id: 'audit-ciphers', status: 'pass', detail: 'TLS 1.3 only' }],
    }),
  );
  await writeFile(
    join(dir, 'clean-report.json'),
    JSON.stringify({ file: 'ok.toml', diagnostics: [] }),
  );
});

afterAll(async () => {
  for (const s of servers) s.close();
  await rm(dir, { recursive: true, force: true });
});

describe('audit-config', () => {
  it('traces a layer that silences a security rule and exits 1', async () => {
    const { code, stdout } = await cli([
      'audit-config',
      '--preset',
      'anchor-sep24',
      '--off',
      'security/secret-stellar-seed',
    ]);
    expect(code).toBe(1);
    expect(stdout).toContain('Rule configuration trace');
    expect(stdout).toContain('security/secret-stellar-seed: error -> command line=off => off');
    expect(stdout).toContain('[error] command line turns off security/secret-stellar-seed');
  });

  it('exits 0 for a clean setup and reads .stellartomlrc.json from the working directory', async () => {
    await writeFile(
      join(dir, '.stellartomlrc.json'),
      JSON.stringify({ rules: { 'general/version': 'error' } }),
    );
    const { code, stdout } = await cli(['audit-config', '--warn', 'general/unknown-field']);
    expect(code).toBe(0);
    expect(stdout).toContain('general/version: warning -> .stellartomlrc.json=error => error');
    expect(stdout).toContain('general/unknown-field: info -> command line=warning => warning');
    await rm(join(dir, '.stellartomlrc.json'));
  });

  it('reports unknown rule ids as warnings, and --strict turns them into a failing exit', async () => {
    const { code, stdout } = await cli(['audit-config', '--error', 'general/versoin']);
    expect(code).toBe(0);
    expect(stdout).toContain('"general/versoin", which is not a rule');
    expect((await cli(['audit-config', '--error', 'general/versoin', '--strict'])).code).toBe(1);
  });

  it('reports unused disable directives with file, line and column', async () => {
    const { code, stdout } = await cli(['audit-config', '--unused-disables', 'stale.toml']);
    expect(code).toBe(0);
    expect(stdout).toContain('stale.toml:2:3');
    expect(stdout).toContain(
      'unused disable-next-line directive: general/version reports nothing on lines 3-3',
    );
    expect(stdout).toContain('stale.toml:4:3');
    expect(stdout).toContain('[warning]');
    const strict = await cli([
      'audit-config',
      '--report-unused-disable-directives',
      '--strict',
      'stale.toml',
    ]);
    expect(strict.code).toBe(1);
  });

  it('profiles rules and prints JSON on request', async () => {
    const text = await cli(['audit-config', '--profile-rules', '--slow-ms', '1000', 'clean.toml']);
    expect(text.code).toBe(0);
    expect(text.stdout).toContain('Rule profile');
    expect(text.stdout).toMatch(/1 file\(s\)/);
    const json = await cli([
      'audit-config',
      '--profile-rules',
      '--unused-disables',
      '--format',
      'json',
      'stale.toml',
    ]);
    const parsed = JSON.parse(json.stdout);
    expect(parsed.trace.resolutions.length).toBeGreaterThan(50);
    expect(parsed.profile.files).toBe(1);
    expect(parsed.directives[0].file).toBe('stale.toml');
    expect((await cli(['audit-config', '--json'])).stdout.startsWith('{')).toBe(true);
  });

  it('flags a policy pack that reuses a built-in rule id', async () => {
    await writeFile(
      join(dir, 'policy.json'),
      JSON.stringify({
        version: '1',
        name: 'acme',
        rules: [
          {
            id: 'security/secret-stellar-seed',
            description: 'd',
            severity: 'info',
            match: { jsonPath: '$.A' },
            message: 'm',
          },
        ],
      }),
    );
    const { code, stdout } = await cli(['audit-config', '--policy', 'policy.json']);
    expect(code).toBe(1);
    expect(stdout).toContain(
      'policy "acme" defines a rule with the id of built-in security/secret-stellar-seed',
    );
  });

  it('exits 2 for usage errors and unreadable inputs', async () => {
    await writeFile(join(dir, 'broken.json'), '{ nope');
    await writeFile(
      join(dir, 'badvalue.json'),
      JSON.stringify({ rules: { 'general/version': 'loud' } }),
    );
    await writeFile(join(dir, 'badrules.json'), JSON.stringify({ rules: [] }));
    const results = await Promise.all([
      cli(['audit-config', '--nope']),
      cli(['audit-config', '--format', 'xml']),
      cli(['audit-config', '--slow-ms', 'x']),
      cli(['audit-config', '--preset', 'nonexistent']),
      cli(['audit-config', '--config', 'broken.json']),
      cli(['audit-config', '--config', 'badvalue.json']),
      cli(['audit-config', '--config', 'badrules.json']),
      cli(['audit-config', '--config', 'missing.json']),
      cli(['audit-config', '--unused-disables', 'no-such-file.toml']),
      cli(['audit-config', '--policy', 'no-such-policy.json']),
    ]);
    for (const r of results) expect(r.code).toBe(2);
    expect(results[0]!.stderr).toContain('Unknown option --nope for audit-config');
    expect(results[1]!.stderr).toContain('Unknown format xml for audit-config');
    expect(results[2]!.stderr).toContain('--slow-ms expects a non-negative number');
    expect(results[5]!.stderr).toContain('must be off, error, warning or info');
    expect(results[6]!.stderr).toContain('"rules" must be an object');
  });
});

describe('compliance-evidence', () => {
  it('writes a Markdown packet, hashes the input, and exits 1 when a control fails', async () => {
    const { code, stdout } = await cli([
      'compliance-evidence',
      '--input',
      'report.json',
      '--timestamp',
      '2026-12-17T10:00:00Z',
    ]);
    expect(code).toBe(1);
    expect(stdout).toContain('# Compliance evidence packet');
    expect(stdout).toContain('Generated: 2026-12-17T10:00:00Z');
    expect(stdout).toMatch(/Artifact SHA-256: `[0-9a-f]{64}`/);
    expect(stdout).toContain('### CC6.1 ❌ FAIL');
    expect(stdout).toContain('a.toml:2:1');
    expect(stdout).toContain('TLS 1.3 only');
  });

  it('filters by framework and prints JSON', async () => {
    const { code, stdout } = await cli([
      'compliance-evidence',
      '--input',
      'clean-report.json',
      '--framework',
      'iso27001',
      '--format',
      'json',
    ]);
    expect(code).toBe(0);
    const packet = JSON.parse(stdout);
    expect(packet.frameworks).toEqual(['iso27001']);
    expect(packet.verdicts.every((v: { framework: string }) => v.framework === 'iso27001')).toBe(
      true,
    );
    expect(packet.summary.fail).toBe(0);
    expect(packet.artifact.name).toBe('clean-report.json');
  });

  it('exits 2 for usage errors and for input that is not a report', async () => {
    await writeFile(join(dir, 'garbage.json'), '{ nope');
    await writeFile(join(dir, 'notreport.json'), JSON.stringify({ hello: 1 }));
    await writeFile(
      join(dir, 'baddiag.json'),
      JSON.stringify({ diagnostics: [{ rule: 5, severity: 'error' }] }),
    );
    await writeFile(
      join(dir, 'badsev.json'),
      JSON.stringify({ diagnostics: [{ rule: 'a', severity: 'fatal' }] }),
    );
    await writeFile(
      join(dir, 'badcheck.json'),
      JSON.stringify({ diagnostics: [], checks: [{ id: 'x', status: 'maybe' }] }),
    );
    const results = await Promise.all([
      cli(['compliance-evidence']),
      cli(['compliance-evidence', '--input', 'garbage.json']),
      cli(['compliance-evidence', '--input', 'notreport.json']),
      cli(['compliance-evidence', '--input', 'baddiag.json']),
      cli(['compliance-evidence', '--input', 'badsev.json']),
      cli(['compliance-evidence', '--input', 'badcheck.json']),
      cli(['compliance-evidence', '--input', 'clean-report.json', '--framework', 'hipaa']),
      cli(['compliance-evidence', '--input', 'clean-report.json', '--timestamp', 'yesterday']),
      cli(['compliance-evidence', '--input', 'clean-report.json', '--format', 'xml']),
      cli(['compliance-evidence', '--input', 'clean-report.json', '--nope']),
      cli(['compliance-evidence', '--input', 'missing.json']),
    ]);
    for (const r of results) expect(r.code).toBe(2);
    expect(results[0]!.stderr).toContain('Usage: stellar-toml-lint compliance-evidence');
    expect(results[2]!.stderr).toContain('no "diagnostics" array');
    expect(results[3]!.stderr).toContain('diagnostics[0] needs a "rule"');
    expect(results[5]!.stderr).toContain('checks[0] needs an "id"');
    expect(results[6]!.stderr).toContain('Unknown framework "hipaa"');
    expect(results[7]!.stderr).toContain('--timestamp must be an ISO 8601');
  });
});

describe('--format compliance-matrix', () => {
  it('writes an evidence packet for a linted file, hashed from its source', async () => {
    const { code, stdout } = await cli(['--format', 'compliance-matrix', 'bad.toml']);
    expect(code).toBe(1);
    expect(stdout).toContain('# Compliance evidence packet');
    expect(stdout).toContain('Artifact: `bad.toml`');
    expect(stdout).toMatch(/Artifact SHA-256: `[0-9a-f]{64}`/);
    expect(stdout).toContain('### A.8.20 ❌ FAIL');
    expect(stdout).toContain('bad.toml:3:');
  });

  it('honours --framework, and rejects it without the format or with a bad name', async () => {
    const soc = await cli(['--format', 'compliance-matrix', '--framework', 'soc2', 'clean.toml']);
    expect(soc.stdout).toContain('## SOC 2 Trust Services Criteria');
    expect(soc.stdout).not.toContain('## ISO/IEC 27001');
    const alone = await cli(['--framework', 'soc2', 'clean.toml']);
    expect(alone.code).toBe(2);
    expect(alone.stderr).toContain('--framework only applies with --format compliance-matrix');
    expect(
      (await cli(['--format', 'compliance-matrix', '--framework', 'hipaa', 'clean.toml'])).code,
    ).toBe(2);
  });

  it('is described in --help', async () => {
    const { stdout } = await cli(['--help']);
    for (const text of [
      'compliance-matrix',
      '--framework <list>',
      'audit-config',
      'compliance-evidence',
      'audit-cdn-cache',
      'audit-split-dns',
    ]) {
      expect(stdout).toContain(text);
    }
  });
});

describe('audit-cdn-cache', () => {
  it('reports coherent endpoints and sends the Host header to an edge', async () => {
    const hosts: string[] = [];
    const origin = await serve((_req, res) => {
      res.writeHead(200, CACHE).end(BODY_A);
    });
    const edge = await serve((req, res) => {
      hosts.push(String(req.headers.host));
      if (req.headers['if-none-match'] !== undefined) return void res.writeHead(304, CACHE).end();
      res.writeHead(200, CACHE).end(BODY_A);
    });
    const { code, stdout } = await cli([
      'audit-cdn-cache',
      '--domain',
      origin,
      '--edge-urls',
      `${edge}/.well-known/stellar.toml`,
      '--edge-host',
      'anchor.example',
      '--timeout',
      '5000',
    ]);
    expect(code).toBe(0);
    expect(stdout).toContain('All answering endpoints serve the same file.');
    expect(stdout).toMatch(/public\s+200/);
    expect(hosts).toContain('anchor.example');
  });

  it('exits 1 and prints JSON when an edge serves a different file', async () => {
    const fresh = await serve((_req, res) => {
      res
        .writeHead(200, { ...CACHE, 'last-modified': 'Wed, 16 Dec 2026 12:00:00 GMT' })
        .end(BODY_B);
    });
    const stale = await serve((req, res) => {
      if (req.headers['if-none-match'] !== undefined) return void res.writeHead(304, CACHE).end();
      res
        .writeHead(200, { ...CACHE, 'last-modified': 'Wed, 16 Dec 2026 10:00:00 GMT' })
        .end(BODY_A);
    });
    const { code, stdout } = await cli([
      'audit-cdn-cache',
      '--domain',
      fresh,
      '--edge-urls',
      `${stale}/.well-known/stellar.toml`,
      '--format',
      'json',
      '--max-ttl',
      '600',
      '--concurrency',
      '2',
    ]);
    expect(code).toBe(1);
    const report = JSON.parse(stdout);
    expect(report.coherent).toBe(false);
    expect(report.findings.map((f: { id: string }) => f.id)).toContain('split-brain');
    expect(report.probes).toHaveLength(2);
  });

  it('exits 2 for usage errors and unsafe URLs, without any request', async () => {
    const results = await Promise.all([
      cli(['audit-cdn-cache']),
      cli(['audit-cdn-cache', '--nope']),
      cli(['audit-cdn-cache', '--domain', 'example.org', '--timeout', '0']),
      cli(['audit-cdn-cache', '--domain', 'example.org', '--format', 'xml']),
      cli(['audit-cdn-cache', '--domain', 'http://example.org']),
      cli(['audit-cdn-cache', '--domain', 'example.org', '--edge-urls', 'http://203.0.113.9/x']),
      cli(['audit-cdn-cache', '--domain', 'https://user:pw@example.org']),
    ]);
    for (const r of results) expect(r.code).toBe(2);
    expect(results[0]!.stderr).toContain('Usage: stellar-toml-lint audit-cdn-cache');
    expect(results[2]!.stderr).toContain('--timeout expects a positive whole number');
    expect(results[4]!.stderr).toContain('must use https');
    expect(results[6]!.stderr).toContain('credentials');
  });

  it('names duplicate edge hosts apart', async () => {
    const origin = await serve((_req, res) => void res.writeHead(200, CACHE).end(BODY_A));
    const { stdout } = await cli([
      'audit-cdn-cache',
      '--domain',
      origin,
      '--edge-urls',
      `${origin}/.well-known/stellar.toml,${origin}/.well-known/stellar.toml`,
      '--json',
    ]);
    const names = JSON.parse(stdout).probes.map((p: { target: { name: string } }) => p.target.name);
    expect(names[0]).toBe('public');
    expect(new Set(names).size).toBe(3);
    expect(names[2]).toMatch(/#2$/);
  });
});

describe('audit-split-dns', () => {
  /** A DoH endpoint that answers A queries from a fixed table. */
  const doh = (a: string[]) =>
    serve((req, res) => {
      const url = new URL(req.url ?? '/', 'http://x');
      const type = url.searchParams.get('type');
      const answers = type === 'A' ? a.map((data) => ({ type: 1, data, TTL: 300 })) : [];
      res
        .writeHead(200, { 'content-type': 'application/dns-json' })
        .end(JSON.stringify({ Status: 0, Answer: answers }));
    });

  it('exits 0 when the public resolvers agree', async () => {
    const one = await doh(['93.184.216.34']);
    const two = await doh(['93.184.216.34']);
    const { code, stdout } = await cli([
      'audit-split-dns',
      '--file',
      'hosts.toml',
      '--no-system',
      '--doh',
      `one=${one}/dns`,
      '--doh',
      `two=${two}/dns`,
    ]);
    expect(code).toBe(0);
    expect(stdout).toContain('Split-horizon DNS comparison');
    expect(stdout).toContain('sep24.anchor.test  (TRANSFER_SERVER_SEP0024, SEP-24)');
    expect(stdout).toContain('auth.anchor.test  (WEB_AUTH_ENDPOINT, SEP-10)');
    expect(stdout).toContain('No inconsistencies found.');
  });

  it('exits 1 and prints JSON when a public resolver returns a private address', async () => {
    const good = await doh(['93.184.216.34']);
    const leaky = await doh(['10.0.4.17']);
    const { code, stdout } = await cli([
      'audit-split-dns',
      '--file',
      'hosts.toml',
      '--no-system',
      '--doh',
      `good=${good}/dns`,
      '--doh',
      `${leaky}/dns`,
      '--ttl-skew',
      '10',
      '--format',
      'json',
    ]);
    expect(code).toBe(1);
    const report = JSON.parse(stdout);
    const found = report.findings.filter(
      (f: { id: string }) => f.id === 'private-on-public-resolver',
    );
    expect(found.map((f: { sep: string }) => f.sep).sort()).toEqual(['SEP-10', 'SEP-24']);
    expect(found.every((f: { severity: string }) => f.severity === 'error')).toBe(true);
    expect(report.resolvers[0]).toBe('good');
    expect(report.resolvers[1]).toMatch(/^127\.0\.0\.1:\d+$/);
  });

  it('checks an explicit --host and keeps the toml hosts optional', async () => {
    const one = await doh(['93.184.216.34']);
    const two = await doh(['198.41.0.4']);
    const { code, stdout } = await cli([
      'audit-split-dns',
      '--host',
      'Extra.Example.Test',
      '--no-system',
      '--doh',
      `${one}/dns`,
      '--doh',
      `${two}/dns`,
    ]);
    expect(code).toBe(0);
    expect(stdout).toContain('extra.example.test  (--host, n/a)');
    expect(stdout).toContain('address-divergence');
  });

  it('exits 2 for usage errors and unusable setups', async () => {
    const results = await Promise.all([
      cli(['audit-split-dns']),
      cli(['audit-split-dns', '--nope']),
      cli(['audit-split-dns', '--host', 'x.test', '--ttl-skew', '0']),
      cli(['audit-split-dns', '--host', 'x.test', '--format', 'xml']),
      cli([
        'audit-split-dns',
        '--host',
        'x.test',
        '--no-system',
        '--doh',
        'http://127.0.0.1:9/dns',
      ]),
      cli([
        'audit-split-dns',
        '--host',
        'x.test',
        '--no-system',
        '--doh',
        'http://203.0.113.9/dns',
        '--doh',
        'http://203.0.113.10/dns',
      ]),
      cli(['audit-split-dns', '--file', 'no-such.toml']),
    ]);
    for (const r of results) expect(r.code).toBe(2);
    expect(results[0]!.stderr).toContain('Usage: stellar-toml-lint audit-split-dns');
    expect(results[4]!.stderr).toContain('at least two resolvers');
    expect(results[5]!.stderr).toContain('must use https');
  });
});
