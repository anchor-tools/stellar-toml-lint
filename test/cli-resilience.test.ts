import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { createServer as createHttpServer } from 'node:http';
import type { IncomingMessage, Server as HttpServer, ServerResponse } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import type { AddressInfo, Server as NetServer } from 'node:net';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { gzipSync } from 'node:zlib';

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', 'dist', 'cli.js');

/** Runs the built CLI, capturing the exit code instead of throwing. */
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

const httpServers: HttpServer[] = [];
const netServers: NetServer[] = [];
let dir: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'cli-resilience-'));
});
afterEach(async () => {
  for (const s of httpServers.splice(0)) s.close();
  for (const s of netServers.splice(0)) s.close();
  await rm(dir, { recursive: true, force: true });
});

async function http(handler: (req: IncomingMessage, res: ServerResponse) => void): Promise<string> {
  const server = createHttpServer(handler);
  httpServers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

async function raw(response: string): Promise<{ port: number; url: string }> {
  const server = createNetServer((socket) => {
    socket.on('data', () => socket.end(response));
    socket.on('error', () => undefined);
  });
  netServers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  return { port, url: `http://127.0.0.1:${port}/x` };
}

// These exercise the built artifact, so they depend on `npm run build`.
describe('trace-redirects', () => {
  it('exits 2 with usage when --url is missing or an option is unknown', async () => {
    const missing = await cli(['trace-redirects']);
    expect(missing.code).toBe(2);
    expect(missing.stderr).toContain('Usage: stellar-toml-lint trace-redirects --url <url>');
    const unknown = await cli(['trace-redirects', '--bogus']);
    expect(unknown.code).toBe(2);
    expect(unknown.stderr).toContain('Unknown option --bogus for trace-redirects');
  });

  it('traces a clean redirect and recommends the direct URL', async () => {
    const base = await http((req, res) => {
      if (req.url === '/.well-known/stellar.toml') {
        res.writeHead(301, { location: '/stellar.toml', 'access-control-allow-origin': '*' });
        res.end();
      } else {
        res.writeHead(200, { 'access-control-allow-origin': '*' });
        res.end('VERSION="2.0.0"');
      }
    });
    const text = await cli(['trace-redirects', '--url', `${base}/.well-known/stellar.toml`]);
    expect(text.code).toBe(0);
    expect(text.stdout).toContain('1. [301]');
    expect(text.stdout).toContain(`Recommended canonical URL: ${base}/stellar.toml`);
    const json = await cli([
      'trace-redirects',
      '--url',
      `${base}/.well-known/stellar.toml`,
      '--format',
      'json',
    ]);
    expect(JSON.parse(json.stdout)).toMatchObject({
      ok: true,
      redirectCount: 1,
      recommendedUrl: `${base}/stellar.toml`,
    });
  });

  it('exits 1 on a redirect loop without following it', async () => {
    let hits = 0;
    const base = await http((req, res) => {
      hits++;
      res.writeHead(302, { location: req.url === '/a' ? '/b' : '/a' });
      res.end();
    });
    const result = await cli(['trace-redirects', '--url', `${base}/a`, '--json']);
    expect(result.code).toBe(1);
    expect(JSON.parse(result.stdout).findings.map((f: { rule: string }) => f.rule)).toContain(
      'redirect/loop',
    );
    expect(hits).toBe(2);
  });

  it('reports POST method mutation and credential leaks with the matching flags', async () => {
    const other = await http((_req, res) => {
      res.writeHead(200, { 'access-control-allow-origin': '*' });
      res.end();
    });
    const base = await http((_req, res) => {
      res.writeHead(302, { location: `${other}/final`, 'access-control-allow-origin': '*' });
      res.end();
    });
    const result = await cli([
      'trace-redirects',
      '--url',
      `${base}/pay`,
      '--method',
      'POST',
      '--authorization',
      '--max-hops',
      '5',
      '--origin',
      'https://wallet.example',
      '--timeout',
      '3000',
    ]);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain('redirect/method-mutation');
    expect(result.stdout).toContain('redirect/credential-leak');
  });

  it('rejects bad numeric and format values', async () => {
    const hops = await cli(['trace-redirects', '--url', 'http://127.0.0.1:1/', '--max-hops', '0']);
    expect(hops.code).toBe(2);
    expect(hops.stderr).toContain('--max-hops expects a positive integer');
    const format = await cli([
      'trace-redirects',
      '--url',
      'http://127.0.0.1:1/',
      '--format',
      'xml',
    ]);
    expect(format.code).toBe(2);
    expect(format.stderr).toContain('Unknown format xml for trace-redirects');
  });
});

describe('audit-http-framing', () => {
  it('exits 2 unless exactly one of --url and --file is given', async () => {
    const none = await cli(['audit-http-framing']);
    expect(none.code).toBe(2);
    expect(none.stderr).toContain('Usage: stellar-toml-lint audit-http-framing');
    const both = await cli(['audit-http-framing', '--url', 'http://x', '--file', 'y']);
    expect(both.code).toBe(2);
  });

  it('passes a well-framed chunked response', async () => {
    const { url } = await raw(
      'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n',
    );
    const result = await cli(['audit-http-framing', '--url', url]);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('OK');
    expect(result.stdout).toContain('chunked');
  });

  it('fails a Content-Length plus Transfer-Encoding response with the RFC code and a hint', async () => {
    const { url } = await raw(
      'HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n',
    );
    const result = await cli([
      'audit-http-framing',
      '--url',
      url,
      '--max-body-bytes',
      '4096',
      '--max-header-bytes',
      '4096',
      '--timeout',
      '3000',
    ]);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain('RFC9112-6.3-CL-AND-TE');
    expect(result.stdout).toContain('hint:');
    const json = await cli(['audit-http-framing', '--url', url, '--format', 'json']);
    expect(JSON.parse(json.stdout)[0].result.violations[0].code).toBe('RFC9112-6.3-CL-AND-TE');
  });

  it('audits every endpoint declared in a stellar.toml', async () => {
    const good = await raw('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok');
    const toml = join(dir, 'stellar.toml');
    await writeFile(toml, `VERSION = "2.0.0"\nTRANSFER_SERVER = "${good.url}"\n`);
    const result = await cli(['audit-http-framing', '--file', toml]);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('TRANSFER_SERVER');
  });

  it('exits 2 for an unreadable file and 1 for an unreachable endpoint', async () => {
    const missing = await cli(['audit-http-framing', '--file', join(dir, 'nope.toml')]);
    expect(missing.code).toBe(2);
    const refused = await cli([
      'audit-http-framing',
      '--url',
      'http://127.0.0.1:1/x',
      '--timeout',
      '2000',
    ]);
    expect(refused.code).toBe(1);
    expect(refused.stdout).toContain('ERROR');
  });

  it('rejects unknown options and bad values', async () => {
    const unknown = await cli(['audit-http-framing', '--nope']);
    expect(unknown.code).toBe(2);
    const bad = await cli(['audit-http-framing', '--url', 'http://x', '--timeout', 'abc']);
    expect(bad.code).toBe(2);
  });
});

describe('audit-compression', () => {
  const toml = Buffer.from('VERSION = "2.0.0"\n');

  it('exits 2 with usage when --url is missing or an option is unknown', async () => {
    const missing = await cli(['audit-compression']);
    expect(missing.code).toBe(2);
    expect(missing.stderr).toContain('Usage: stellar-toml-lint audit-compression --url <url>');
    const unknown = await cli(['audit-compression', '--nope']);
    expect(unknown.code).toBe(2);
  });

  it('passes a correctly gzip-encoded response', async () => {
    const base = await http((_req, res) => {
      res.writeHead(200, { 'content-encoding': 'gzip' });
      res.end(gzipSync(toml));
    });
    const result = await cli(['audit-compression', '--url', `${base}/stellar.toml`]);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('Content-Encoding: gzip');
    const json = await cli(['audit-compression', '--url', `${base}/stellar.toml`, '--json']);
    expect(JSON.parse(json.stdout)).toMatchObject({ ok: true, contentEncoding: 'gzip' });
  });

  it('aborts a decompression bomb with exit 1 and a typed error', async () => {
    const bomb = gzipSync(Buffer.alloc(16 * 1024 * 1024));
    const base = await http((_req, res) => {
      res.writeHead(200, { 'content-encoding': 'gzip' });
      res.end(bomb);
    });
    const result = await cli(['audit-compression', '--url', `${base}/stellar.toml`]);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain('DecompressionLimitError');
  });

  it('applies --max-decompressed-bytes and --max-ratio', async () => {
    const body = Buffer.from('A'.repeat(2000));
    const base = await http((_req, res) => {
      res.writeHead(200);
      res.end(body);
    });
    const small = await cli([
      'audit-compression',
      '--url',
      `${base}/x`,
      '--max-decompressed-bytes',
      '1000',
    ]);
    expect(small.code).toBe(1);
    expect(small.stdout).toContain('1000 byte limit');
    const ok = await cli([
      'audit-compression',
      '--url',
      `${base}/x`,
      '--max-decompressed-bytes',
      '5000',
      '--max-ratio',
      '10',
      '--timeout',
      '3000',
    ]);
    expect(ok.code).toBe(0);
  });

  it('flags plain text labelled gzip', async () => {
    const base = await http((_req, res) => {
      res.writeHead(200, { 'content-encoding': 'gzip' });
      res.end(toml);
    });
    const result = await cli(['audit-compression', '--url', `${base}/x`]);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain('encoding/plain-text-labeled-compressed');
  });

  it('rejects a non-positive limit', async () => {
    const result = await cli([
      'audit-compression',
      '--url',
      'http://x',
      '--max-decompressed-bytes',
      '-5',
    ]);
    expect(result.code).toBe(2);
    const format = await cli(['audit-compression', '--url', 'http://x', '--format', 'yaml']);
    expect(format.code).toBe(2);
  });
});

const PUBLIC = 'Public Global Stellar Network ; September 2015';
const TESTNET = 'Test SDF Network ; September 2015';

function horizon(passphrase: string, status = 200) {
  return (req: IncomingMessage, res: ServerResponse): void => {
    if (req.url === '/') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ network_passphrase: passphrase }));
      return;
    }
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: status < 400 }));
  };
}

describe('rpc-pool', () => {
  it('exits 2 with guidance when no pool is configured anywhere', async () => {
    const result = await cli(['rpc-pool'], dir);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain('No pool given');
  });

  it('fails over from a 503 primary to the secondary', async () => {
    const primary = await http(horizon(PUBLIC, 503));
    const secondary = await http(horizon(PUBLIC));
    const result = await cli(
      [
        'rpc-pool',
        '--rpc-pool',
        `${primary},${secondary}`,
        '--path',
        '/ledgers',
        '--network',
        'public',
      ],
      dir,
    );
    expect(result.code).toBe(0);
    expect(result.stdout).toContain(`Served by ${secondary}`);
    expect(result.stdout).toContain(`Network: ${PUBLIC}`);
    expect(result.stdout).toContain(primary);
  });

  it('reads the pool from .stellartomlrc.json and prints JSON', async () => {
    const a = await http(horizon(PUBLIC));
    const b = await http(horizon(PUBLIC));
    await writeFile(join(dir, '.stellartomlrc.json'), JSON.stringify({ rpcPool: [a, `${b}/`] }));
    const result = await cli(['rpc-pool', '--format', 'json', '--timeout', '3000'], dir);
    expect(result.code).toBe(0);
    const parsed = JSON.parse(result.stdout);
    expect(parsed).toMatchObject({ passphrase: PUBLIC, servedBy: a, status: 200 });
    expect(parsed.snapshot).toHaveLength(2);
  });

  it('exits 1 when pool members are on different networks', async () => {
    const main = await http(horizon(PUBLIC));
    const test = await http(horizon(TESTNET));
    const result = await cli(['rpc-pool', '--rpc-pool', `${main},${test}`], dir);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain('NetworkMismatchError');
    expect(result.stderr).toContain(TESTNET);
  });

  it('exits 1 when every provider is down', async () => {
    const down = await http(horizon(PUBLIC, 503));
    const result = await cli(['rpc-pool', '--rpc-pool', down, '--path', '/ledgers'], dir);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain('RpcPoolExhaustedError');
  });

  it('probes Soroban RPC pools with getHealth', async () => {
    const soroban = await http((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          body.includes('getNetwork')
            ? JSON.stringify({ result: { passphrase: TESTNET } })
            : JSON.stringify({ result: { status: 'healthy' } }),
        );
      });
    });
    const result = await cli(
      ['rpc-pool', '--rpc-pool', soroban, '--kind', 'soroban', '--network', 'testnet'],
      dir,
    );
    expect(result.code).toBe(0);
    expect(result.stdout).toContain(`Served by ${soroban}: HTTP 200`);
  });

  it('exits 1 when the provider answers with a client error', async () => {
    const server = await http(horizon(PUBLIC, 404));
    const result = await cli(['rpc-pool', '--rpc-pool', server, '--path', '/missing'], dir);
    expect(result.code).toBe(1);
  });

  it('rejects invalid pools, kinds, options and formats', async () => {
    const badUrl = await cli(['rpc-pool', '--rpc-pool', 'ftp://x'], dir);
    expect(badUrl.code).toBe(2);
    expect(badUrl.stderr).toContain('must use http or https');
    const badKind = await cli(['rpc-pool', '--rpc-pool', 'http://x', '--kind', 'rest'], dir);
    expect(badKind.code).toBe(2);
    expect(badKind.stderr).toContain('Unknown kind rest');
  });

  it('rejects unknown options and formats', async () => {
    const unknown = await cli(['rpc-pool', '--nope'], dir);
    expect(unknown.code).toBe(2);
    const format = await cli(['rpc-pool', '--rpc-pool', 'http://x', '--format', 'csv'], dir);
    expect(format.code).toBe(2);
  });
});
