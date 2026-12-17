import dgram from 'node:dgram';
import dns, { lookup } from 'node:dns';
import http from 'node:http';
import net from 'node:net';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { gunzipSync, gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { OfflineNetworkError, withNetworkBlocked } from '../../src/supply-chain/networkGuard.js';
import {
  BUNDLE_PATHS,
  OfflineAuditBundler,
  renderBundleVerification,
} from '../../src/supply-chain/offlineBundler.js';
import { DEFAULT_TIER1_CATALOG } from '../../src/overlay/tier1Catalog.js';

const fixture = (name: string): string =>
  readFileSync(fileURLToPath(new URL(`../fixtures/${name}`, import.meta.url)), 'utf8');
const valid = fixture('valid.toml');
const bundler = new OfflineAuditBundler();
const now = new Date('2026-12-01T00:00:00Z');
const KEY = 'GCGB2S2KGYARPVIA37HYZXVRM2YZUEXA6S33ZU5BUDC6THSB62LZSTYH';
const toml = `VERSION="2.0.0"\nNETWORK_PASSPHRASE="Public Global Stellar Network ; September 2015"\nSIGNING_KEY="${KEY}"\n`;
const accountUrl = `https://horizon.stellar.org/accounts/${KEY}`;

/** Unpacks a bundle, lets `edit` change it, and packs it again. */
function tamper(bytes: Uint8Array, edit: (bundle: any) => unknown): Buffer {
  const bundle = JSON.parse(gunzipSync(bytes).toString());
  return gzipSync(JSON.stringify(edit(bundle) ?? bundle));
}

describe('pack', () => {
  it('is deterministic whatever the input order, and keeps entries sorted', () => {
    const a = bundler.pack({ toml: valid, extras: { 'b.json': '1', 'a.json': '2' } });
    const b = bundler.pack({ extras: { 'a.json': '2', 'b.json': '1' }, toml: Buffer.from(valid) });
    expect(a.bytes.equals(b.bytes)).toBe(true);
    expect(a.digest).toBe(b.digest);
    const names = Object.keys(a.manifest.files);
    expect(names).toEqual([...names].sort());
    expect(names).toEqual(expect.arrayContaining(Object.values(BUNDLE_PATHS).slice(2)));
    expect(a.bytes[9]).toBe(255);
    expect(bundler.pack({ toml: `${valid}\n` }).digest).not.toBe(a.digest);
  });

  it('refuses inputs that could not be used on the other side', () => {
    const bad = (input: object) => () => bundler.pack({ toml, ...input });
    expect(bad({ config: '{"rulez":{}}' })).toThrow('unknown field');
    expect(bad({ tier1Catalog: {} })).toThrow('Invalid Tier-1 catalog');
    expect(bad({ createdAt: 'yesterday' })).toThrow('Invalid creation time');
    expect(bad({ hars: { 'x.har': '{' } })).toThrow('not valid JSON');
    expect(bad({ hars: { 'x.har': '[]' } })).toThrow('no log.entries');
    for (const path of ['../x', '/x', 'a//b', './a', 'C:x', 'a\\b', '__proto__/x']) {
      expect(bad({ extras: { [path]: '' } })).toThrow('Unsafe bundle path');
    }
  });
});

describe('verify', () => {
  const packed = bundler.pack({ toml: valid });

  it('accepts an intact bundle and its out-of-band digest', () => {
    const result = bundler.verify(packed.bytes, { now, expectedDigest: ` ${packed.digest}\n` });
    expect(result).toMatchObject({ ok: true, digest: packed.digest, issues: [], warnings: [] });
    expect(String(result.entries.get('stellar.toml'))).toBe(valid);
    expect(renderBundleVerification(result)).toContain('VERIFIED');
    expect(bundler.verify(packed.bytes).ok).toBe(true);
  });

  const b64 = (text: string): string => Buffer.from(text).toString('base64');
  it.each<[string, (bundle: any) => unknown, string]>([
    ['changed content', (b) => void (b.entries['stellar.toml'] = b64('x')), 'does not match its'],
    ['changed size', (b) => void b.manifest.files['stellar.toml'].size++, 'does not match its'],
    ['an extra entry', (b) => void (b.entries['extras/x'] = ''), 'not listed in the manifest'],
    ['a removed entry', (b) => void delete b.entries['stellar.toml'], 'missing from the bundle'],
    ['a changed digest', (b) => void (b.digest = 'x'), 'bundle digest does not match'],
    ['a changed date', (b) => void (b.createdAt = '2026-01-01'), 'bundle digest does not match'],
    ['a path escape', (b) => void (b.entries['../x'] = ''), 'Unsafe entry path'],
    [
      'a dropped requirement',
      (b) => {
        delete b.entries['catalog/tier1.json'];
        delete b.manifest.files['catalog/tier1.json'];
      },
      'Required entry catalog/tier1.json is missing',
    ],
    ['another format', () => ({}), 'Not a stellar-toml-lint'],
    ['another type', () => [], 'Not a stellar-toml-lint'],
    ['another version', (b) => void (b.version = 2), 'Unsupported bundle version 2'],
    ['no manifest', (b) => void delete b.manifest, 'no manifest'],
  ])('rejects %s without exposing entries', async (_name, edit, issue) => {
    const bytes = tamper(packed.bytes, edit);
    const result = bundler.verify(bytes, { now });
    expect(result.ok).toBe(false);
    expect(result.issues.join('\n')).toContain(issue);
    expect(result.entries.size).toBe(0);
    expect(renderBundleVerification(result)).toContain('REJECTED');
    expect(await bundler.run(bytes)).toMatchObject({ ok: false, blockedAttempts: [] });
  });

  it('rejects bytes that are not a bundle', () => {
    expect(bundler.verify(Buffer.from('nope')).issues[0]).toContain('Not a readable bundle');
  });

  it('rejects a consistently rebuilt bundle when the digest is checked', () => {
    const forged = bundler.pack({ toml });
    expect(bundler.verify(forged.bytes, { now }).ok).toBe(true);
    expect(
      bundler.verify(forged.bytes, { now, expectedDigest: packed.digest }).issues[0],
    ).toContain('not the expected');
  });

  it('rejects a catalog that does not parse, even with valid digests', () => {
    // Build the digest of the broken bundle from the one verify() reports.
    const broken = (digest: string): Buffer =>
      tamper(packed.bytes, (b) => {
        const swapped = bundler.pack({ toml: '{}' });
        const inner = JSON.parse(gunzipSync(swapped.bytes).toString());
        b.entries['catalog/tier1.json'] = inner.entries['stellar.toml'];
        b.manifest.files['catalog/tier1.json'] = inner.manifest.files['stellar.toml'];
        b.digest = digest;
      });
    const { digest } = bundler.verify(broken(''));
    expect(bundler.verify(broken(digest)).issues).toEqual([
      expect.stringContaining('Invalid Tier-1 catalog'),
    ]);
  });

  it('warns about a stale catalog or bundle', () => {
    const { bytes } = bundler.pack({
      toml,
      tier1Catalog: { ...DEFAULT_TIER1_CATALOG, updated: '2026-10-01' },
      createdAt: '2026-10-02T00:00:00Z',
    });
    const result = bundler.verify(bytes, { now });
    expect(result.ok).toBe(true);
    expect(result.warnings).toEqual([
      expect.stringContaining('Tier-1 catalog snapshot dated 2026-10-01 is 61 days old'),
      expect.stringContaining('Bundle dated'),
    ]);
    expect(renderBundleVerification(result)).toContain('warning: Tier-1');
    expect(bundler.verify(bytes, { now, maxAgeDays: 90 }).warnings).toEqual([]);
  });
});

describe('run', () => {
  it('round-trips pack, verify and lint', async () => {
    const run = await bundler.run(bundler.pack({ toml: valid }).bytes, { now });
    expect(run).toMatchObject({ ok: true, blockedAttempts: [], result: { ok: true } });
    const broken = await bundler.run(bundler.pack({ toml: fixture('broken.toml') }).bytes);
    expect(broken).toMatchObject({ ok: false, result: { ok: false } });
  });

  it('applies the bundled configuration', async () => {
    const run = async (toml: string, config: object) =>
      (await bundler.run(bundler.pack({ toml, config: JSON.stringify(config) }).bytes)).ok;
    const warnings = fixture('warnings-only.toml');
    expect(await run(warnings, {})).toBe(true);
    expect(await run(warnings, { strict: true })).toBe(false);
    expect(await run(warnings, { maxWarnings: 0 })).toBe(false);
  });

  const accountFindings = async (input: object) =>
    (await bundler.run(bundler.pack({ toml, ...input }).bytes)).result?.diagnostics.filter(
      (diagnostic) => diagnostic.rule === 'network/account-exists',
    );

  it('replays fixtures', async () => {
    const path = `horizon/accounts/${KEY}.json`;
    expect(await accountFindings({ fixtures: { [path]: '{}' } })).toEqual([]);
    const missing = { fixtures: { [path]: '{"status":404,"body":{}}' } };
    expect(await accountFindings(missing)).toMatchObject([
      { message: expect.stringContaining('does not exist') },
    ]);
    expect(await accountFindings({ fixtures: { 'other.json': '{}' } })).toMatchObject([
      { message: expect.stringContaining('Could not verify') },
    ]);
  });

  it('replays HAR captures', async () => {
    const har = (response: unknown, url = accountUrl): object => ({
      hars: {
        'a.har': JSON.stringify({
          log: { entries: [null, {}, { request: { method: 'GET', url }, response }] },
        }),
      },
    });
    expect(await accountFindings(har({ status: 200, content: { text: '{}' } }))).toEqual([]);
    expect(
      await accountFindings(
        har({ status: 200, content: { text: 'e30=', encoding: 'base64', mimeType: 'text/x' } }),
      ),
    ).toEqual([]);
    expect(await accountFindings(har({ status: 404 }))).toMatchObject([
      { message: expect.stringContaining('does not exist') },
    ]);
    expect(await accountFindings(har({ status: 204, content: { text: '' } }))).toEqual([]);
    for (const status of [0, 600, 'x']) {
      expect(await accountFindings(har({ status }))).toMatchObject([
        { message: expect.stringContaining('Could not verify') },
      ]);
    }
  });

  it('skips network replay for a document that does not parse', async () => {
    const run = await bundler.run(
      bundler.pack({ toml: '= broken', fixtures: { 'x.json': '{}' } }).bytes,
    );
    expect(run.result?.parsed).toBeUndefined();
    expect(run.ok).toBe(false);
  });
});

describe('withNetworkBlocked', () => {
  it('blocks every outbound primitive, records it, and restores the originals', async () => {
    const before = [fetch, net.Socket.prototype.connect, dns.lookup, dgram.Socket.prototype.send];
    const { attempts, value } = await withNetworkBlocked(async () => {
      await expect(fetch('https://example.com/a')).rejects.toThrow(OfflineNetworkError);
      await expect(fetch(new Request('https://example.com/b'))).rejects.toThrow('/b');
      expect(() => net.connect(80, 'example.com')).toThrow('example.com:80');
      expect(() => net.connect('/tmp/x.sock')).toThrow('/tmp/x.sock');
      expect(() => new net.Socket().connect({ port: 81 })).toThrow('localhost:81');
      expect(() => new net.Socket().connect(82)).toThrow('connect 82');
      expect(() => http.get('http://127.0.0.1:9/')).toThrow(OfflineNetworkError);
      expect(() => dns.lookup('example.com', () => {})).toThrow(OfflineNetworkError);
      // A named import is a separate binding and must be blocked as well.
      expect(() => lookup('example.com', () => {})).toThrow(OfflineNetworkError);
      expect(() => dns.promises.resolve4('example.com')).toThrow('dns resolve4');
      expect(() => new dns.Resolver().resolveTxt('example.com', () => {})).toThrow('resolveTxt');
      const socket = dgram.createSocket('udp4');
      expect(() => socket.send('x', 53, '127.0.0.1')).toThrow('udp send');
      socket.close();
      return 'done';
    });
    expect(value).toBe('done');
    expect(attempts.length).toBeGreaterThanOrEqual(12);
    expect([fetch, net.Socket.prototype.connect, dns.lookup, dgram.Socket.prototype.send]).toEqual(
      before,
    );
    expect(lookup).toBe(dns.lookup);
  });

  it('restores after a failure and refuses to overlap', async () => {
    const original = globalThis.fetch;
    await expect(
      withNetworkBlocked(async () => {
        await withNetworkBlocked(() => 1);
      }),
    ).rejects.toThrow('already in progress');
    expect(globalThis.fetch).toBe(original);
    expect((await withNetworkBlocked(() => 2)).value).toBe(2);
  });
});
