import { describe, expect, it } from 'vitest';
import {
  DEFAULT_DOH_ENDPOINTS,
  SplitHorizonDnsChecker,
  createDohResolver,
  createSystemResolver,
  extractHosts,
  isPrivateAddress,
  isPublicRoutable,
  renderSplitHorizonReport,
  type DnsAnswer,
  type DnsApi,
  type DnsResolver,
  type HostRef,
  type RecordType,
} from '../../src/resilience/splitHorizonDnsChecker.js';

type Zone = Partial<Record<RecordType, string[] | { records: string[]; ttl?: number } | 'error'>>;

/** A resolver that answers from an in-memory zone, per host. */
function fakeResolver(
  name: string,
  kind: 'system' | 'public',
  zones: Record<string, Zone>,
): DnsResolver {
  return {
    name,
    kind,
    async resolve(host, type): Promise<DnsAnswer> {
      const entry = zones[host]?.[type];
      if (entry === undefined) return { records: [] };
      if (entry === 'error') return { records: [], error: 'SERVFAIL' };
      return Array.isArray(entry)
        ? { records: [...entry].sort() }
        : {
            records: [...entry.records].sort(),
            ...(entry.ttl !== undefined ? { ttl: entry.ttl } : {}),
          };
    },
  };
}

const HOST: HostRef = { host: 'anchor.example', key: 'TRANSFER_SERVER_SEP0024', sep: 'SEP-24' };
const PUBLIC_A = ['93.184.216.34'];
const cfg = (zones: { system: Zone; cloudflare: Zone; google: Zone }) => [
  fakeResolver('system', 'system', { 'anchor.example': zones.system }),
  fakeResolver('cloudflare', 'public', { 'anchor.example': zones.cloudflare }),
  fakeResolver('google', 'public', { 'anchor.example': zones.google }),
];
const run = async (resolvers: DnsResolver[], options = {}, hosts: HostRef[] = [HOST]) =>
  new SplitHorizonDnsChecker({ resolvers, ...options }).check(hosts);
const ids = (r: { findings: { id: string }[] }) => r.findings.map((f) => f.id);

describe('address classification', () => {
  it('recognises private, loopback, link-local and carrier-grade NAT addresses', () => {
    for (const a of [
      '10.0.0.1',
      '10.255.255.255',
      '172.16.0.1',
      '172.31.255.254',
      '192.168.1.1',
      '127.0.0.1',
      '169.254.1.1',
      '100.64.0.1',
      '100.127.255.255',
      '0.0.0.0',
      '::1',
      '::',
      'fd00::1',
      'fc00::1',
      'fe80::1',
      'febf::1',
      '::ffff:10.0.0.1',
    ]) {
      expect(isPrivateAddress(a), a).toBe(true);
    }
    for (const a of [
      '8.8.8.8',
      '172.15.0.1',
      '172.32.0.1',
      '100.63.0.1',
      '100.128.0.1',
      '192.169.0.1',
      '93.184.216.34',
      '2606:4700::1111',
      '::ffff:8.8.8.8',
    ]) {
      expect(isPrivateAddress(a), a).toBe(false);
    }
    expect(isPrivateAddress('not-an-ip')).toBe(false);
    expect(isPrivateAddress('256.1.1.1')).toBe(false);
  });

  it('treats documentation, multicast and reserved ranges as not routable', () => {
    for (const a of [
      '192.0.2.1',
      '198.51.100.9',
      '203.0.113.7',
      '198.18.0.1',
      '198.19.255.255',
      '192.0.0.8',
      '224.0.0.1',
      '255.255.255.255',
      '240.0.0.1',
      '2001:db8::1',
      'ff02::1',
      '10.0.0.1',
      '::1',
      'garbage',
    ]) {
      expect(isPublicRoutable(a), a).toBe(false);
    }
    for (const a of [
      '8.8.8.8',
      '93.184.216.34',
      '1.1.1.1',
      '2606:4700:4700::1111',
      '2a00:1450:4001::200e',
    ]) {
      expect(isPublicRoutable(a), a).toBe(true);
    }
  });
});

describe('extracting hostnames from a stellar.toml', () => {
  const doc = {
    TRANSFER_SERVER_SEP0024: 'https://sep24.anchor.example/sep24',
    WEB_AUTH_ENDPOINT: 'https://auth.anchor.example:8443/auth',
    KYC_SERVER: 'https://sep24.anchor.example/kyc',
    HORIZON_URL: 'https://horizon.example.org',
    FEDERATION_SERVER: 'localhost',
    DIRECT_PAYMENT_SERVER: 'https://203.0.113.5/sep31',
    ANCHOR_QUOTE_SERVER: 'https://[2001:db8::1]/quote',
    TRANSFER_SERVER: '',
    WEB_AUTH_FOR_CONTRACTS_ENDPOINT: 'not a url with spaces ::',
    DOCUMENTATION: { ORG_URL: 'https://www.anchor.example' },
    VALIDATORS: [
      { HISTORY: 'https://history.anchor.example/h', HOST: 'core.anchor.example:11625' },
      'junk',
      { HOST: 5 },
    ],
    CURRENCIES: [{ toml: 'https://tokens.anchor.example/usdc.toml' }, 7],
  };

  it('collects SEP endpoints, ORG_URL, validators and currency pointers, with their keys', () => {
    const refs = extractHosts(doc);
    expect(refs).toEqual([
      { host: 'auth.anchor.example', key: 'WEB_AUTH_ENDPOINT', sep: 'SEP-10' },
      { host: 'sep24.anchor.example', key: 'KYC_SERVER', sep: 'SEP-12' },
      { host: 'sep24.anchor.example', key: 'TRANSFER_SERVER_SEP0024', sep: 'SEP-24' },
      { host: 'horizon.example.org', key: 'HORIZON_URL', sep: 'HORIZON' },
      { host: 'www.anchor.example', key: 'DOCUMENTATION.ORG_URL', sep: 'SEP-1' },
      { host: 'history.anchor.example', key: 'VALIDATORS[0].HISTORY', sep: 'HISTORY' },
      { host: 'core.anchor.example', key: 'VALIDATORS[0].HOST', sep: 'SCP' },
      { host: 'tokens.anchor.example', key: 'CURRENCIES[0].toml', sep: 'SEP-1' },
    ]);
  });

  it('skips localhost, IP literals, empty and unparsable values', () => {
    const hosts = extractHosts(doc).map((r) => r.host);
    for (const skipped of ['localhost', '203.0.113.5', '2001:db8::1'])
      expect(hosts).not.toContain(skipped);
    expect(extractHosts({})).toEqual([]);
    expect(extractHosts({ DOCUMENTATION: 'x', VALIDATORS: 'x', CURRENCIES: 'x' })).toEqual([]);
  });

  it('keeps one entry per host and key, lower-cased, without a trailing dot', () => {
    const refs = extractHosts({
      HORIZON_URL: 'https://Horizon.Example.ORG./x',
      DOCUMENTATION: { ORG_URL: 'https://horizon.example.org' },
    });
    expect(refs).toEqual([
      { host: 'horizon.example.org', key: 'HORIZON_URL', sep: 'HORIZON' },
      { host: 'horizon.example.org', key: 'DOCUMENTATION.ORG_URL', sep: 'SEP-1' },
    ]);
    const dup = extractHosts({
      HORIZON_URL: 'https://h.example',
      VALIDATORS: [{ HISTORY: 'https://h.example' }, { HISTORY: 'https://h.example' }],
    });
    expect(dup.filter((r) => r.key === 'VALIDATORS[0].HISTORY')).toHaveLength(1);
  });
});

describe('identical resolvers', () => {
  const same: Zone = { A: PUBLIC_A, AAAA: ['2606:4700::1111'], CNAME: [], TXT: ['v=spf1 -all'] };

  it('finds nothing wrong and marks no row as divergent', async () => {
    const report = await run(cfg({ system: same, cloudflare: same, google: same }));
    expect(report.findings).toEqual([]);
    expect(report.ok).toBe(true);
    expect(report.resolvers).toEqual(['system', 'cloudflare', 'google']);
    expect(report.hosts).toHaveLength(1);
    expect(report.hosts[0]!.rows.map((r) => r.divergent)).toEqual([false, false, false, false]);
    expect(report.hosts[0]).toMatchObject({
      host: 'anchor.example',
      key: 'TRANSFER_SERVER_SEP0024',
      sep: 'SEP-24',
    });
  });

  it('runs entirely offline against fakes, and lists each host once', async () => {
    const report = await run(cfg({ system: same, cloudflare: same, google: same }), {}, [
      HOST,
      HOST,
    ]);
    expect(report.hosts).toHaveLength(1);
  });
});

describe('split-horizon leaks', () => {
  it('flags a private answer inside and a routable one outside as an error naming record type and SEP', async () => {
    const report = await run(
      cfg({ system: { A: ['10.0.4.17'] }, cloudflare: { A: PUBLIC_A }, google: { A: PUBLIC_A } }),
    );
    const leak = report.findings.find((f) => f.id === 'private-leak')!;
    expect(leak).toMatchObject({
      severity: 'error',
      host: 'anchor.example',
      recordType: 'A',
      key: 'TRANSFER_SERVER_SEP0024',
      sep: 'SEP-24',
    });
    expect(leak.resolvers).toEqual(['system', 'cloudflare', 'google']);
    expect(leak.message).toContain('10.0.4.17');
    expect(report.ok).toBe(false);
    expect(report.hosts[0]!.rows.find((r) => r.type === 'A')!.divergent).toBe(true);
  });

  it('flags IPv6 unique-local leaks as AAAA', async () => {
    const report = await run(
      cfg({
        system: { A: PUBLIC_A, AAAA: ['fd00::5'] },
        cloudflare: { A: PUBLIC_A, AAAA: ['2606:4700::1111'] },
        google: { A: PUBLIC_A, AAAA: ['2606:4700::1111'] },
      }),
    );
    expect(report.findings.find((f) => f.id === 'private-leak')).toMatchObject({
      recordType: 'AAAA',
    });
  });

  it('calls two different public address sets a warning (geo-DNS), not a leak', async () => {
    const report = await run(
      cfg({
        system: { A: ['93.184.216.34'] },
        cloudflare: { A: ['93.184.216.34'] },
        google: { A: ['198.41.0.4'] },
      }),
    );
    expect(ids(report)).toEqual(['address-divergence']);
    expect(report.findings[0]).toMatchObject({ severity: 'warning', recordType: 'A' });
    expect(report.ok).toBe(true);
  });

  it('flags a private address served by a public resolver, whatever the local view is', async () => {
    const privateEverywhere: Zone = { A: ['10.1.1.1'] };
    const report = await run(
      cfg({ system: privateEverywhere, cloudflare: privateEverywhere, google: privateEverywhere }),
    );
    const found = report.findings.filter((f) => f.id === 'private-on-public-resolver');
    expect(found.map((f) => f.resolvers[0])).toEqual(['cloudflare', 'google']);
    expect(found[0]!.message).toContain('private address(es) 10.1.1.1');
    expect(ids(report)).not.toContain('private-leak');
  });

  it('flags non-routable (documentation) addresses on a public resolver', async () => {
    const report = await run(
      cfg({
        system: { A: ['203.0.113.9'] },
        cloudflare: { A: ['203.0.113.9'] },
        google: { A: ['203.0.113.9'] },
      }),
    );
    expect(report.findings[0]!.message).toContain('non-routable address(es) 203.0.113.9');
  });

  it('reports the AAAA type when only IPv6 is unroutable', async () => {
    const z: Zone = { AAAA: ['fd00::9'] };
    const report = await run(cfg({ system: z, cloudflare: z, google: z }));
    expect(report.findings.find((f) => f.id === 'private-on-public-resolver')).toMatchObject({
      recordType: 'AAAA',
    });
  });
});

describe('publicly unresolvable hostnames', () => {
  it('flags a host that a public resolver cannot resolve at all', async () => {
    const report = await run(
      cfg({ system: { A: PUBLIC_A }, cloudflare: { A: PUBLIC_A }, google: {} }),
    );
    const f = report.findings.find((x) => x.id === 'no-public-address')!;
    expect(f).toMatchObject({ severity: 'error', resolvers: ['google'], sep: 'SEP-24' });
    expect(f.message).toContain('returns no A, AAAA or CNAME record');
  });

  it('accepts a CNAME with no address in the same answer', async () => {
    const z: Zone = { CNAME: ['edge.cdn.example'] };
    expect((await run(cfg({ system: z, cloudflare: z, google: z }))).findings).toEqual([]);
  });

  it('does not judge a resolver that failed for both address types', async () => {
    const report = await run(
      cfg({
        system: { A: PUBLIC_A },
        cloudflare: { A: PUBLIC_A },
        google: { A: 'error', AAAA: 'error' },
      }),
    );
    expect(ids(report)).not.toContain('no-public-address');
    expect(ids(report)).toContain('resolver-error');
  });
});

describe('CNAME, TXT and TTL', () => {
  it('flags mismatched CNAME targets as an error', async () => {
    const report = await run(
      cfg({
        system: { A: PUBLIC_A, CNAME: ['staging.internal.example'] },
        cloudflare: { A: PUBLIC_A, CNAME: ['edge.cdn.example'] },
        google: { A: PUBLIC_A, CNAME: ['edge.cdn.example'] },
      }),
    );
    const f = report.findings.find((x) => x.id === 'cname-mismatch')!;
    expect(f).toMatchObject({ severity: 'error', recordType: 'CNAME' });
    expect(f.message).toContain('system: staging.internal.example');
  });

  it('shows "none" for a resolver that has no CNAME while another does', async () => {
    const report = await run(
      cfg({
        system: { A: PUBLIC_A },
        cloudflare: { A: PUBLIC_A, CNAME: ['edge.cdn.example'] },
        google: { A: PUBLIC_A, CNAME: ['edge.cdn.example'] },
      }),
    );
    expect(report.findings.find((x) => x.id === 'cname-mismatch')!.message).toContain(
      'system: none',
    );
  });

  it('flags conflicting TXT records as an error, and a missing one as a conflict', async () => {
    const report = await run(
      cfg({
        system: { A: PUBLIC_A, TXT: ['stellar-verify=abc'] },
        cloudflare: { A: PUBLIC_A, TXT: ['stellar-verify=xyz'] },
        google: { A: PUBLIC_A },
      }),
    );
    const f = report.findings.find((x) => x.id === 'txt-conflict')!;
    expect(f).toMatchObject({ severity: 'error', recordType: 'TXT' });
    expect(f.message).toContain('google: none');
  });

  it('treats the same TXT records in a different order as equal', async () => {
    const report = await run(
      cfg({
        system: { A: PUBLIC_A, TXT: ['b', 'a'] },
        cloudflare: { A: PUBLIC_A, TXT: ['a', 'b'] },
        google: { A: PUBLIC_A, TXT: ['a', 'b'] },
      }),
    );
    expect(report.findings).toEqual([]);
  });

  it('flags TTLs further apart than the threshold, and respects a custom one', async () => {
    const zones = {
      system: { A: { records: PUBLIC_A, ttl: 60 } },
      cloudflare: { A: { records: PUBLIC_A, ttl: 3600 } },
      google: { A: { records: PUBLIC_A, ttl: 3600 } },
    };
    const report = await run(cfg(zones));
    const f = report.findings.find((x) => x.id === 'ttl-skew')!;
    expect(f).toMatchObject({
      severity: 'warning',
      recordType: 'A',
      resolvers: ['system', 'cloudflare', 'google'],
    });
    expect(f.message).toContain('differ by 3540s');
    expect(ids(await run(cfg(zones), { ttlSkewSeconds: 4000 }))).not.toContain('ttl-skew');
    const close = { ...zones, system: { A: { records: PUBLIC_A, ttl: 3500 } } };
    expect(ids(await run(cfg(close)))).not.toContain('ttl-skew');
  });

  it('ignores TTL when fewer than two resolvers report one', async () => {
    const zones = {
      system: { A: PUBLIC_A },
      cloudflare: { A: { records: PUBLIC_A, ttl: 99999 } },
      google: { A: PUBLIC_A },
    };
    expect(ids(await run(cfg(zones)))).not.toContain('ttl-skew');
  });
});

describe('resolver failures', () => {
  it('reports a failing resolver and leaves it out of the comparison', async () => {
    const report = await run(
      cfg({ system: { A: PUBLIC_A }, cloudflare: { A: 'error' }, google: { A: PUBLIC_A } }),
    );
    const f = report.findings.find((x) => x.id === 'resolver-error' && x.recordType === 'A')!;
    expect(f).toMatchObject({ severity: 'warning', resolvers: ['cloudflare'] });
    expect(f.message).toContain('SERVFAIL');
    expect(ids(report)).not.toContain('address-divergence');
    expect(report.ok).toBe(true);
  });
});

describe('bounded concurrency', () => {
  it('never has more lookups in flight than the limit', async () => {
    let inFlight = 0;
    let max = 0;
    const slow: DnsResolver = {
      name: 'slow',
      kind: 'public',
      async resolve() {
        inFlight++;
        max = Math.max(max, inFlight);
        await new Promise((r) => setTimeout(r, 2));
        inFlight--;
        return { records: PUBLIC_A };
      },
    };
    const hosts = Array.from({ length: 6 }, (_, i) => ({
      host: `h${i}.example`,
      key: 'K',
      sep: 'S',
    }));
    await new SplitHorizonDnsChecker({
      resolvers: [slow, { ...slow, name: 'slow2' }],
      concurrency: 4,
    }).check(hosts);
    expect(max).toBeLessThanOrEqual(4);
    max = 0;
    await new SplitHorizonDnsChecker({ resolvers: [slow], concurrency: 0 }).check(
      hosts.slice(0, 2),
    );
    expect(max).toBe(1);
  });

  it('handles no hosts', async () => {
    expect(await run([fakeResolver('a', 'public', {})], {}, [])).toMatchObject({
      hosts: [],
      findings: [],
      ok: true,
    });
  });

  it('treats an unknown resolver name as public when classifying', async () => {
    const report = await run([
      fakeResolver('only', 'public', { 'anchor.example': { A: ['10.0.0.1'] } }),
    ]);
    expect(ids(report)).toContain('private-on-public-resolver');
  });
});

describe('system resolver adapter', () => {
  function api(overrides: Partial<DnsApi> = {}): DnsApi {
    return {
      resolve4: async () => [
        { address: '93.184.216.34', ttl: 300 },
        { address: '93.184.216.35', ttl: 120 },
      ],
      resolve6: async () => [{ address: '2606:4700::1111', ttl: 60 }],
      resolveCname: async () => ['Edge.CDN.example.'],
      resolveTxt: async () => [['v=spf1 ', '-all'], ['other']],
      ...overrides,
    };
  }

  it('returns sorted, normalized answers and the smallest TTL', async () => {
    const r = createSystemResolver(api());
    expect(r).toMatchObject({ name: 'system', kind: 'system' });
    expect(await r.resolve('x', 'A')).toEqual({
      records: ['93.184.216.34', '93.184.216.35'],
      ttl: 120,
    });
    expect(await r.resolve('x', 'AAAA')).toEqual({ records: ['2606:4700::1111'], ttl: 60 });
    expect(await r.resolve('x', 'CNAME')).toEqual({ records: ['edge.cdn.example'] });
    expect(await r.resolve('x', 'TXT')).toEqual({ records: ['other', 'v=spf1 -all'] });
  });

  it('answers an empty list, without a TTL, for no records', async () => {
    const r = createSystemResolver(api({ resolve4: async () => [] }));
    expect(await r.resolve('x', 'A')).toEqual({ records: [] });
  });

  it('treats "no data" and "not found" as empty and anything else as an error', async () => {
    for (const code of ['ENODATA', 'ENOTFOUND', 'ENOENT', 'NXDOMAIN']) {
      const r = createSystemResolver(
        api({
          resolveCname: async () => {
            throw Object.assign(new Error('x'), { code });
          },
        }),
      );
      expect(await r.resolve('x', 'CNAME')).toEqual({ records: [] });
    }
    const timeout = createSystemResolver(
      api({
        resolveTxt: async () => {
          throw Object.assign(new Error('query timed out'), { code: 'ETIMEOUT' });
        },
      }),
    );
    expect(await timeout.resolve('x', 'TXT')).toEqual({
      records: [],
      error: 'ETIMEOUT: query timed out',
    });
    const plain = createSystemResolver(
      api({
        resolve6: async () => {
          throw new Error('weird');
        },
      }),
    );
    expect(await plain.resolve('x', 'AAAA')).toEqual({ records: [], error: 'error: weird' });
  });

  it('defaults to the real dns module without calling it at construction', () => {
    expect(createSystemResolver().name).toBe('system');
  });
});

describe('DNS-over-HTTPS adapter', () => {
  const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
  function fakeDoh(answer: (name: string, type: string) => Response | Promise<Response>) {
    const calls: { url: URL; accept: string | null }[] = [];
    const impl = (async (input: URL | string, init?: RequestInit) => {
      const url = new URL(String(input));
      calls.push({ url, accept: new Headers(init?.headers).get('accept') });
      return answer(url.searchParams.get('name') ?? '', url.searchParams.get('type') ?? '');
    }) as unknown as typeof fetch;
    return { impl, calls };
  }
  const endpoint = { name: 'test', url: 'https://doh.example/dns-query' };

  it('sends a JSON-API request and parses addresses, taking the smallest TTL', async () => {
    const { impl, calls } = fakeDoh(() =>
      json({
        Status: 0,
        Answer: [
          { type: 1, data: '93.184.216.35', TTL: 300 },
          { type: 1, data: '93.184.216.34', TTL: 120 },
          { type: 5, data: 'ignored.example.', TTL: 1 },
        ],
      }),
    );
    const r = createDohResolver(endpoint, { fetch: impl });
    expect(r).toMatchObject({ name: 'test', kind: 'public' });
    expect(await r.resolve('anchor.example', 'A')).toEqual({
      records: ['93.184.216.34', '93.184.216.35'],
      ttl: 120,
    });
    expect(calls[0]!.accept).toBe('application/dns-json');
    expect(calls[0]!.url.searchParams.get('name')).toBe('anchor.example');
    expect(calls[0]!.url.searchParams.get('type')).toBe('A');
  });

  it('parses AAAA, CNAME (normalized) and TXT (quotes and chunks removed)', async () => {
    const { impl } = fakeDoh((_n, type) =>
      type === 'AAAA'
        ? json({ Status: 0, Answer: [{ type: 28, data: '2606:4700::1111', TTL: 10 }] })
        : type === 'CNAME'
          ? json({ Status: 0, Answer: [{ type: 5, data: 'Edge.CDN.example.', TTL: 20 }] })
          : json({
              Status: 0,
              Answer: [
                { type: 16, data: '"v=spf1 " "-all"', TTL: 30 },
                { type: 16, data: '"other"' },
              ],
            }),
    );
    const r = createDohResolver(endpoint, { fetch: impl });
    expect(await r.resolve('x', 'AAAA')).toEqual({ records: ['2606:4700::1111'], ttl: 10 });
    expect(await r.resolve('x', 'CNAME')).toEqual({ records: ['edge.cdn.example'], ttl: 20 });
    expect(await r.resolve('x', 'TXT')).toEqual({ records: ['other', 'v=spf1 -all'], ttl: 30 });
  });

  it('treats NXDOMAIN and an empty answer as no records', async () => {
    expect(
      await createDohResolver(endpoint, { fetch: fakeDoh(() => json({ Status: 3 })).impl }).resolve(
        'x',
        'A',
      ),
    ).toEqual({ records: [] });
    expect(
      await createDohResolver(endpoint, { fetch: fakeDoh(() => json({ Status: 0 })).impl }).resolve(
        'x',
        'A',
      ),
    ).toEqual({ records: [] });
    expect(
      await createDohResolver(endpoint, {
        fetch: fakeDoh(() => json({ Answer: [] })).impl,
      }).resolve('x', 'A'),
    ).toEqual({ records: [] });
  });

  it('reports a DNS error status, an HTTP error, and a network failure as errors', async () => {
    expect(
      await createDohResolver(endpoint, { fetch: fakeDoh(() => json({ Status: 2 })).impl }).resolve(
        'x',
        'A',
      ),
    ).toEqual({ records: [], error: 'DNS status 2' });
    expect(
      await createDohResolver(endpoint, { fetch: fakeDoh(() => json({}, 503)).impl }).resolve(
        'x',
        'A',
      ),
    ).toEqual({ records: [], error: 'HTTP 503' });
    const failing = (async () => {
      throw new Error('connect ECONNREFUSED');
    }) as unknown as typeof fetch;
    expect(await createDohResolver(endpoint, { fetch: failing }).resolve('x', 'A')).toEqual({
      records: [],
      error: 'connect ECONNREFUSED',
    });
    expect(
      (
        await createDohResolver({ name: 'bad', url: 'not a url' }, { fetch: failing }).resolve(
          'x',
          'A',
        )
      ).error,
    ).toBeDefined();
  });

  it('ships Cloudflare and Google as the default endpoints', () => {
    expect(DEFAULT_DOH_ENDPOINTS.map((e) => e.name)).toEqual(['cloudflare', 'google']);
    for (const e of DEFAULT_DOH_ENDPOINTS) expect(e.url.startsWith('https://')).toBe(true);
    expect(createDohResolver(DEFAULT_DOH_ENDPOINTS[0]!).name).toBe('cloudflare');
  });
});

describe('rendering', () => {
  it('prints a side-by-side table, flags divergent rows, and lists findings with SEP', async () => {
    const report = await run(
      cfg({
        system: { A: ['10.0.4.17'] },
        cloudflare: { A: { records: PUBLIC_A, ttl: 300 } },
        google: { A: PUBLIC_A, TXT: 'error' },
      }),
    );
    const text = renderSplitHorizonReport(report);
    expect(text).toContain('Split-horizon DNS comparison');
    expect(text).toContain('anchor.example  (TRANSFER_SERVER_SEP0024, SEP-24)');
    expect(text).toMatch(/type\s+system\s+cloudflare\s+google/);
    expect(text).toMatch(
      /A\s+10\.0\.4\.17\s+93\.184\.216\.34 \(300s\)\s+93\.184\.216\.34\s+<-- differs/,
    );
    expect(text).toMatch(/AAAA\s+-\s+-\s+-/);
    expect(text).toContain('ERROR');
    expect(text).toContain('[error]');
    expect(text).toContain('private-leak, SEP-24');
  });

  it('says so when there is nothing to report', async () => {
    const same: Zone = { A: PUBLIC_A };
    const text = renderSplitHorizonReport(
      await run(cfg({ system: same, cloudflare: same, google: same })),
    );
    expect(text).toContain('No inconsistencies found.');
  });
});
