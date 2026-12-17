/**
 * Split-horizon DNS consistency for the hostnames a `stellar.toml` declares.
 *
 * Anchors that run a hybrid cloud and on-premises setup often serve one answer inside the
 * network (a private VPC address, a staging record) and another outside it. CI that runs inside
 * passes while wallets outside cannot reach the endpoint. This module resolves every hostname of
 * a `stellar.toml` through the local system resolver and through independent public resolvers
 * (DNS-over-HTTPS), and reports where the answers disagree:
 *
 * - **private leak**: the system resolver returns a private address where the public view has a
 *   routable one (classic split horizon).
 * - **private on a public resolver** and **no public address**: the public view itself is
 *   unusable, which is an error whatever the local view says.
 * - **CNAME mismatch** and **TXT conflict**: the resolvers disagree about the target or the
 *   text records, which breaks domain verification and certificate issuance.
 * - **address divergence**: the address sets differ but all are public. That is often geo-DNS or
 *   a CDN, so it is a warning.
 * - **TTL skew**: the same record carries TTLs more than a threshold apart.
 *
 * Every finding names the hostname, the record type, and the `stellar.toml` key and SEP it
 * belongs to. Resolvers are adapters behind {@link DnsResolver}, so the whole check runs against
 * fakes in tests and never needs a real DNS query.
 */
import { promises as nodeDns } from 'node:dns';
import { isIP } from 'node:net';

export type RecordType = 'A' | 'AAAA' | 'CNAME' | 'TXT';
export const RECORD_TYPES: readonly RecordType[] = ['A', 'AAAA', 'CNAME', 'TXT'];

export interface DnsAnswer {
  /** Normalized, sorted record values. Empty for "no such record". */
  records: string[];
  /** The smallest TTL in the answer, when the resolver reports one. */
  ttl?: number;
  /** A resolver failure (timeout, SERVFAIL), as opposed to an empty answer. */
  error?: string;
}

export interface DnsResolver {
  name: string;
  /** `system` is the view from inside this network; `public` is an independent public resolver. */
  kind: 'system' | 'public';
  resolve(host: string, type: RecordType): Promise<DnsAnswer>;
}

/** The `stellar.toml` key a hostname came from, and the SEP it serves. */
export interface HostRef {
  host: string;
  key: string;
  sep: string;
}

export type DnsFindingId =
  | 'private-leak'
  | 'private-on-public-resolver'
  | 'no-public-address'
  | 'cname-mismatch'
  | 'txt-conflict'
  | 'address-divergence'
  | 'ttl-skew'
  | 'resolver-error';

export interface DnsFinding {
  id: DnsFindingId;
  severity: 'error' | 'warning';
  host: string;
  recordType: RecordType;
  /** `stellar.toml` key and SEP the host serves. */
  key: string;
  sep: string;
  resolvers: string[];
  message: string;
}

export interface HostComparison {
  host: string;
  key: string;
  sep: string;
  /** For each record type, each resolver's answer, and whether the resolvers disagree. */
  rows: { type: RecordType; answers: Record<string, DnsAnswer>; divergent: boolean }[];
}

export interface SplitHorizonReport {
  resolvers: string[];
  hosts: HostComparison[];
  findings: DnsFinding[];
  /** `false` when any finding is an error. */
  ok: boolean;
}

export interface CheckerOptions {
  resolvers: readonly DnsResolver[];
  /** TTLs further apart than this many seconds are reported. Default 300. */
  ttlSkewSeconds?: number;
  /** Lookups in flight at once. Default 8. */
  concurrency?: number;
}

/** The keys of a parsed `stellar.toml` that hold a hostname's endpoint, and their SEP. */
export const HOST_KEYS: ReadonlyArray<{ key: string; sep: string }> = [
  { key: 'FEDERATION_SERVER', sep: 'SEP-2' },
  { key: 'TRANSFER_SERVER', sep: 'SEP-6' },
  { key: 'WEB_AUTH_ENDPOINT', sep: 'SEP-10' },
  { key: 'KYC_SERVER', sep: 'SEP-12' },
  { key: 'TRANSFER_SERVER_SEP0024', sep: 'SEP-24' },
  { key: 'DIRECT_PAYMENT_SERVER', sep: 'SEP-31' },
  { key: 'ANCHOR_QUOTE_SERVER', sep: 'SEP-38' },
  { key: 'WEB_AUTH_FOR_CONTRACTS_ENDPOINT', sep: 'SEP-45' },
  { key: 'HORIZON_URL', sep: 'HORIZON' },
];

function hostnameOf(value: unknown): string | undefined {
  if (typeof value !== 'string' || value.trim() === '') return undefined;
  try {
    const url = new URL(value.includes('://') ? value : `https://${value}`);
    const host = url.hostname.replace(/\.$/, '').toLowerCase();
    if (host === '' || host === 'localhost' || isIP(host.replace(/^\[|\]$/g, '')) !== 0) {
      return undefined;
    }
    return host;
  } catch {
    return undefined;
  }
}

/**
 * Collects the hostnames a parsed `stellar.toml` declares: its SEP endpoints, `ORG_URL`, each
 * validator's `HISTORY` and `HOST`, and each currency's `toml` pointer. IP literals and
 * `localhost` are skipped (there is nothing to resolve). One entry per host and key.
 */
export function extractHosts(doc: Record<string, unknown>): HostRef[] {
  const refs: HostRef[] = [];
  const seen = new Set<string>();
  const add = (value: unknown, key: string, sep: string): void => {
    const host = hostnameOf(value);
    if (host === undefined || seen.has(`${host}|${key}`)) return;
    seen.add(`${host}|${key}`);
    refs.push({ host, key, sep });
  };
  for (const { key, sep } of HOST_KEYS) add(doc[key], key, sep);
  const documentation = doc.DOCUMENTATION;
  if (typeof documentation === 'object' && documentation !== null) {
    add((documentation as Record<string, unknown>).ORG_URL, 'DOCUMENTATION.ORG_URL', 'SEP-1');
  }
  for (const [i, v] of (Array.isArray(doc.VALIDATORS) ? doc.VALIDATORS : []).entries()) {
    if (typeof v !== 'object' || v === null) continue;
    const validator = v as Record<string, unknown>;
    add(validator.HISTORY, `VALIDATORS[${i}].HISTORY`, 'HISTORY');
    add(
      typeof validator.HOST === 'string' ? validator.HOST.replace(/:\d+$/, '') : undefined,
      `VALIDATORS[${i}].HOST`,
      'SCP',
    );
  }
  for (const [i, c] of (Array.isArray(doc.CURRENCIES) ? doc.CURRENCIES : []).entries()) {
    if (typeof c === 'object' && c !== null) {
      add((c as Record<string, unknown>).toml, `CURRENCIES[${i}].toml`, 'SEP-1');
    }
  }
  return refs;
}

// --------------------------------------------------------------------------------------
// Address classification
// --------------------------------------------------------------------------------------

function ipv4Parts(address: string): number[] | undefined {
  const parts = address.split('.').map(Number);
  return parts.length === 4 && parts.every((p) => Number.isInteger(p) && p >= 0 && p <= 255)
    ? parts
    : undefined;
}

/** Private, loopback, link-local, carrier-grade NAT, unique-local and unspecified addresses. */
export function isPrivateAddress(address: string): boolean {
  const v4 = ipv4Parts(address);
  if (v4 !== undefined) {
    const [a, b] = v4 as [number, number, number, number];
    return (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  const v6 = address.toLowerCase();
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(v6);
  if (mapped !== null) return isPrivateAddress(mapped[1] as string);
  return v6 === '::1' || v6 === '::' || /^f[cd]/.test(v6) || /^fe[89ab]/.test(v6);
}

/** `true` for an address a public client can route to: not private, reserved or documentation. */
export function isPublicRoutable(address: string): boolean {
  if (isPrivateAddress(address)) return false;
  const v4 = ipv4Parts(address);
  if (v4 !== undefined) {
    const [a, b, c] = v4 as [number, number, number, number];
    return !(
      a >= 224 || // multicast and reserved
      (a === 192 && b === 0 && c === 2) ||
      (a === 198 && b === 51 && c === 100) ||
      (a === 203 && b === 0 && c === 113) ||
      (a === 198 && (b === 18 || b === 19)) ||
      (a === 192 && b === 0 && c === 0)
    );
  }
  const v6 = address.toLowerCase();
  return isIP(v6) === 6 && !v6.startsWith('ff') && !v6.startsWith('2001:db8');
}

// --------------------------------------------------------------------------------------
// Resolver adapters
// --------------------------------------------------------------------------------------

/** The part of `node:dns/promises` the system resolver uses, so tests can replace it. */
export interface DnsApi {
  resolve4(host: string, options: { ttl: true }): Promise<{ address: string; ttl: number }[]>;
  resolve6(host: string, options: { ttl: true }): Promise<{ address: string; ttl: number }[]>;
  resolveCname(host: string): Promise<string[]>;
  resolveTxt(host: string): Promise<string[][]>;
}

const EMPTY_CODES = new Set(['ENODATA', 'ENOTFOUND', 'ENOENT', 'NXDOMAIN']);

function normalizeName(value: string): string {
  return value.replace(/\.$/, '').toLowerCase();
}

function sorted(values: string[]): string[] {
  return [...new Set(values)].sort();
}

/** The system resolver: the answers this machine gets, as its own network sees them. */
export function createSystemResolver(api: DnsApi = nodeDns as unknown as DnsApi): DnsResolver {
  return {
    name: 'system',
    kind: 'system',
    async resolve(host, type): Promise<DnsAnswer> {
      try {
        if (type === 'A' || type === 'AAAA') {
          const rows = await (type === 'A'
            ? api.resolve4(host, { ttl: true })
            : api.resolve6(host, { ttl: true }));
          const ttl = rows.length > 0 ? Math.min(...rows.map((r) => r.ttl)) : undefined;
          return {
            records: sorted(rows.map((r) => r.address.toLowerCase())),
            ...(ttl !== undefined ? { ttl } : {}),
          };
        }
        if (type === 'CNAME')
          return { records: sorted((await api.resolveCname(host)).map(normalizeName)) };
        return { records: sorted((await api.resolveTxt(host)).map((chunks) => chunks.join(''))) };
      } catch (error) {
        const code = (error as { code?: string }).code ?? '';
        if (EMPTY_CODES.has(code)) return { records: [] };
        return { records: [], error: `${code || 'error'}: ${(error as Error).message}` };
      }
    },
  };
}

const TYPE_CODES: Record<RecordType, number> = { A: 1, CNAME: 5, TXT: 16, AAAA: 28 };

export interface DohEndpoint {
  name: string;
  /** A DNS-over-HTTPS endpoint that speaks the JSON API (`application/dns-json`). */
  url: string;
}

/** Cloudflare and Google, which both serve the JSON API. */
export const DEFAULT_DOH_ENDPOINTS: readonly DohEndpoint[] = [
  { name: 'cloudflare', url: 'https://cloudflare-dns.com/dns-query' },
  { name: 'google', url: 'https://dns.google/resolve' },
];

interface DohJson {
  Status?: number;
  Answer?: { type?: number; data?: string; TTL?: number }[];
}

/** A public resolver reached over DNS-over-HTTPS. The request is bounded and read-only. */
export function createDohResolver(
  endpoint: DohEndpoint,
  options: { fetch?: typeof fetch; timeoutMs?: number } = {},
): DnsResolver {
  const doFetch = options.fetch ?? fetch;
  return {
    name: endpoint.name,
    kind: 'public',
    async resolve(host, type): Promise<DnsAnswer> {
      try {
        const url = new URL(endpoint.url);
        url.searchParams.set('name', host);
        url.searchParams.set('type', type);
        const response = await doFetch(url, {
          headers: { Accept: 'application/dns-json' },
          signal: AbortSignal.timeout(options.timeoutMs ?? 8000),
        });
        if (!response.ok) return { records: [], error: `HTTP ${response.status}` };
        const body = (await response.json()) as DohJson;
        if (body.Status === 3) return { records: [] };
        if (body.Status !== undefined && body.Status !== 0) {
          return { records: [], error: `DNS status ${body.Status}` };
        }
        const answers = (body.Answer ?? []).filter(
          (a) => a.type === TYPE_CODES[type] && typeof a.data === 'string',
        );
        const ttls = answers.map((a) => a.TTL).filter((t): t is number => typeof t === 'number');
        const data = answers.map((a) => {
          const value = a.data as string;
          if (type === 'TXT') return value.replace(/^"|"$/g, '').replace(/"\s+"/g, '');
          return type === 'CNAME' ? normalizeName(value) : value.toLowerCase();
        });
        return { records: sorted(data), ...(ttls.length > 0 ? { ttl: Math.min(...ttls) } : {}) };
      } catch (error) {
        return { records: [], error: (error as Error).message };
      }
    },
  };
}

// --------------------------------------------------------------------------------------
// Checker
// --------------------------------------------------------------------------------------

export class SplitHorizonDnsChecker {
  private readonly resolvers: readonly DnsResolver[];
  private readonly ttlSkew: number;
  private readonly concurrency: number;

  constructor(options: CheckerOptions) {
    this.resolvers = options.resolvers;
    this.ttlSkew = options.ttlSkewSeconds ?? 300;
    this.concurrency = Math.max(1, options.concurrency ?? 8);
  }

  /** Resolves every host through every resolver and compares the answers. */
  async check(hosts: readonly HostRef[]): Promise<SplitHorizonReport> {
    const unique = new Map<string, HostRef>();
    for (const ref of hosts)
      if (!unique.has(`${ref.host}|${ref.key}`)) unique.set(`${ref.host}|${ref.key}`, ref);
    const refs = [...unique.values()];

    const jobs: { ref: HostRef; type: RecordType; resolver: DnsResolver }[] = [];
    for (const ref of refs) {
      for (const type of RECORD_TYPES)
        for (const resolver of this.resolvers) jobs.push({ ref, type, resolver });
    }
    const answers = new Map<string, DnsAnswer>();
    let next = 0;
    const worker = async (): Promise<void> => {
      while (next < jobs.length) {
        const job = jobs[next++] as (typeof jobs)[number];
        const answer = await job.resolver.resolve(job.ref.host, job.type);
        answers.set(`${job.ref.host}|${job.type}|${job.resolver.name}`, answer);
      }
    };
    await Promise.all(Array.from({ length: Math.min(this.concurrency, jobs.length) }, worker));

    const findings: DnsFinding[] = [];
    const comparisons: HostComparison[] = refs.map((ref) => {
      const rows = RECORD_TYPES.map((type) => {
        const byResolver: Record<string, DnsAnswer> = {};
        for (const r of this.resolvers) {
          byResolver[r.name] = answers.get(`${ref.host}|${type}|${r.name}`) as DnsAnswer;
        }
        const divergent = this.compare(ref, type, byResolver, findings);
        return { type, answers: byResolver, divergent };
      });
      this.checkPublicView(ref, rows, findings);
      return { host: ref.host, key: ref.key, sep: ref.sep, rows };
    });

    return {
      resolvers: this.resolvers.map((r) => r.name),
      hosts: comparisons,
      findings,
      ok: findings.every((f) => f.severity !== 'error'),
    };
  }

  private kindOf(name: string): 'system' | 'public' {
    return (this.resolvers.find((r) => r.name === name) as DnsResolver).kind;
  }

  /** Compares one record type across resolvers; returns whether they disagree. */
  private compare(
    ref: HostRef,
    type: RecordType,
    byResolver: Record<string, DnsAnswer>,
    findings: DnsFinding[],
  ): boolean {
    const add = (
      id: DnsFindingId,
      severity: DnsFinding['severity'],
      resolvers: string[],
      message: string,
    ): void => {
      findings.push({
        id,
        severity,
        host: ref.host,
        recordType: type,
        key: ref.key,
        sep: ref.sep,
        resolvers,
        message,
      });
    };
    const names = Object.keys(byResolver);
    const usable = names.filter((n) => byResolver[n]?.error === undefined);
    for (const n of names) {
      const error = byResolver[n]?.error;
      if (error !== undefined) {
        add(
          'resolver-error',
          'warning',
          [n],
          `${ref.host} ${type}: ${n} failed (${error}); it is left out of the comparison`,
        );
      }
    }
    const signature = (n: string) => (byResolver[n] as DnsAnswer).records.join('\n');
    const divergent = new Set(usable.map(signature)).size > 1;

    if (divergent && (type === 'A' || type === 'AAAA')) {
      const system = usable.filter((n) => this.kindOf(n) === 'system');
      const publics = usable.filter((n) => this.kindOf(n) === 'public');
      const leaking = system.filter((n) =>
        (byResolver[n] as DnsAnswer).records.some(isPrivateAddress),
      );
      const publicHasRoutable = publics.some((n) =>
        (byResolver[n] as DnsAnswer).records.some(isPublicRoutable),
      );
      if (leaking.length > 0 && publicHasRoutable) {
        const inside = leaking
          .map((n) => (byResolver[n] as DnsAnswer).records.filter(isPrivateAddress).join(', '))
          .join('; ');
        add(
          'private-leak',
          'error',
          [...leaking, ...publics],
          `${ref.host} ${type}: the system resolver answers with private address(es) ${inside} while public resolvers answer with routable ones. Checks that run inside this network pass while wallets outside cannot connect to the endpoint`,
        );
      } else {
        add(
          'address-divergence',
          'warning',
          usable,
          `${ref.host} ${type}: resolvers return different address sets (${usable.map((n) => `${n}: ${(byResolver[n] as DnsAnswer).records.join(', ') || 'none'}`).join('; ')}). This is expected with geo-DNS or a CDN, but check it is intended`,
        );
      }
    } else if (divergent && type === 'CNAME') {
      add(
        'cname-mismatch',
        'error',
        usable,
        `${ref.host} CNAME: resolvers return different targets (${usable.map((n) => `${n}: ${(byResolver[n] as DnsAnswer).records.join(', ') || 'none'}`).join('; ')})`,
      );
    } else if (divergent && type === 'TXT') {
      add(
        'txt-conflict',
        'error',
        usable,
        `${ref.host} TXT: resolvers return conflicting records (${usable.map((n) => `${n}: ${(byResolver[n] as DnsAnswer).records.join(' | ') || 'none'}`).join('; ')})`,
      );
    }

    const ttls = usable
      .map((n) => ({ n, ttl: (byResolver[n] as DnsAnswer).ttl }))
      .filter((t): t is { n: string; ttl: number } => t.ttl !== undefined);
    if (ttls.length > 1) {
      const spread = Math.max(...ttls.map((t) => t.ttl)) - Math.min(...ttls.map((t) => t.ttl));
      if (spread > this.ttlSkew) {
        add(
          'ttl-skew',
          'warning',
          ttls.map((t) => t.n),
          `${ref.host} ${type}: TTLs differ by ${spread}s (${ttls.map((t) => `${t.n}: ${t.ttl}s`).join(', ')}), above the ${this.ttlSkew}s threshold`,
        );
      }
    }
    return divergent;
  }

  /** Every public resolver must give the host at least one address, all of them routable. */
  private checkPublicView(
    ref: HostRef,
    rows: HostComparison['rows'],
    findings: DnsFinding[],
  ): void {
    for (const resolver of this.resolvers.filter((r) => r.kind === 'public')) {
      const a = rows.find((r) => r.type === 'A')?.answers[resolver.name] as DnsAnswer;
      const aaaa = rows.find((r) => r.type === 'AAAA')?.answers[resolver.name] as DnsAnswer;
      const cname = rows.find((r) => r.type === 'CNAME')?.answers[resolver.name] as DnsAnswer;
      // A lookup that failed leaves the public view incomplete, so it is not judged.
      if (a.error !== undefined || aaaa.error !== undefined || cname.error !== undefined) continue;
      const addresses = [...a.records, ...aaaa.records];
      const type: RecordType = a.records.length > 0 || aaaa.records.length === 0 ? 'A' : 'AAAA';
      const base = {
        host: ref.host,
        recordType: type,
        key: ref.key,
        sep: ref.sep,
        resolvers: [resolver.name],
      };
      const unroutable = addresses.filter((x) => !isPublicRoutable(x));
      if (unroutable.length > 0) {
        const kind = unroutable.some(isPrivateAddress) ? 'private' : 'non-routable';
        findings.push({
          ...base,
          id: 'private-on-public-resolver',
          severity: 'error',
          message: `${ref.host}: public resolver ${resolver.name} returns ${kind} address(es) ${unroutable.join(', ')} for ${ref.key}; wallets cannot reach them`,
        });
      } else if (addresses.length === 0 && cname.records.length === 0) {
        findings.push({
          ...base,
          id: 'no-public-address',
          severity: 'error',
          message: `${ref.host}: public resolver ${resolver.name} returns no A, AAAA or CNAME record for ${ref.key} (${ref.sep}); the endpoint does not resolve for wallets`,
        });
      }
    }
  }
}

// --------------------------------------------------------------------------------------
// Rendering
// --------------------------------------------------------------------------------------

/** A side-by-side table of every resolver's answer per host and record type, then findings. */
export function renderSplitHorizonReport(report: SplitHorizonReport): string {
  const lines: string[] = ['Split-horizon DNS comparison', ''];
  for (const host of report.hosts) {
    lines.push(`${host.host}  (${host.key}, ${host.sep})`);
    const header = ['type', ...report.resolvers, ''];
    const rows = host.rows.map((r) => [
      r.type,
      ...report.resolvers.map((n) => {
        const a = r.answers[n] as DnsAnswer;
        if (a.error !== undefined) return 'ERROR';
        const text = a.records.length === 0 ? '-' : a.records.join(', ');
        return a.ttl !== undefined ? `${text} (${a.ttl}s)` : text;
      }),
      r.divergent ? '<-- differs' : '',
    ]);
    const widths = header.map((h, c) =>
      Math.max(h.length, ...rows.map((r) => (r[c] as string).length)),
    );
    const row = (cells: string[]) =>
      `  ${cells.map((c, i) => c.padEnd(widths[i] as number)).join('  ')}`.trimEnd();
    lines.push(row(header), ...rows.map(row), '');
  }
  if (report.findings.length === 0) lines.push('No inconsistencies found.');
  for (const f of report.findings) lines.push(`  [${f.severity}] ${f.message} (${f.id}, ${f.sep})`);
  return `${lines.join('\n').trimEnd()}\n`;
}
