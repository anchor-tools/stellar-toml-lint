/**
 * TLS 1.3 0-RTT (early data) replay auditor.
 *
 * TLS 1.3 early data has no replay protection at the TLS layer. A CDN that
 * terminates TLS must therefore either refuse early data on state-mutating
 * endpoints or mark such requests with `Early-Data: 1` so the origin can answer
 * `425 Too Early` (RFC 8470, section 5.2). This auditor reads the endpoints out
 * of a `stellar.toml`, separates idempotent reads from state-mutating calls, and
 * probes each with `Early-Data: 1`.
 *
 * Probes are synthetic and unauthenticated: no `Authorization` header, an empty
 * JSON body, and nothing that names a real account. A correctly protected
 * endpoint answers 425; one that answers 2xx to such a request would have
 * accepted a replay.
 */

import { connect } from 'node:tls';
import type { ConnectionOptions } from 'node:tls';
import { parse as parseToml } from 'smol-toml';
import type { Diagnostic, Severity } from '../types.js';
import {
  errorMessage,
  fetchWithTimeout,
  trimTrailingSlashes,
} from '../protocols/verifierSupport.js';

export const RULE_VULNERABLE = 'zero-rtt/replay-vulnerable';
export const RULE_UNVERIFIED = 'zero-rtt/unverified-rejection';
export const RULE_ADVERTISED = 'zero-rtt/early-data-advertised';
export const RULE_UNREACHABLE = 'zero-rtt/unreachable';
export const RULE_NOT_HTTPS = 'zero-rtt/not-https';
export const RULE_NO_ENDPOINTS = 'zero-rtt/no-endpoints';

const SPEC_URL = 'https://www.rfc-editor.org/rfc/rfc8470#section-5.2';

/** Valid Stellar account used only as a path segment of an unauthenticated DELETE. */
const SYNTHETIC_ACCOUNT = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';

export type EndpointClass = 'safe' | 'mutating';

export interface ProbeTarget {
  sep: string;
  method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  url: string;
  class: EndpointClass;
}

export type EndpointVerdict =
  /** 425 Too Early: replay-safe. */
  | 'rejects-early-data'
  /** Not 425, but the host does not advertise early data at all. */
  | 'early-data-disabled'
  /** An idempotent read; replaying it is harmless. */
  | 'safe-read'
  /** A mutating endpoint answered 2xx to Early-Data: 1. */
  | 'accepts-early-data'
  /** A mutating endpoint refused for another reason; replay safety is unconfirmed. */
  | 'unverified'
  | 'unreachable'
  | 'skipped-not-https';

export interface EndpointFinding extends ProbeTarget {
  verdict: EndpointVerdict;
  status?: number;
  error?: string;
}

/** What the TLS layer says about early data on one host. */
export interface TlsEarlyDataInfo {
  tls13: boolean;
  /** `max_early_data_size` from the session ticket; 0 when absent, `null` when unknown. */
  maxEarlyDataSize: number | null;
}

export type TlsEarlyDataProbe = (host: string, port: number) => Promise<TlsEarlyDataInfo>;

export interface EndpointClassification {
  safe: ProbeTarget[];
  mutating: ProbeTarget[];
}

export interface ZeroRttReport {
  domain: string;
  endpoints: EndpointFinding[];
  hosts: Record<string, TlsEarlyDataInfo | { error: string }>;
  diagnostics: Diagnostic[];
  /** True when no critical replay vulnerability was found. */
  safe: boolean;
}

export interface ZeroRttAuditorOptions {
  fetchImpl?: typeof fetch;
  tlsProbe?: TlsEarlyDataProbe;
  timeoutMs?: number;
  rules?: Record<string, Severity | 'off'>;
}

function str(value: unknown): string | undefined {
  return typeof value === 'string' && value !== '' ? value : undefined;
}

/**
 * Splits the endpoints a `stellar.toml` declares into idempotent reads and
 * state-mutating calls. `home` is the domain serving the file.
 */
export function classifyEndpoints(
  doc: Record<string, unknown>,
  home: string,
): EndpointClassification {
  const safe: ProbeTarget[] = [
    { sep: 'SEP-1', method: 'GET', url: `https://${home}/.well-known/stellar.toml`, class: 'safe' },
  ];
  const mutating: ProbeTarget[] = [];
  const base = (key: string): string | undefined => {
    const value = str(doc[key]);
    return value === undefined ? undefined : trimTrailingSlashes(value);
  };
  const add = (
    list: ProbeTarget[],
    sep: string,
    method: ProbeTarget['method'],
    url: string,
  ): void => {
    list.push({ sep, method, url, class: list === safe ? 'safe' : 'mutating' });
  };

  const sep10 = base('WEB_AUTH_ENDPOINT');
  if (sep10) add(mutating, 'SEP-10', 'POST', sep10);
  const sep45 = base('WEB_AUTH_FOR_CONTRACTS_ENDPOINT');
  if (sep45) add(mutating, 'SEP-45', 'POST', sep45);

  const sep6 = base('TRANSFER_SERVER');
  if (sep6) {
    add(safe, 'SEP-6', 'GET', `${sep6}/info`);
    add(mutating, 'SEP-6', 'POST', `${sep6}/transactions`);
  }
  const sep24 = base('TRANSFER_SERVER_SEP0024');
  if (sep24) {
    add(safe, 'SEP-24', 'GET', `${sep24}/info`);
    add(mutating, 'SEP-24', 'POST', `${sep24}/transactions/deposit/interactive`);
    add(mutating, 'SEP-24', 'POST', `${sep24}/transactions/withdraw/interactive`);
  }
  const sep12 = base('KYC_SERVER');
  if (sep12) {
    add(mutating, 'SEP-12', 'PUT', `${sep12}/customer`);
    add(mutating, 'SEP-12', 'DELETE', `${sep12}/customer/${SYNTHETIC_ACCOUNT}`);
  }
  const sep31 = base('DIRECT_PAYMENT_SERVER');
  if (sep31) {
    add(safe, 'SEP-31', 'GET', `${sep31}/info`);
    add(mutating, 'SEP-31', 'POST', `${sep31}/transactions`);
  }
  const sep38 = base('ANCHOR_QUOTE_SERVER');
  if (sep38) {
    add(safe, 'SEP-38', 'GET', `${sep38}/info`);
    add(mutating, 'SEP-38', 'POST', `${sep38}/quote`);
  }
  return { safe, mutating };
}

/** Reads the INTEGER inside the first context-specific element tagged `tag`. */
function readTaggedInteger(der: Buffer, tag: number): number | null {
  const readLength = (at: number): { length: number; next: number } | undefined => {
    const first = der[at];
    if (first === undefined) return undefined;
    if (first < 0x80) return { length: first, next: at + 1 };
    const count = first & 0x7f;
    if (count === 0 || count > 4 || at + 1 + count > der.length) return undefined;
    let length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + (der[at + 1 + i] as number);
    return { length, next: at + 1 + count };
  };

  const outer = readLength(1);
  if (der[0] !== 0x30 || outer === undefined) return null;
  let at = outer.next;
  const end = Math.min(der.length, outer.next + outer.length);
  while (at < end) {
    const id = der[at] as number;
    const header = readLength(at + 1);
    if (header === undefined) return null;
    if (id === (0xa0 | tag) && der[header.next] === 0x02) {
      const size = der[header.next + 1] as number;
      let value = 0;
      for (let i = 0; i < size; i++) value = value * 256 + (der[header.next + 2 + i] as number);
      return value;
    }
    at = header.next + header.length;
  }
  return 0;
}

/** OpenSSL's `SSL_SESSION` ASN.1 encoding stores `max_early_data` under context tag 15. */
const MAX_EARLY_DATA_TAG = 15;
const NODE_SESSION_PREFIX = 'nodejs:tls:session:1';

/**
 * Best-effort extraction of `max_early_data_size` from a Node session blob.
 * Node wraps OpenSSL's DER encoding in a small header; the DER starts at the
 * first SEQUENCE byte after it.
 */
export function maxEarlyDataFromSession(session: Buffer): number | null {
  if (
    session.subarray(1, 1 + NODE_SESSION_PREFIX.length).toString('latin1') !== NODE_SESSION_PREFIX
  ) {
    return null;
  }
  const nameLength = session.readUInt16BE(NODE_SESSION_PREFIX.length + 2);
  const start = NODE_SESSION_PREFIX.length + 4 + nameLength;
  return readTaggedInteger(session.subarray(start), MAX_EARLY_DATA_TAG);
}

export interface TlsProbeOptions {
  /** Milliseconds to wait for a session ticket. Default 5000. */
  timeoutMs?: number;
  /** Extra `tls.connect` options, e.g. a private CA. */
  tls?: ConnectionOptions;
  /** Replaces `tls.connect`; used to drive the probe without a network. */
  connect?: typeof connect;
}

/** Builds a probe that negotiates TLS 1.3, waits for a session ticket and reads what it advertises. */
export function createTlsEarlyDataProbe(options: TlsProbeOptions = {}): TlsEarlyDataProbe {
  return (host, port) =>
    new Promise((resolve, reject) => {
      const socket = (options.connect ?? connect)({
        host,
        port,
        servername: host,
        minVersion: 'TLSv1.3',
        ...options.tls,
      });
      const timer = setTimeout(() => {
        socket.destroy();
        resolve({ tls13: socket.getProtocol() === 'TLSv1.3', maxEarlyDataSize: null });
      }, options.timeoutMs ?? 5000);
      socket.once('secureConnect', () => {
        // Some servers only issue tickets once the client has spoken.
        socket.write(`HEAD / HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
      });
      socket.once('session', (session: Buffer) => {
        clearTimeout(timer);
        socket.destroy();
        resolve({ tls13: true, maxEarlyDataSize: maxEarlyDataFromSession(session) });
      });
      socket.on('data', () => undefined);
      socket.once('error', (error) => {
        clearTimeout(timer);
        reject(error);
      });
    });
}

export const nodeTlsEarlyDataProbe: TlsEarlyDataProbe = createTlsEarlyDataProbe();

export class TlsZeroRttReplayAuditor {
  private readonly fetchImpl: typeof fetch;
  private readonly tlsProbe: TlsEarlyDataProbe;
  private readonly timeoutMs: number;
  private readonly rules: Record<string, Severity | 'off'>;

  constructor(options: ZeroRttAuditorOptions = {}) {
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.tlsProbe = options.tlsProbe ?? nodeTlsEarlyDataProbe;
    this.timeoutMs = options.timeoutMs ?? 8000;
    this.rules = options.rules ?? {};
  }

  classify(doc: Record<string, unknown>, home: string): EndpointClassification {
    return classifyEndpoints(doc, home);
  }

  /** Fetches the domain's `stellar.toml` and audits the endpoints it declares. */
  async audit(domain: string): Promise<ZeroRttReport> {
    const home = new URL(domain.includes('://') ? domain : `https://${domain}`).host;
    let doc: Record<string, unknown>;
    try {
      const response = await fetchWithTimeout(
        this.fetchImpl,
        `https://${home}/.well-known/stellar.toml`,
        { redirect: 'follow' },
        this.timeoutMs,
      );
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      doc = parseToml(await response.text()) as Record<string, unknown>;
    } catch (error) {
      const diagnostics: Diagnostic[] = [];
      this.report(
        diagnostics,
        RULE_UNREACHABLE,
        'warning',
        `Could not read stellar.toml for ${home}: ${errorMessage(error)}`,
        'Publish the file at /.well-known/stellar.toml first.',
      );
      return { domain: home, endpoints: [], hosts: {}, diagnostics, safe: true };
    }
    return this.auditDocument(home, doc);
  }

  /** Audits an already-parsed document. */
  async auditDocument(home: string, doc: Record<string, unknown>): Promise<ZeroRttReport> {
    const { safe, mutating } = this.classify(doc, home);
    const diagnostics: Diagnostic[] = [];
    if (mutating.length === 0) {
      this.report(
        diagnostics,
        RULE_NO_ENDPOINTS,
        'info',
        'stellar.toml declares no state-mutating SEP endpoints to audit',
        'Nothing to do.',
      );
    }

    const hosts: ZeroRttReport['hosts'] = {};
    const advertised = new Set<string>();
    for (const target of [...safe, ...mutating]) {
      const url = new URL(target.url);
      if (url.protocol !== 'https:' || hosts[url.host] !== undefined) continue;
      try {
        const info = await this.tlsProbe(url.hostname, url.port === '' ? 443 : Number(url.port));
        hosts[url.host] = info;
        if ((info.maxEarlyDataSize ?? 0) > 0) advertised.add(url.host);
      } catch (error) {
        hosts[url.host] = { error: errorMessage(error) };
      }
    }

    const endpoints: EndpointFinding[] = [];
    for (const target of [...safe, ...mutating]) {
      const finding = await this.probeEndpoint(target, hosts);
      endpoints.push(finding);
      this.diagnose(diagnostics, finding);
    }

    for (const host of advertised) {
      const exposed = endpoints.some(
        (finding) =>
          finding.class === 'mutating' &&
          new URL(finding.url).host === host &&
          finding.verdict !== 'rejects-early-data',
      );
      this.report(
        diagnostics,
        RULE_ADVERTISED,
        exposed ? 'warning' : 'info',
        `${host} advertises TLS 1.3 early data (max_early_data_size ${(hosts[host] as TlsEarlyDataInfo).maxEarlyDataSize})`,
        exposed
          ? 'Disable 0-RTT for API hostnames, or make the gateway answer 425 Too Early to early-data POST/PUT/DELETE requests.'
          : 'State-mutating endpoints on this host reject early data with 425 Too Early.',
      );
    }

    return {
      domain: home,
      endpoints,
      hosts,
      diagnostics,
      safe: !endpoints.some((finding) => finding.verdict === 'accepts-early-data'),
    };
  }

  /** Sends one synthetic, unauthenticated probe carrying `Early-Data: 1`. */
  async probeEndpoint(
    target: ProbeTarget,
    hosts: ZeroRttReport['hosts'] = {},
  ): Promise<EndpointFinding> {
    const url = new URL(target.url);
    if (url.protocol !== 'https:') return { ...target, verdict: 'skipped-not-https' };
    const hasBody = target.method === 'POST' || target.method === 'PUT';
    let status: number;
    try {
      const response = await fetchWithTimeout(
        this.fetchImpl,
        target.url,
        {
          method: target.method,
          redirect: 'manual',
          headers: {
            'Early-Data': '1',
            Accept: 'application/json',
            ...(hasBody ? { 'Content-Type': 'application/json' } : {}),
          },
          ...(hasBody ? { body: '{}' } : {}),
        },
        this.timeoutMs,
      );
      status = response.status;
      await response.body?.cancel();
    } catch (error) {
      return { ...target, verdict: 'unreachable', error: errorMessage(error) };
    }

    if (target.class === 'safe') return { ...target, verdict: 'safe-read', status };
    if (status === 425) return { ...target, verdict: 'rejects-early-data', status };
    if (status >= 200 && status < 300) return { ...target, verdict: 'accepts-early-data', status };
    const tls = hosts[url.host];
    const disabled = tls !== undefined && 'tls13' in tls && tls.tls13 && tls.maxEarlyDataSize === 0;
    return { ...target, verdict: disabled ? 'early-data-disabled' : 'unverified', status };
  }

  private diagnose(diagnostics: Diagnostic[], finding: EndpointFinding): void {
    const label = `${finding.method} ${finding.url}`;
    switch (finding.verdict) {
      case 'accepts-early-data':
        this.report(
          diagnostics,
          RULE_VULNERABLE,
          'error',
          `${finding.sep} ${label} accepted an Early-Data: 1 request with HTTP ${finding.status}; a network attacker can replay it`,
          'Answer requests carrying Early-Data: 1 with 425 Too Early (RFC 8470), or disable 0-RTT on this hostname.',
        );
        break;
      case 'unverified':
        this.report(
          diagnostics,
          RULE_UNVERIFIED,
          'warning',
          `${finding.sep} ${label} answered HTTP ${finding.status} to Early-Data: 1 instead of 425 Too Early`,
          'Replay safety could not be confirmed: have the gateway return 425 for early-data requests to state-mutating endpoints, or disable 0-RTT.',
        );
        break;
      case 'unreachable':
        this.report(
          diagnostics,
          RULE_UNREACHABLE,
          'warning',
          `${finding.sep} ${label} could not be probed: ${finding.error}`,
          'Check that the endpoint is reachable over HTTPS.',
        );
        break;
      case 'skipped-not-https':
        this.report(
          diagnostics,
          RULE_NOT_HTTPS,
          'info',
          `${finding.sep} ${label} is not HTTPS, so TLS early data does not apply`,
          'SEP endpoints must use HTTPS.',
        );
        break;
      default:
        break;
    }
  }

  private report(
    diagnostics: Diagnostic[],
    rule: string,
    fallback: Severity,
    message: string,
    suggestion: string,
  ): void {
    const override = this.rules[rule];
    if (override === 'off') return;
    diagnostics.push({
      rule,
      severity: override ?? fallback,
      category: 'security',
      message,
      helpUri: SPEC_URL,
      suggestion,
    });
  }
}

export function renderZeroRttReport(report: ZeroRttReport): string {
  const lines = [`TLS 1.3 0-RTT replay audit for ${report.domain}`];
  for (const finding of report.endpoints) {
    const status = finding.status === undefined ? '' : ` -> ${finding.status}`;
    lines.push(
      `  [${finding.class}] ${finding.sep} ${finding.method} ${finding.url}${status}: ${finding.verdict}`,
    );
  }
  for (const [host, info] of Object.entries(report.hosts)) {
    lines.push(
      'error' in info
        ? `  TLS ${host}: probe failed (${info.error})`
        : `  TLS ${host}: ${info.tls13 ? 'TLS 1.3' : 'no TLS 1.3'}, max_early_data_size ${info.maxEarlyDataSize ?? 'unknown'}`,
    );
  }
  for (const diagnostic of report.diagnostics) {
    lines.push(`${diagnostic.severity}: ${diagnostic.message} [${diagnostic.rule}]`);
  }
  lines.push(report.safe ? 'No replay vulnerability found.' : 'Replay vulnerability found.');
  return `${lines.join('\n')}\n`;
}
