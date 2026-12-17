/**
 * Horizon / Soroban RPC failover pool with circuit breaking.
 *
 * A long multi-domain audit should not die because one public node answered 429
 * or lagged. The pool keeps a prioritised list of providers, each with its own
 * circuit breaker (`CLOSED`, `OPEN`, `HALF_OPEN`), an exponential moving
 * average of latency and a rolling error window, and routes every request to
 * the healthiest provider, failing over transparently when one misbehaves.
 *
 * Routing
 *   - A provider's score is `ema latency * (1 + 4 * error rate) + rank * penalty`.
 *     Lower wins, so the configured priority order decides between providers
 *     whose latencies are within `priorityPenaltyMs` per rank of each other,
 *     and a markedly faster provider overtakes a slower primary. Providers with
 *     no latency sample yet score 0 plus their rank, so they are tried in
 *     priority order first.
 *   - 5xx, timeouts, transport errors and over-sized responses count as
 *     failures; `failureThreshold` consecutive failures open the breaker.
 *   - 429 opens the breaker immediately, for `Retry-After` when the provider
 *     sends it, otherwise for the current cooldown.
 *   - After the cooldown a provider becomes `HALF_OPEN` and the next request
 *     probes it first. Success closes it; failure reopens it with a doubled
 *     cooldown (capped).
 *   - Other 4xx answers are the caller's problem, not the provider's, and are
 *     returned as they are.
 *
 * Network safety: every member must report the same network passphrase before
 * it serves traffic, and a member that disagrees with the pool (or with the
 * configured network) raises {@link NetworkMismatchError}. The pool never
 * silently routes around a mixed Mainnet/Testnet configuration.
 *
 * Time comes from an injectable {@link Clock}, so cooldowns are testable
 * without sleeping.
 */

import { fetchWithTimeout, trimTrailingSlashes } from '../protocols/verifierSupport.js';

export type CircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';
export type PoolKind = 'horizon' | 'soroban';

export interface Clock {
  now(): number;
}

export const NETWORK_PASSPHRASES: Readonly<Record<string, string>> = {
  public: 'Public Global Stellar Network ; September 2015',
  testnet: 'Test SDF Network ; September 2015',
  futurenet: 'Test SDF Future Network ; October 2022',
};

export const POOL_DEFAULTS = {
  timeoutMs: 5000,
  failureThreshold: 3,
  cooldownMs: 30_000,
  maxCooldownMs: 300_000,
  emaAlpha: 0.3,
  windowSize: 20,
  priorityPenaltyMs: 25,
  maxResponseBytes: 5 * 1024 * 1024,
} as const;

export interface RpcPoolOptions {
  /** Provider base URLs in priority order. */
  endpoints: string[];
  kind?: PoolKind;
  /** `public`, `testnet`, `futurenet` or a full passphrase every member must report. */
  network?: string;
  fetchImpl?: typeof fetch;
  clock?: Clock;
  timeoutMs?: number;
  failureThreshold?: number;
  cooldownMs?: number;
  maxCooldownMs?: number;
  emaAlpha?: number;
  windowSize?: number;
  priorityPenaltyMs?: number;
  maxResponseBytes?: number;
}

export interface PoolResponse {
  /** The provider that served the request. */
  endpoint: string;
  status: number;
  ok: boolean;
  headers: Headers;
  text: string;
  latencyMs: number;
  json<T = unknown>(): T;
}

export interface EndpointAttempt {
  url: string;
  reason: string;
}

/** Thrown when no provider could serve a request. */
export class RpcPoolExhaustedError extends Error {
  override readonly name = 'RpcPoolExhaustedError';
  constructor(readonly failures: EndpointAttempt[]) {
    super(
      `All ${failures.length} RPC provider(s) failed: ${failures
        .map((f) => `${f.url} (${f.reason})`)
        .join('; ')}`,
    );
  }
}

/** Thrown when pool members do not agree on the Stellar network. */
export class NetworkMismatchError extends Error {
  override readonly name = 'NetworkMismatchError';
  constructor(
    readonly members: { url: string; passphrase: string }[],
    readonly expected: string | undefined,
  ) {
    super(
      `RPC pool members are on different networks${
        expected === undefined ? '' : ` (expected "${expected}")`
      }: ${members.map((m) => `${m.url} -> "${m.passphrase}"`).join('; ')}`,
    );
  }
}

/** Internal: one provider failed this request. */
class AttemptFailure extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
  }
}

interface EndpointState {
  url: string;
  rank: number;
  state: CircuitState;
  consecutiveFailures: number;
  cooldownMs: number;
  cooldownUntil: number;
  probing: boolean;
  emaLatencyMs: number | undefined;
  window: boolean[];
  successes: number;
  failures: number;
  lastError: string | undefined;
  passphrase: string | undefined;
}

export interface EndpointSnapshot {
  url: string;
  state: CircuitState;
  consecutiveFailures: number;
  emaLatencyMs: number | undefined;
  errorRate: number;
  successes: number;
  failures: number;
  /** Milliseconds until an OPEN breaker may be probed, otherwise 0. */
  cooldownRemainingMs: number;
  passphrase: string | undefined;
  lastError: string | undefined;
}

export interface ParityReport {
  passphrase: string | undefined;
  members: { url: string; passphrase?: string; error?: string }[];
}

/** Resolves `public` / `testnet` / `futurenet` to a passphrase; anything else is taken literally. */
export function resolveNetwork(network: string): string {
  return NETWORK_PASSPHRASES[network.toLowerCase()] ?? network;
}

/** Parses `--rpc-pool url1,url2,...`: trims, validates http(s), rejects duplicates. */
export function parseRpcPool(spec: string): string[] {
  const urls: string[] = [];
  for (const raw of spec.split(',')) {
    const value = raw.trim();
    if (value === '') continue;
    let parsed: URL;
    try {
      parsed = new URL(value);
    } catch (error) {
      throw new Error(`Invalid RPC pool URL "${value}".`, { cause: error });
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`RPC pool URL "${value}" must use http or https.`);
    }
    const normalized = trimTrailingSlashes(value);
    if (urls.includes(normalized)) throw new Error(`Duplicate RPC pool URL "${normalized}".`);
    urls.push(normalized);
  }
  if (urls.length === 0) throw new Error('An RPC pool needs at least one URL.');
  return urls;
}

/** `Retry-After` as milliseconds: delta-seconds or an HTTP date. */
function retryAfterMs(header: string | null, now: number): number | undefined {
  if (header === null) return undefined;
  const value = header.trim();
  if (/^\d{1,9}$/.test(value)) return Number(value) * 1000;
  const date = Date.parse(value);
  return Number.isNaN(date) ? undefined : Math.max(0, date - now);
}

export class RpcFailoverPool {
  readonly kind: PoolKind;
  private readonly members: EndpointState[];
  private readonly fetchImpl: typeof fetch;
  private readonly clock: Clock;
  private readonly cfg: Required<
    Omit<RpcPoolOptions, 'endpoints' | 'kind' | 'network' | 'fetchImpl' | 'clock'>
  >;
  private reference: string | undefined;

  constructor(options: RpcPoolOptions) {
    this.kind = options.kind ?? 'horizon';
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.clock = options.clock ?? { now: () => Date.now() };
    this.cfg = {
      timeoutMs: options.timeoutMs ?? POOL_DEFAULTS.timeoutMs,
      failureThreshold: options.failureThreshold ?? POOL_DEFAULTS.failureThreshold,
      cooldownMs: options.cooldownMs ?? POOL_DEFAULTS.cooldownMs,
      maxCooldownMs: options.maxCooldownMs ?? POOL_DEFAULTS.maxCooldownMs,
      emaAlpha: options.emaAlpha ?? POOL_DEFAULTS.emaAlpha,
      windowSize: options.windowSize ?? POOL_DEFAULTS.windowSize,
      priorityPenaltyMs: options.priorityPenaltyMs ?? POOL_DEFAULTS.priorityPenaltyMs,
      maxResponseBytes: options.maxResponseBytes ?? POOL_DEFAULTS.maxResponseBytes,
    };
    if (!Number.isInteger(this.cfg.failureThreshold) || this.cfg.failureThreshold < 1) {
      throw new Error('failureThreshold must be a positive integer.');
    }
    if (!(this.cfg.emaAlpha > 0 && this.cfg.emaAlpha <= 1)) {
      throw new Error('emaAlpha must be in (0, 1].');
    }
    if (!Number.isInteger(this.cfg.windowSize) || this.cfg.windowSize < 1) {
      throw new Error('windowSize must be a positive integer.');
    }
    if (this.cfg.cooldownMs < 0 || this.cfg.maxCooldownMs < this.cfg.cooldownMs) {
      throw new Error('cooldownMs must be >= 0 and <= maxCooldownMs.');
    }
    const urls = parseRpcPool(options.endpoints.join(','));
    this.reference = options.network === undefined ? undefined : resolveNetwork(options.network);
    this.members = urls.map((url, rank) => ({
      url,
      rank,
      state: 'CLOSED',
      consecutiveFailures: 0,
      cooldownMs: this.cfg.cooldownMs,
      cooldownUntil: 0,
      probing: false,
      emaLatencyMs: undefined,
      window: [],
      successes: 0,
      failures: 0,
      lastError: undefined,
      passphrase: undefined,
    }));
  }

  /** Current state of every provider; also moves expired OPEN breakers to HALF_OPEN. */
  snapshot(): EndpointSnapshot[] {
    return this.members.map((m) => {
      this.refresh(m);
      return {
        url: m.url,
        state: m.state,
        consecutiveFailures: m.consecutiveFailures,
        emaLatencyMs: m.emaLatencyMs,
        errorRate: this.errorRate(m),
        successes: m.successes,
        failures: m.failures,
        cooldownRemainingMs:
          m.state === 'OPEN' ? Math.max(0, m.cooldownUntil - this.clock.now()) : 0,
        passphrase: m.passphrase,
        lastError: m.lastError,
      };
    });
  }

  /**
   * Sends one request through the pool. `path` is appended to the provider's
   * base URL (Horizon); Soroban RPC callers pass `''` and a JSON-RPC POST body.
   * Non-failure responses (including 4xx) are returned as they are.
   */
  async request(
    path: string,
    init: { method?: string; body?: string; headers?: Record<string, string> } = {},
  ): Promise<PoolResponse> {
    const failures: EndpointAttempt[] = [];
    const now = this.clock.now();

    for (const member of this.members) {
      this.refresh(member);
      if (member.state === 'OPEN') {
        failures.push({
          url: member.url,
          reason: `circuit open for ${Math.max(0, member.cooldownUntil - now)}ms more (${member.lastError})`,
        });
      }
    }

    for (const member of this.candidates()) {
      const probe = member.state === 'HALF_OPEN';
      if (probe) member.probing = true;
      try {
        await this.ensureNetwork(member);
        return await this.send(member, path, init);
      } catch (error) {
        if (!(error instanceof AttemptFailure)) throw error;
        failures.push({ url: member.url, reason: error.message });
      } finally {
        member.probing = false;
      }
    }

    throw new RpcPoolExhaustedError(failures);
  }

  /**
   * Asks every member for its network passphrase and rejects the pool when they
   * disagree with each other or with the configured network. Unreachable members
   * are reported, not trusted: they are checked again before they serve traffic.
   */
  async verifyParity(): Promise<ParityReport> {
    const members: ParityReport['members'] = [];
    const seen: { url: string; passphrase: string }[] = [];
    const identified: [EndpointState, string][] = [];
    for (const member of this.members) {
      try {
        const passphrase = await this.identify(member);
        identified.push([member, passphrase]);
        seen.push({ url: member.url, passphrase });
        members.push({ url: member.url, passphrase });
      } catch (error) {
        members.push({ url: member.url, error: (error as Error).message });
      }
    }
    const agreed = this.reference ?? seen[0]?.passphrase;
    if (seen.some((s) => s.passphrase !== agreed)) {
      throw new NetworkMismatchError(seen, this.reference);
    }
    // Only a pool that agrees marks its members as verified.
    for (const [member, passphrase] of identified) member.passphrase = passphrase;
    this.reference ??= agreed;
    return { passphrase: agreed, members };
  }

  // ----- routing --------------------------------------------------------------

  private candidates(): EndpointState[] {
    const halfOpen = this.members.filter((m) => m.state === 'HALF_OPEN' && !m.probing);
    const closed = this.members
      .filter((m) => m.state === 'CLOSED')
      .sort((a, b) => this.score(a) - this.score(b));
    return [...halfOpen, ...closed];
  }

  private score(m: EndpointState): number {
    return (
      (m.emaLatencyMs ?? 0) * (1 + 4 * this.errorRate(m)) + m.rank * this.cfg.priorityPenaltyMs
    );
  }

  private errorRate(m: EndpointState): number {
    return m.window.length === 0 ? 0 : m.window.filter(Boolean).length / m.window.length;
  }

  private refresh(m: EndpointState): void {
    if (m.state === 'OPEN' && this.clock.now() >= m.cooldownUntil) m.state = 'HALF_OPEN';
  }

  // ----- requests -------------------------------------------------------------

  private async send(
    member: EndpointState,
    path: string,
    init: { method?: string; body?: string; headers?: Record<string, string> },
    identityProbe = false,
  ): Promise<PoolResponse> {
    const started = this.clock.now();
    let response: Response;
    let text: string;
    try {
      response = await fetchWithTimeout(
        this.fetchImpl,
        `${member.url}${path}`,
        {
          method: init.method ?? 'GET',
          ...(init.body === undefined ? {} : { body: init.body }),
          headers: init.headers ?? {},
          redirect: 'error',
        },
        this.cfg.timeoutMs,
      );
      if (response.status === 429 || response.status >= 500) {
        await response.body?.cancel();
        const wait =
          response.status === 429
            ? retryAfterMs(response.headers.get('retry-after'), started)
            : undefined;
        this.recordFailure(member, `HTTP ${response.status}`, response.status === 429, wait);
        throw new AttemptFailure(`HTTP ${response.status}`);
      }
      text = await this.readCapped(response);
    } catch (error) {
      if (error instanceof AttemptFailure) throw error;
      const reason = error instanceof Error ? error.message : String(error);
      this.recordFailure(member, reason, false, undefined);
      throw new AttemptFailure(reason, { cause: error });
    }

    const latencyMs = Math.max(0, this.clock.now() - started);
    // An identity probe says nothing about how the provider serves real
    // traffic, so it must not move the latency average or close a breaker.
    if (!identityProbe) this.recordSuccess(member, latencyMs);
    return {
      endpoint: member.url,
      status: response.status,
      ok: response.ok,
      headers: response.headers,
      text,
      latencyMs,
      json: <T>() => JSON.parse(text) as T,
    };
  }

  /** Reads at most `maxResponseBytes`; a larger body fails the provider. */
  private async readCapped(response: Response): Promise<string> {
    const reader = response.body?.getReader();
    if (reader === undefined) return '';
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > this.cfg.maxResponseBytes) {
        await reader.cancel();
        throw new Error(`response larger than ${this.cfg.maxResponseBytes} bytes`);
      }
      chunks.push(value);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  // ----- circuit breaker ------------------------------------------------------

  private recordSuccess(m: EndpointState, latencyMs: number): void {
    m.successes++;
    m.consecutiveFailures = 0;
    m.emaLatencyMs =
      m.emaLatencyMs === undefined
        ? latencyMs
        : this.cfg.emaAlpha * latencyMs + (1 - this.cfg.emaAlpha) * m.emaLatencyMs;
    this.pushWindow(m, false);
    m.state = 'CLOSED';
    m.cooldownMs = this.cfg.cooldownMs;
  }

  private recordFailure(
    m: EndpointState,
    reason: string,
    rateLimited: boolean,
    retryAfter: number | undefined,
  ): void {
    m.failures++;
    m.consecutiveFailures++;
    m.lastError = reason;
    this.pushWindow(m, true);

    if (m.state === 'HALF_OPEN') {
      m.cooldownMs = Math.min(m.cooldownMs * 2, this.cfg.maxCooldownMs);
      this.open(m, m.cooldownMs);
    } else if (rateLimited) {
      this.open(m, Math.min(retryAfter ?? m.cooldownMs, this.cfg.maxCooldownMs));
    } else if (m.consecutiveFailures >= this.cfg.failureThreshold) {
      this.open(m, m.cooldownMs);
    }
  }

  private open(m: EndpointState, cooldownMs: number): void {
    m.state = 'OPEN';
    m.cooldownUntil = this.clock.now() + cooldownMs;
  }

  private pushWindow(m: EndpointState, failed: boolean): void {
    m.window.push(failed);
    if (m.window.length > this.cfg.windowSize) m.window.shift();
  }

  // ----- network identity -----------------------------------------------------

  /** Verifies a member's passphrase once before it serves its first request. */
  private async ensureNetwork(member: EndpointState): Promise<void> {
    if (member.passphrase !== undefined) return;
    const passphrase = await this.identify(member);
    this.reference ??= passphrase;
    if (passphrase !== this.reference) {
      // Left unverified on purpose: it must never serve a request.
      throw new NetworkMismatchError([{ url: member.url, passphrase }], this.reference);
    }
    member.passphrase = passphrase;
  }

  private async identify(member: EndpointState): Promise<string> {
    const response =
      this.kind === 'horizon'
        ? await this.send(member, '/', {}, true)
        : await this.send(
            member,
            '',
            {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getNetwork' }),
            },
            true,
          );
    let passphrase: unknown;
    try {
      const body = response.json<Record<string, unknown>>();
      passphrase =
        this.kind === 'horizon'
          ? body.network_passphrase
          : (body.result as Record<string, unknown> | undefined)?.passphrase;
    } catch (error) {
      throw new AttemptFailure('unreadable network identity response', { cause: error });
    }
    if (typeof passphrase !== 'string' || passphrase === '') {
      throw new AttemptFailure('provider did not report a network passphrase');
    }
    return passphrase;
  }
}

/** Compact status table for the CLI. */
export function renderPoolSnapshot(snapshot: EndpointSnapshot[]): string {
  const lines = ['Provider                                  State      EMA ms  Err%  OK/Fail'];
  for (const s of snapshot) {
    lines.push(
      `${s.url.padEnd(42)}${s.state.padEnd(11)}${(s.emaLatencyMs === undefined ? '-' : s.emaLatencyMs.toFixed(0)).padStart(6)}${(s.errorRate * 100).toFixed(0).padStart(6)}  ${s.successes}/${s.failures}`,
    );
  }
  return `${lines.join('\n')}\n`;
}
