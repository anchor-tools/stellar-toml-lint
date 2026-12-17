/**
 * Programmable local HTTP chaos proxy.
 *
 * A reverse proxy that sits in front of an upstream and injects realistic
 * failures on matching routes: latency, 429/502/503/504 bursts, truncated
 * bodies, corrupted UTF-8 and abrupt TCP resets. A seeded PRNG makes every run
 * reproducible, so a resilience regression in a wallet or SDK can be pinned in
 * CI. Built on `node:http` only, and bound to 127.0.0.1: it forwards traffic and
 * must never be reachable from another machine.
 */

import { createServer, request as httpRequest } from 'node:http';
import type {
  ClientRequest,
  IncomingMessage,
  OutgoingHttpHeaders,
  Server,
  ServerResponse,
} from 'node:http';
import { request as httpsRequest } from 'node:https';
import type { Socket } from 'node:net';
import { trimTrailingSlashes } from '../protocols/verifierSupport.js';

/** The only address the proxy ever listens on. */
export const CHAOS_BIND_ADDRESS = '127.0.0.1';
export const DEFAULT_CONTROL_PATH = '/__chaos';

export type FaultKind = 'latency' | 'status' | 'truncate' | 'corrupt-utf8' | 'reset';

export interface RouteMatch {
  /** Exact path, or a pattern where `*` matches any run of characters. Default: every path. */
  path?: string;
  /** One method or a list. Default: every method. */
  method?: string | string[];
}

export interface FaultRule {
  id?: string;
  match?: RouteMatch;
  /** Fixed milliseconds, or an inclusive range for jitter. */
  latencyMs?: number | { min: number; max: number };
  /** Probability in [0, 1] that the latency applies. Default 1. */
  latencyRate?: number;
  /** Answer with this status instead of proxying. */
  status?: number;
  /** Probability in [0, 1] of the status fault. Default 1. */
  statusRate?: number;
  /** `Retry-After` seconds sent with an injected status. */
  retryAfterSeconds?: number;
  /** Cut the response after this many body bytes, then close the connection. */
  truncateAfterBytes?: number;
  truncateRate?: number;
  /** Overwrite bytes of the response body with invalid UTF-8. */
  corruptUtf8?: boolean;
  corruptRate?: number;
  /** Drop the TCP connection with a reset before any response. */
  reset?: boolean;
  resetRate?: number;
}

export interface ChaosConfig {
  /** Seed for the PRNG. Without it every run differs. */
  seed?: number;
  rules: FaultRule[];
}

export interface ChaosProxyOptions {
  /** Base URL of the upstream, http or https. */
  upstream: string;
  config: ChaosConfig;
  /** Prefix of the control endpoint. Default `/__chaos`. */
  controlPath?: string;
  /** Milliseconds before an upstream request is abandoned. Default 10000. */
  upstreamTimeoutMs?: number;
}

export interface RouteMetrics {
  requests: number;
  faults: Partial<Record<FaultKind, number>>;
  /** Requests that repeated a request which had just been faulted. */
  retries: number;
  /** Retried requests that finally succeeded. */
  recoveries: number;
  /** Milliseconds from the first fault to the successful retry, summed. */
  totalRecoveryLatencyMs: number;
}

export interface ChaosMetrics {
  seed: number | null;
  totalRequests: number;
  proxied: number;
  upstreamErrors: number;
  faultsInjected: Partial<Record<FaultKind, number>>;
  routes: Record<string, RouteMetrics>;
}

/** What will happen to one request. Decided up front, so the schedule is deterministic. */
export interface FaultPlan {
  ruleIds: string[];
  delayMs: number;
  status?: { code: number; retryAfterSeconds?: number };
  reset: boolean;
  truncateAfterBytes?: number;
  corruptUtf8: boolean;
}

export class ChaosConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ChaosConfigError';
  }
}

const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

/** mulberry32: small, fast, and identical on every platform. */
export function createSeededRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Glob match where `*` is the only wildcard; linear, no regular expressions. */
export function matchPath(pattern: string, path: string): boolean {
  const parts = pattern.split('*');
  if (parts.length === 1) return pattern === path;
  const first = parts[0] as string;
  const last = parts[parts.length - 1] as string;
  if (path.length < first.length + last.length) return false;
  if (path.slice(0, first.length) !== first) return false;
  if (path.slice(path.length - last.length) !== last) return false;
  let cursor = first.length;
  const limit = path.length - last.length;
  for (const part of parts.slice(1, -1)) {
    const at = path.indexOf(part, cursor);
    if (at === -1 || at + part.length > limit) return false;
    cursor = at + part.length;
  }
  return true;
}

function checkRate(value: unknown, name: string, ruleLabel: string): void {
  if (value === undefined) return;
  if (typeof value !== 'number' || !(value >= 0 && value <= 1)) {
    throw new ChaosConfigError(`${ruleLabel}: ${name} must be a number between 0 and 1`);
  }
}

function checkNonNegativeInt(value: unknown, name: string, ruleLabel: string): void {
  if (value === undefined) return;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
    throw new ChaosConfigError(`${ruleLabel}: ${name} must be a non-negative integer`);
  }
}

/** Validates untrusted JSON into a {@link ChaosConfig}. */
export function parseChaosConfig(raw: unknown): ChaosConfig {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new ChaosConfigError('Fault config must be a JSON object');
  }
  const { seed, rules } = raw as { seed?: unknown; rules?: unknown };
  if (seed !== undefined && (typeof seed !== 'number' || !Number.isInteger(seed))) {
    throw new ChaosConfigError('seed must be an integer');
  }
  if (!Array.isArray(rules)) throw new ChaosConfigError('rules must be an array');
  rules.forEach((rule, index) => {
    const label = `rules[${index}]`;
    if (typeof rule !== 'object' || rule === null || Array.isArray(rule)) {
      throw new ChaosConfigError(`${label} must be an object`);
    }
    const r = rule as Record<string, unknown>;
    const match = r.match as RouteMatch | undefined;
    if (match !== undefined) {
      if (typeof match !== 'object' || match === null) {
        throw new ChaosConfigError(`${label}: match must be an object`);
      }
      if (match.path !== undefined && typeof match.path !== 'string') {
        throw new ChaosConfigError(`${label}: match.path must be a string`);
      }
      const methods = match.method === undefined ? [] : [match.method].flat();
      if (methods.some((method) => typeof method !== 'string')) {
        throw new ChaosConfigError(`${label}: match.method must be a string or string array`);
      }
    }
    const latency = r.latencyMs;
    if (typeof latency === 'object' && latency !== null) {
      const { min, max } = latency as { min?: unknown; max?: unknown };
      checkNonNegativeInt(min, 'latencyMs.min', label);
      checkNonNegativeInt(max, 'latencyMs.max', label);
      if (typeof min !== 'number' || typeof max !== 'number' || min > max) {
        throw new ChaosConfigError(`${label}: latencyMs needs min <= max`);
      }
    } else {
      checkNonNegativeInt(latency, 'latencyMs', label);
    }
    if (r.status !== undefined) {
      if (
        typeof r.status !== 'number' ||
        !Number.isInteger(r.status) ||
        r.status < 400 ||
        r.status > 599
      ) {
        throw new ChaosConfigError(`${label}: status must be an HTTP error code (400-599)`);
      }
    }
    checkNonNegativeInt(r.retryAfterSeconds, 'retryAfterSeconds', label);
    checkNonNegativeInt(r.truncateAfterBytes, 'truncateAfterBytes', label);
    for (const name of ['latencyRate', 'statusRate', 'truncateRate', 'corruptRate', 'resetRate']) {
      checkRate(r[name], name, label);
    }
  });
  return {
    ...(seed !== undefined ? { seed: seed as number } : {}),
    rules: rules as FaultRule[],
  };
}

function emptyRoute(): RouteMetrics {
  return { requests: 0, faults: {}, retries: 0, recoveries: 0, totalRecoveryLatencyMs: 0 };
}

interface PendingFault {
  firstFaultAt: number;
}

export class HttpChaosProxy {
  private readonly upstream: URL;
  private readonly rules: FaultRule[];
  private readonly seed: number | undefined;
  private readonly controlPath: string;
  private readonly upstreamTimeoutMs: number;
  private random: () => number;
  private server: Server | undefined;
  private readonly sockets = new Set<Socket>();
  private readonly timers = new Set<NodeJS.Timeout>();
  private readonly upstreamRequests = new Set<ClientRequest>();
  private readonly pending = new Map<string, PendingFault>();
  private metrics: ChaosMetrics;

  constructor(options: ChaosProxyOptions) {
    this.upstream = new URL(options.upstream);
    if (this.upstream.protocol !== 'http:' && this.upstream.protocol !== 'https:') {
      throw new ChaosConfigError(`Upstream must be an http(s) URL, got "${options.upstream}"`);
    }
    const config = parseChaosConfig(options.config);
    this.rules = config.rules;
    this.seed = config.seed;
    this.controlPath = options.controlPath ?? DEFAULT_CONTROL_PATH;
    this.upstreamTimeoutMs = options.upstreamTimeoutMs ?? 10_000;
    this.random = this.makeRandom();
    this.metrics = this.freshMetrics();
  }

  /** Starts listening on 127.0.0.1. Port 0 picks a free port. */
  async start(port = 0): Promise<{ port: number; url: string }> {
    const server = createServer((req, res) => this.handle(req, res));
    server.on('connection', (socket) => {
      this.sockets.add(socket);
      socket.on('close', () => this.sockets.delete(socket));
    });
    this.server = server;
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, CHAOS_BIND_ADDRESS, () => {
        server.off('error', reject);
        resolve();
      });
    });
    const bound = (server.address() as { port: number }).port;
    return { port: bound, url: `http://${CHAOS_BIND_ADDRESS}:${bound}` };
  }

  /** Closes the listener, every client socket, upstream request and pending timer. */
  async stop(): Promise<void> {
    for (const timer of this.timers) clearTimeout(timer);
    this.timers.clear();
    for (const request of this.upstreamRequests) request.destroy();
    this.upstreamRequests.clear();
    for (const socket of this.sockets) socket.destroy();
    this.sockets.clear();
    const server = this.server;
    this.server = undefined;
    if (server !== undefined) await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  getMetrics(): ChaosMetrics {
    return structuredClone(this.metrics);
  }

  /** Clears telemetry and restarts the PRNG, so a run can be replayed from the top. */
  reset(): void {
    this.metrics = this.freshMetrics();
    this.pending.clear();
    this.random = this.makeRandom();
  }

  /**
   * Decides what happens to a request. Consumes the PRNG in a fixed order, so the
   * same seed and the same sequence of requests always yields the same plan.
   */
  plan(method: string, path: string): FaultPlan {
    const plan: FaultPlan = { ruleIds: [], delayMs: 0, reset: false, corruptUtf8: false };
    this.rules.forEach((rule, index) => {
      if (!this.matches(rule, method, path)) return;
      plan.ruleIds.push(rule.id ?? `rule-${index}`);
      if (rule.latencyMs !== undefined && this.roll(rule.latencyRate)) {
        plan.delayMs += this.latency(rule.latencyMs);
      }
      if (rule.reset && this.roll(rule.resetRate)) plan.reset = true;
      if (rule.status !== undefined && plan.status === undefined && this.roll(rule.statusRate)) {
        plan.status = {
          code: rule.status,
          ...(rule.retryAfterSeconds !== undefined
            ? { retryAfterSeconds: rule.retryAfterSeconds }
            : {}),
        };
      }
      if (
        rule.truncateAfterBytes !== undefined &&
        plan.truncateAfterBytes === undefined &&
        this.roll(rule.truncateRate)
      ) {
        plan.truncateAfterBytes = rule.truncateAfterBytes;
      }
      if (rule.corruptUtf8 && this.roll(rule.corruptRate)) plan.corruptUtf8 = true;
    });
    return plan;
  }

  private makeRandom(): () => number {
    return this.seed === undefined ? Math.random : createSeededRandom(this.seed);
  }

  private freshMetrics(): ChaosMetrics {
    return {
      seed: this.seed ?? null,
      totalRequests: 0,
      proxied: 0,
      upstreamErrors: 0,
      faultsInjected: {},
      routes: {},
    };
  }

  private roll(rate: number | undefined): boolean {
    const probability = rate ?? 1;
    // Always draw, so a rate of 1 or 0 does not shift the sequence for later rules.
    return this.random() < probability;
  }

  private latency(value: number | { min: number; max: number }): number {
    if (typeof value === 'number') return value;
    return value.min + Math.floor(this.random() * (value.max - value.min + 1));
  }

  private matches(rule: FaultRule, method: string, path: string): boolean {
    const wanted = rule.match?.method === undefined ? [] : [rule.match.method].flat();
    if (wanted.length > 0 && !wanted.some((m) => m.toUpperCase() === method)) return false;
    const pattern = rule.match?.path;
    return pattern === undefined || matchPath(pattern, path);
  }

  private later(callback: () => void, ms: number): void {
    const timer = setTimeout(() => {
      this.timers.delete(timer);
      callback();
    }, ms);
    this.timers.add(timer);
  }

  /** Counts an injected fault. Anything but latency opens a recovery window for the flow. */
  private record(route: RouteMetrics, kind: FaultKind, flowKey: string): void {
    route.faults[kind] = (route.faults[kind] ?? 0) + 1;
    this.metrics.faultsInjected[kind] = (this.metrics.faultsInjected[kind] ?? 0) + 1;
    if (kind !== 'latency' && !this.pending.has(flowKey)) {
      this.pending.set(flowKey, { firstFaultAt: Date.now() });
    }
  }

  private handle(req: IncomingMessage, res: ServerResponse): void {
    const url = new URL(req.url as string, 'http://chaos.local');
    if (url.pathname === this.controlPath || url.pathname.startsWith(`${this.controlPath}/`)) {
      this.control(req, res, url.pathname.slice(this.controlPath.length));
      return;
    }

    const method = (req.method as string).toUpperCase();
    const routeKey = `${method} ${url.pathname}`;
    const route = (this.metrics.routes[routeKey] ??= emptyRoute());
    this.metrics.totalRequests++;
    route.requests++;

    const client = String(req.headers['x-chaos-client-id'] ?? req.socket.remoteAddress);
    const flowKey = `${client} ${method} ${url.pathname}${url.search}`;
    if (this.pending.has(flowKey)) route.retries++;

    const plan = this.plan(method, url.pathname);
    if (plan.delayMs > 0) this.record(route, 'latency', flowKey);

    const proceed = (): void => {
      if (plan.reset) {
        this.record(route, 'reset', flowKey);
        req.resume();
        // A real RST where the platform allows it; a plain destroy otherwise.
        if (typeof req.socket.resetAndDestroy === 'function') req.socket.resetAndDestroy();
        else req.socket.destroy();
        return;
      }
      if (plan.status !== undefined) {
        this.record(route, 'status', flowKey);
        req.resume();
        const body = JSON.stringify({ error: 'chaos fault injected', status: plan.status.code });
        res.writeHead(plan.status.code, {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          'x-chaos-fault': 'status',
          ...(plan.status.retryAfterSeconds !== undefined
            ? { 'retry-after': String(plan.status.retryAfterSeconds) }
            : {}),
        });
        res.end(body);
        return;
      }
      this.forward(req, res, plan, route, flowKey, url);
    };

    if (plan.delayMs > 0) this.later(proceed, plan.delayMs);
    else proceed();
  }

  private forward(
    req: IncomingMessage,
    res: ServerResponse,
    plan: FaultPlan,
    route: RouteMetrics,
    flowKey: string,
    url: URL,
  ): void {
    const target = new URL(
      `${trimTrailingSlashes(this.upstream.pathname)}${url.pathname}${url.search}`,
      this.upstream,
    );
    const headers: OutgoingHttpHeaders = {};
    for (const [name, value] of Object.entries(req.headers)) {
      if (!HOP_BY_HOP.has(name) && name !== 'host' && name !== 'x-chaos-client-id')
        headers[name] = value;
    }
    headers.host = this.upstream.host;
    const send = this.upstream.protocol === 'https:' ? httpsRequest : httpRequest;
    this.metrics.proxied++;

    const upstreamReq = send(target, {
      method: req.method,
      headers,
      timeout: this.upstreamTimeoutMs,
      agent: false,
    });
    this.upstreamRequests.add(upstreamReq);
    const done = (): void => {
      this.upstreamRequests.delete(upstreamReq);
    };
    const fail = (): void => {
      done();
      this.metrics.upstreamErrors++;
      if (res.headersSent) {
        req.socket.destroy();
        return;
      }
      res.writeHead(502, { 'content-type': 'text/plain', 'x-chaos-fault': 'upstream-error' });
      res.end('chaos proxy could not reach the upstream');
    };
    upstreamReq.on('timeout', () => upstreamReq.destroy());
    upstreamReq.on('error', fail);

    upstreamReq.on('response', (upstreamRes) => {
      const responseHeaders: OutgoingHttpHeaders = {};
      for (const [name, value] of Object.entries(upstreamRes.headers)) {
        if (!HOP_BY_HOP.has(name)) responseHeaders[name] = value;
      }
      const status = upstreamRes.statusCode as number;
      const onSuccess = (): void => this.finish(flowKey, route, status);

      if (plan.corruptUtf8) {
        const chunks: Buffer[] = [];
        upstreamRes.on('data', (chunk: Buffer) => chunks.push(chunk));
        upstreamRes.on('end', () => {
          done();
          const body = corruptUtf8(Buffer.concat(chunks));
          this.record(route, 'corrupt-utf8', flowKey);
          responseHeaders['content-length'] = body.length;
          delete responseHeaders['transfer-encoding'];
          res.writeHead(status, responseHeaders);
          res.end(body);
        });
        upstreamRes.on('error', fail);
        return;
      }

      res.writeHead(status, responseHeaders);
      let sent = 0;
      let truncated = false;
      upstreamRes.on('data', (chunk: Buffer) => {
        if (plan.truncateAfterBytes === undefined) {
          res.write(chunk);
          return;
        }
        const room = plan.truncateAfterBytes - sent;
        sent += Math.min(chunk.length, room);
        if (sent < plan.truncateAfterBytes) {
          res.write(chunk);
          return;
        }
        // Cut mid-body: send the allowed prefix, then drop the connection.
        truncated = true;
        this.record(route, 'truncate', flowKey);
        upstreamRes.destroy();
        done();
        res.write(chunk.subarray(0, room), () => req.socket.destroy());
      });
      upstreamRes.on('end', () => {
        done();
        if (truncated) return;
        res.end();
        onSuccess();
      });
      upstreamRes.on('error', fail);
    });

    res.on('close', () => {
      if (!res.writableFinished) upstreamReq.destroy();
    });
    req.pipe(upstreamReq);
  }

  /** A clean answer to a request that had been faulted closes the recovery window. */
  private finish(flowKey: string, route: RouteMetrics, status: number): void {
    const pending = this.pending.get(flowKey);
    if (pending === undefined || status >= 400) return;
    route.recoveries++;
    route.totalRecoveryLatencyMs += Date.now() - pending.firstFaultAt;
    this.pending.delete(flowKey);
  }

  private control(req: IncomingMessage, res: ServerResponse, rest: string): void {
    const json = (status: number, value: unknown): void => {
      const body = JSON.stringify(value, null, 2);
      res.writeHead(status, {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(body),
      });
      res.end(body);
    };
    req.resume();
    if (req.method === 'GET' && (rest === '' || rest === '/metrics')) {
      json(200, this.getMetrics());
    } else if (req.method === 'POST' && rest === '/reset') {
      this.reset();
      json(200, { reset: true });
    } else {
      json(404, { error: 'unknown control endpoint' });
    }
  }
}

/** Overwrites bytes in place with sequences that are never valid UTF-8; length is unchanged. */
export function corruptUtf8(body: Buffer): Buffer {
  const copy = Buffer.from(body);
  if (copy.length === 0) return copy;
  const invalid = [0xff, 0xc0, 0xfe, 0x80];
  const step = Math.max(1, Math.floor(copy.length / 4));
  for (let i = 0, at = 0; at < copy.length; i++, at += step)
    copy[at] = invalid[i % invalid.length] as number;
  return copy;
}
