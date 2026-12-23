/**
 * HTTP redirect-chain inspector and canonical-URL normalizer.
 *
 * `/.well-known/stellar.toml` and the SEP endpoints are allowed to redirect, but
 * a misconfigured load balancer turns that into loops, long chains, silent
 * HTTPS-to-HTTP downgrades, CORS headers that vanish halfway, or a POST that a
 * client rewrites into a GET. The inspector walks a chain one hop at a time
 * (`redirect: "manual"`), records what every hop said, and reports the hazards
 * together with the direct URL the anchor should publish instead.
 *
 * The walk never follows a cycle: the first revisited URL ends it. Probe
 * requests carry no credentials. `credentialed` only tells the analysis that the
 * real client sends an `Authorization` header, so cross-origin hops can be
 * classified as leak hazards.
 */

import { errorMessage, fetchWithTimeout } from '../protocols/verifierSupport.js';

export type RedirectSeverity = 'error' | 'warning' | 'info';

export const REDIRECT_RULES = {
  loop: 'redirect/loop',
  hopCap: 'redirect/hop-cap',
  tooManyHops: 'redirect/too-many-hops',
  downgrade: 'redirect/https-downgrade',
  methodMutation: 'redirect/method-mutation',
  corsDropped: 'redirect/cors-dropped',
  corsMissing: 'redirect/cors-missing',
  credentialLeak: 'redirect/credential-leak',
  crossOrigin: 'redirect/cross-origin',
  missingLocation: 'redirect/missing-location',
  invalidLocation: 'redirect/invalid-location',
  unsupportedScheme: 'redirect/unsupported-scheme',
  fetchFailed: 'redirect/fetch-failed',
  invalidUrl: 'redirect/invalid-url',
  finalStatus: 'redirect/final-status',
} as const;

/** More redirects than this is flagged: wallets and browsers give up around here. */
export const RECOMMENDED_MAX_REDIRECTS = 3;

/** Default ceiling on hops the walker will fetch. */
export const DEFAULT_MAX_HOPS = 10;

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export interface RedirectFinding {
  rule: string;
  severity: RedirectSeverity;
  message: string;
  /** 1-based hop the finding belongs to, when it concerns one. */
  hop?: number;
}

export interface RedirectHop {
  step: number;
  url: string;
  protocol: string;
  status?: number;
  /** Raw `Location` header. */
  location?: string;
  /** `Location` resolved against this hop's URL (RFC 9110 section 10.2.2). */
  resolvedLocation?: string;
  /** Value of `Access-Control-Allow-Origin` on this response. */
  cors?: string;
  error?: string;
}

export interface RedirectReport {
  startUrl: string;
  method: string;
  finalUrl: string;
  redirectCount: number;
  hops: RedirectHop[];
  findings: RedirectFinding[];
  /** Direct URL to publish instead of the chain, when one is known. */
  recommendedUrl?: string;
  ok: boolean;
}

export interface RedirectInspectorOptions {
  fetchImpl?: typeof fetch;
  /** Maximum number of requests issued. Default {@link DEFAULT_MAX_HOPS}. */
  maxHops?: number;
  timeoutMs?: number;
  /** HTTP method of the request being inspected. Default `GET`. */
  method?: string;
  /** `Origin` sent with every probe so servers answer with CORS headers. */
  origin?: string;
  /** The real client sends `Authorization`; enables credential-leak analysis. */
  credentialed?: boolean;
}

/**
 * Canonical form of a URL: resolved against `base`, fragment dropped, host
 * lower-cased, default port and dot-segments removed (the WHATWG parser does
 * the last three), an empty path spelled `/`.
 */
export function normalizeUrl(input: string, base?: string): string {
  const url = new URL(input, base);
  url.hash = '';
  return url.href;
}

export class RedirectChainInspector {
  private readonly fetchImpl: typeof fetch;
  private readonly maxHops: number;
  private readonly timeoutMs: number;
  private readonly method: string;
  private readonly origin: string | undefined;
  private readonly credentialed: boolean;

  constructor(options: RedirectInspectorOptions = {}) {
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.maxHops = options.maxHops ?? DEFAULT_MAX_HOPS;
    this.timeoutMs = options.timeoutMs ?? 5000;
    this.method = (options.method ?? 'GET').toUpperCase();
    this.origin = options.origin;
    this.credentialed = options.credentialed === true;
    if (!Number.isInteger(this.maxHops) || this.maxHops < 1) {
      throw new Error('maxHops must be a positive integer.');
    }
  }

  async inspect(startUrl: string): Promise<RedirectReport> {
    const findings: RedirectFinding[] = [];
    const hops: RedirectHop[] = [];
    let current: string;
    try {
      current = normalizeUrl(startUrl);
      const protocol = new URL(current).protocol;
      if (protocol !== 'http:' && protocol !== 'https:') throw new Error('unsupported scheme');
    } catch {
      findings.push({
        rule: REDIRECT_RULES.invalidUrl,
        severity: 'error',
        message: `"${startUrl}" is not an absolute http(s) URL.`,
      });
      return this.finish(startUrl, startUrl, hops, findings);
    }

    const visited = new Set<string>([current]);
    const startNormalized = current;
    let completed = false;

    for (let step = 1; step <= this.maxHops; step++) {
      const hop: RedirectHop = { step, url: current, protocol: new URL(current).protocol };
      hops.push(hop);

      let response: Response;
      try {
        response = await fetchWithTimeout(
          this.fetchImpl,
          current,
          {
            method: this.method,
            redirect: 'manual',
            headers: this.origin === undefined ? {} : { Origin: this.origin },
          },
          this.timeoutMs,
        );
      } catch (error) {
        hop.error = errorMessage(error);
        findings.push({
          rule: REDIRECT_RULES.fetchFailed,
          severity: 'error',
          message: `Hop ${step} (${current}) failed: ${hop.error}.`,
          hop: step,
        });
        completed = true;
        break;
      }
      // Only the headers matter; never pull a body through a probe.
      await response.body?.cancel();

      hop.status = response.status;
      const cors = response.headers.get('access-control-allow-origin');
      if (cors !== null) hop.cors = cors;

      if (!REDIRECT_STATUSES.has(response.status)) {
        completed = true;
        break;
      }

      const location = response.headers.get('location');
      if (location === null || location.trim() === '') {
        findings.push({
          rule: REDIRECT_RULES.missingLocation,
          severity: 'error',
          message: `Hop ${step} answered ${response.status} without a Location header.`,
          hop: step,
        });
        completed = true;
        break;
      }
      hop.location = location;

      let next: string;
      try {
        next = normalizeUrl(location, current);
      } catch {
        findings.push({
          rule: REDIRECT_RULES.invalidLocation,
          severity: 'error',
          message: `Hop ${step} has an unparsable Location "${location}".`,
          hop: step,
        });
        completed = true;
        break;
      }
      hop.resolvedLocation = next;

      const nextUrl = new URL(next);
      if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
        findings.push({
          rule: REDIRECT_RULES.unsupportedScheme,
          severity: 'error',
          message: `Hop ${step} redirects to a ${nextUrl.protocol} URL, which HTTP clients will not follow.`,
          hop: step,
        });
        completed = true;
        break;
      }

      this.analyseTransition(hop, current, next, findings);

      if (visited.has(next)) {
        findings.push({
          rule: REDIRECT_RULES.loop,
          severity: 'error',
          message: `Redirect loop: hop ${step} points back to ${next}.`,
          hop: step,
        });
        completed = true;
        break;
      }
      visited.add(next);
      current = next;
    }

    if (!completed) {
      findings.push({
        rule: REDIRECT_RULES.hopCap,
        severity: 'error',
        message: `Gave up after ${this.maxHops} requests without reaching a final response.`,
      });
    }

    return this.finish(startUrl, startNormalized, hops, findings);
  }

  private analyseTransition(
    hop: RedirectHop,
    from: string,
    to: string,
    findings: RedirectFinding[],
  ): void {
    const a = new URL(from);
    const b = new URL(to);
    const status = hop.status as number;

    if (a.protocol === 'https:' && b.protocol === 'http:') {
      findings.push({
        rule: REDIRECT_RULES.downgrade,
        severity: 'error',
        message: `Hop ${hop.step} downgrades from HTTPS to HTTP (${from} -> ${to}).`,
        hop: hop.step,
      });
    }

    if (this.method === 'POST' && (status === 301 || status === 302)) {
      findings.push({
        rule: REDIRECT_RULES.methodMutation,
        severity: 'warning',
        message: `Hop ${hop.step} answers a POST with ${status}; clients may re-send it as GET and drop the body. Use 307 or 308.`,
        hop: hop.step,
      });
    }

    if (a.origin !== b.origin) {
      if (this.credentialed) {
        findings.push({
          rule: REDIRECT_RULES.credentialLeak,
          severity: 'error',
          message: `Hop ${hop.step} crosses origins (${a.origin} -> ${b.origin}); a client that sends Authorization may forward it to ${b.origin}.`,
          hop: hop.step,
        });
      } else {
        findings.push({
          rule: REDIRECT_RULES.crossOrigin,
          severity: 'info',
          message: `Hop ${hop.step} crosses origins (${a.origin} -> ${b.origin}).`,
          hop: hop.step,
        });
      }
    }
  }

  private finish(
    startUrl: string,
    startNormalized: string,
    hops: RedirectHop[],
    findings: RedirectFinding[],
  ): RedirectReport {
    const last = hops[hops.length - 1];
    const redirectCount = hops.filter((h) => h.resolvedLocation !== undefined).length;
    const finalUrl = last === undefined ? startNormalized : last.url;
    const hasLoopOrFailure = findings.some((f) => f.severity === 'error');

    if (redirectCount > RECOMMENDED_MAX_REDIRECTS) {
      findings.push({
        rule: REDIRECT_RULES.tooManyHops,
        severity: 'warning',
        message: `${redirectCount} redirects before the final response; keep chains to ${RECOMMENDED_MAX_REDIRECTS} or fewer.`,
      });
    }

    this.analyseCors(hops, findings);

    const finalHop = last !== undefined && last.resolvedLocation === undefined ? last : undefined;
    if (finalHop?.status !== undefined && (finalHop.status < 200 || finalHop.status >= 300)) {
      findings.push({
        rule: REDIRECT_RULES.finalStatus,
        severity: 'warning',
        message: `The chain ends with HTTP ${finalHop.status}.`,
        hop: finalHop.step,
      });
    }

    const reachedFinal =
      finalHop?.status !== undefined && finalHop.status >= 200 && finalHop.status < 300;
    const report: RedirectReport = {
      startUrl,
      method: this.method,
      finalUrl,
      redirectCount,
      hops,
      findings,
      ok: !findings.some((f) => f.severity === 'error'),
    };
    if (reachedFinal && !hasLoopOrFailure && finalUrl !== startNormalized) {
      report.recommendedUrl = finalUrl;
    }
    return report;
  }

  /** A CORS header that appears on one response and disappears on a later one. */
  private analyseCors(hops: RedirectHop[], findings: RedirectFinding[]): void {
    const answered = hops.filter((h) => h.status !== undefined);
    const firstWith = answered.findIndex((h) => h.cors !== undefined);
    if (firstWith >= 0) {
      const lost = answered.slice(firstWith + 1).find((h) => h.cors === undefined);
      if (lost !== undefined) {
        findings.push({
          rule: REDIRECT_RULES.corsDropped,
          severity: 'warning',
          message: `Access-Control-Allow-Origin is present on hop ${(answered[firstWith] as RedirectHop).step} but missing on hop ${lost.step}; browser wallets will reject the chain.`,
          hop: lost.step,
        });
      }
      return;
    }
    const last = answered[answered.length - 1];
    if (last?.status !== undefined && last.status >= 200 && last.status < 300) {
      findings.push({
        rule: REDIRECT_RULES.corsMissing,
        severity: 'warning',
        message: 'No hop sends Access-Control-Allow-Origin; SEP-1 requires it on stellar.toml.',
        hop: last.step,
      });
    }
  }
}

/** Visual hop-by-hop trace followed by findings and the recommended URL. */
export function renderRedirectTrace(report: RedirectReport): string {
  const lines = [`Redirect trace (${report.method}) for ${report.startUrl}`];
  for (const hop of report.hops) {
    const status = hop.status === undefined ? 'ERR' : String(hop.status);
    const cors = hop.cors === undefined ? 'no CORS' : `CORS ${hop.cors}`;
    lines.push(
      `  ${hop.step}. [${status}] ${hop.url}  (${hop.protocol.replace(':', '')}, ${cors})`,
    );
    if (hop.location !== undefined) {
      lines.push(`       |  Location: ${hop.location}`);
      lines.push(`       v  ${hop.resolvedLocation ?? '(unresolved)'}`);
    }
    if (hop.error !== undefined) lines.push(`       !  ${hop.error}`);
  }
  lines.push(`Redirects: ${report.redirectCount}`);
  if (report.findings.length === 0) lines.push('No findings.');
  for (const f of report.findings)
    lines.push(`  ${f.severity.toUpperCase()} ${f.rule}: ${f.message}`);
  if (report.recommendedUrl !== undefined) {
    lines.push(`Recommended canonical URL: ${report.recommendedUrl}`);
  }
  return `${lines.join('\n')}\n`;
}
