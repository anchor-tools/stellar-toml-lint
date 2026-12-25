import { describe, expect, it } from 'vitest';
import {
  DEFAULT_MAX_HOPS,
  REDIRECT_RULES,
  RedirectChainInspector,
  normalizeUrl,
  renderRedirectTrace,
} from '../../src/resilience/redirectChainInspector.js';

type Step = { status: number; headers?: Record<string, string> } | Error;

/** A scripted server keyed by normalized URL; records every request it saw. */
function server(routes: Record<string, Step>): {
  fetchImpl: typeof fetch;
  calls: { url: string; init: RequestInit }[];
} {
  const calls: { url: string; init: RequestInit }[] = [];
  const fetchImpl = (async (input: string, init: RequestInit) => {
    calls.push({ url: input, init });
    const step = routes[input];
    if (step === undefined) return new Response('nope', { status: 404 });
    if (step instanceof Error) throw step;
    return new Response(step.status === 200 ? 'ok' : null, {
      status: step.status,
      headers: step.headers ?? {},
    });
  }) as unknown as typeof fetch;
  return { fetchImpl, calls };
}

const rules = (r: { findings: { rule: string }[] }): string[] => r.findings.map((f) => f.rule);

describe('normalizeUrl', () => {
  it('drops fragments and default ports, lowercases hosts and resolves dot segments', () => {
    expect(normalizeUrl('HTTPS://Example.COM:443/a/./b/../c#frag')).toBe('https://example.com/a/c');
    expect(normalizeUrl('http://example.com')).toBe('http://example.com/');
  });

  it('resolves relative references against a base per RFC 9110', () => {
    expect(normalizeUrl('/x?y=1', 'https://a.test/p/q')).toBe('https://a.test/x?y=1');
    expect(normalizeUrl('r', 'https://a.test/p/q')).toBe('https://a.test/p/r');
    expect(normalizeUrl('//b.test/z', 'https://a.test/p')).toBe('https://b.test/z');
  });

  it('throws on garbage', () => {
    expect(() => normalizeUrl('::not a url')).toThrow();
  });
});

describe('RedirectChainInspector', () => {
  it('reports a direct 200 with no redirects and no recommendation', async () => {
    const { fetchImpl, calls } = server({
      'https://a.test/.well-known/stellar.toml': {
        status: 200,
        headers: { 'access-control-allow-origin': '*' },
      },
    });
    const report = await new RedirectChainInspector({
      fetchImpl,
      origin: 'https://wallet.test',
    }).inspect('https://a.test/.well-known/stellar.toml#x');
    expect(report.ok).toBe(true);
    expect(report.redirectCount).toBe(0);
    expect(report.findings).toEqual([]);
    expect(report.recommendedUrl).toBeUndefined();
    expect(calls).toHaveLength(1);
    expect(calls[0]?.init.redirect).toBe('manual');
    expect(calls[0]?.init.headers).toEqual({ Origin: 'https://wallet.test' });
    expect(renderRedirectTrace(report)).toContain('No findings.');
  });

  it('follows a clean single hop with a relative Location and recommends the direct URL', async () => {
    const { fetchImpl } = server({
      'https://a.test/.well-known/stellar.toml': {
        status: 308,
        headers: { location: '/static/stellar.toml', 'access-control-allow-origin': '*' },
      },
      'https://a.test/static/stellar.toml': {
        status: 200,
        headers: { 'access-control-allow-origin': '*' },
      },
    });
    const report = await new RedirectChainInspector({ fetchImpl }).inspect(
      'https://a.test/.well-known/stellar.toml',
    );
    expect(report.ok).toBe(true);
    expect(report.redirectCount).toBe(1);
    expect(report.hops[0]).toMatchObject({
      step: 1,
      status: 308,
      location: '/static/stellar.toml',
      resolvedLocation: 'https://a.test/static/stellar.toml',
      protocol: 'https:',
    });
    expect(report.recommendedUrl).toBe('https://a.test/static/stellar.toml');
    const trace = renderRedirectTrace(report);
    expect(trace).toContain('1. [308] https://a.test/.well-known/stellar.toml');
    expect(trace).toContain('Recommended canonical URL: https://a.test/static/stellar.toml');
  });

  it('aborts on the first cycle instead of following it', async () => {
    const { fetchImpl, calls } = server({
      'https://a.test/a': { status: 302, headers: { location: '/b' } },
      'https://a.test/b': { status: 302, headers: { location: 'https://A.test:443/a#again' } },
    });
    const report = await new RedirectChainInspector({ fetchImpl }).inspect('https://a.test/a');
    expect(rules(report)).toContain(REDIRECT_RULES.loop);
    expect(report.ok).toBe(false);
    expect(calls).toHaveLength(2);
    expect(report.recommendedUrl).toBeUndefined();
  });

  it('flags an immediate self-redirect', async () => {
    const { fetchImpl, calls } = server({
      'https://a.test/': { status: 301, headers: { location: 'https://a.test/' } },
    });
    const report = await new RedirectChainInspector({ fetchImpl }).inspect('https://a.test');
    expect(rules(report)).toContain(REDIRECT_RULES.loop);
    expect(calls).toHaveLength(1);
  });

  it('flags HTTPS to HTTP downgrades and withholds a recommendation', async () => {
    const { fetchImpl } = server({
      'https://a.test/x': { status: 301, headers: { location: 'http://a.test/x' } },
      'http://a.test/x': { status: 200, headers: { 'access-control-allow-origin': '*' } },
    });
    const report = await new RedirectChainInspector({ fetchImpl }).inspect('https://a.test/x');
    const finding = report.findings.find((f) => f.rule === REDIRECT_RULES.downgrade);
    expect(finding).toMatchObject({ severity: 'error', hop: 1 });
    expect(report.recommendedUrl).toBeUndefined();
    expect(report.hops[1]?.protocol).toBe('http:');
  });

  it('does not flag an HTTP to HTTPS upgrade', async () => {
    const { fetchImpl } = server({
      'http://a.test/x': { status: 301, headers: { location: 'https://a.test/x' } },
      'https://a.test/x': { status: 200, headers: { 'access-control-allow-origin': '*' } },
    });
    const report = await new RedirectChainInspector({ fetchImpl }).inspect('http://a.test/x');
    expect(rules(report)).not.toContain(REDIRECT_RULES.downgrade);
    expect(report.recommendedUrl).toBe('https://a.test/x');
  });

  it('warns when a chain is longer than three redirects', async () => {
    const routes: Record<string, Step> = {};
    for (let i = 0; i < 4; i++) {
      routes[`https://a.test/${i}`] = {
        status: 307,
        headers: { location: `/${i + 1}`, 'access-control-allow-origin': '*' },
      };
    }
    routes['https://a.test/4'] = { status: 200, headers: { 'access-control-allow-origin': '*' } };
    const report = await new RedirectChainInspector({
      fetchImpl: server(routes).fetchImpl,
    }).inspect('https://a.test/0');
    expect(report.redirectCount).toBe(4);
    expect(rules(report)).toContain(REDIRECT_RULES.tooManyHops);
    expect(report.ok).toBe(true);
  });

  it('stops at the hop cap', async () => {
    const routes: Record<string, Step> = {};
    for (let i = 0; i < 20; i++)
      routes[`https://a.test/${i}`] = { status: 302, headers: { location: `/${i + 1}` } };
    const { fetchImpl, calls } = server(routes);
    const report = await new RedirectChainInspector({ fetchImpl, maxHops: 3 }).inspect(
      'https://a.test/0',
    );
    expect(rules(report)).toContain(REDIRECT_RULES.hopCap);
    expect(calls).toHaveLength(3);
    expect(DEFAULT_MAX_HOPS).toBe(10);
  });

  it('rejects a non-positive hop cap', () => {
    expect(() => new RedirectChainInspector({ maxHops: 0 })).toThrow(/positive integer/);
    expect(() => new RedirectChainInspector({ maxHops: 1.5 })).toThrow(/positive integer/);
  });

  it('warns about 301/302 on POST but accepts 307/308', async () => {
    const make = (status: number) =>
      server({
        'https://a.test/pay': {
          status,
          headers: { location: '/pay2', 'access-control-allow-origin': '*' },
        },
        'https://a.test/pay2': { status: 200, headers: { 'access-control-allow-origin': '*' } },
      }).fetchImpl;
    for (const status of [301, 302]) {
      const report = await new RedirectChainInspector({
        fetchImpl: make(status),
        method: 'post',
      }).inspect('https://a.test/pay');
      expect(report.method).toBe('POST');
      expect(rules(report)).toContain(REDIRECT_RULES.methodMutation);
    }
    for (const status of [307, 308]) {
      const report = await new RedirectChainInspector({
        fetchImpl: make(status),
        method: 'POST',
      }).inspect('https://a.test/pay');
      expect(rules(report)).not.toContain(REDIRECT_RULES.methodMutation);
    }
    const get = await new RedirectChainInspector({ fetchImpl: make(302) }).inspect(
      'https://a.test/pay',
    );
    expect(rules(get)).not.toContain(REDIRECT_RULES.methodMutation);
  });

  it('detects CORS headers lost mid-chain', async () => {
    const { fetchImpl } = server({
      'https://a.test/a': {
        status: 302,
        headers: { location: '/b', 'access-control-allow-origin': '*' },
      },
      'https://a.test/b': { status: 302, headers: { location: '/c' } },
      'https://a.test/c': { status: 200 },
    });
    const report = await new RedirectChainInspector({ fetchImpl }).inspect('https://a.test/a');
    const finding = report.findings.find((f) => f.rule === REDIRECT_RULES.corsDropped);
    expect(finding?.hop).toBe(2);
    expect(rules(report)).not.toContain(REDIRECT_RULES.corsMissing);
    expect(renderRedirectTrace(report)).toContain('CORS *');
  });

  it('does not report a CORS drop when every later hop keeps the header', async () => {
    const { fetchImpl } = server({
      'https://a.test/a': { status: 200, headers: { 'access-control-allow-origin': '*' } },
    });
    const report = await new RedirectChainInspector({ fetchImpl }).inspect('https://a.test/a');
    expect(rules(report)).toEqual([]);
  });

  it('reports a final success response that never sends CORS headers', async () => {
    const { fetchImpl } = server({ 'https://a.test/a': { status: 200 } });
    const report = await new RedirectChainInspector({ fetchImpl }).inspect('https://a.test/a');
    expect(rules(report)).toEqual([REDIRECT_RULES.corsMissing]);
  });

  it('flags cross-origin hops as credential-leak hazards for credentialed clients', async () => {
    const routes: Record<string, Step> = {
      'https://a.test/a': {
        status: 307,
        headers: { location: 'https://b.test/a', 'access-control-allow-origin': '*' },
      },
      'https://b.test/a': { status: 200, headers: { 'access-control-allow-origin': '*' } },
    };
    const leaky = await new RedirectChainInspector({
      fetchImpl: server(routes).fetchImpl,
      credentialed: true,
    }).inspect('https://a.test/a');
    expect(leaky.findings.find((f) => f.rule === REDIRECT_RULES.credentialLeak)).toMatchObject({
      severity: 'error',
    });
    expect(leaky.ok).toBe(false);

    const plain = await new RedirectChainInspector({ fetchImpl: server(routes).fetchImpl }).inspect(
      'https://a.test/a',
    );
    expect(plain.ok).toBe(true);
    expect(plain.findings.find((f) => f.rule === REDIRECT_RULES.crossOrigin)).toMatchObject({
      severity: 'info',
    });
  });

  it('treats a different port or scheme as a different origin', async () => {
    const { fetchImpl } = server({
      'https://a.test/a': { status: 302, headers: { location: 'https://a.test:8443/a' } },
      'https://a.test:8443/a': { status: 200 },
    });
    const report = await new RedirectChainInspector({ fetchImpl, credentialed: true }).inspect(
      'https://a.test/a',
    );
    expect(rules(report)).toContain(REDIRECT_RULES.credentialLeak);
  });

  it('reports a redirect without Location', async () => {
    const { fetchImpl } = server({ 'https://a.test/a': { status: 302 } });
    const report = await new RedirectChainInspector({ fetchImpl }).inspect('https://a.test/a');
    expect(rules(report)).toContain(REDIRECT_RULES.missingLocation);
    const blank = await new RedirectChainInspector({
      fetchImpl: server({ 'https://a.test/a': { status: 302, headers: { location: ' ' } } })
        .fetchImpl,
    }).inspect('https://a.test/a');
    expect(rules(blank)).toContain(REDIRECT_RULES.missingLocation);
  });

  it('reports an unparsable Location', async () => {
    const { fetchImpl } = server({
      'https://a.test/a': { status: 302, headers: { location: 'http://' } },
    });
    const report = await new RedirectChainInspector({ fetchImpl }).inspect('https://a.test/a');
    expect(rules(report)).toContain(REDIRECT_RULES.invalidLocation);
  });

  it('refuses non-HTTP schemes', async () => {
    const { fetchImpl } = server({
      'https://a.test/a': { status: 302, headers: { location: 'ftp://a.test/file' } },
    });
    const report = await new RedirectChainInspector({ fetchImpl }).inspect('https://a.test/a');
    expect(rules(report)).toContain(REDIRECT_RULES.unsupportedScheme);
  });

  it('reports transport failures and non-error throws', async () => {
    const failing = await new RedirectChainInspector({
      fetchImpl: server({ 'https://a.test/a': new Error('ECONNRESET') }).fetchImpl,
    }).inspect('https://a.test/a');
    expect(rules(failing)).toEqual([REDIRECT_RULES.fetchFailed]);
    expect(failing.hops[0]?.error).toBe('ECONNRESET');
    expect(renderRedirectTrace(failing)).toContain('[ERR]');
    expect(renderRedirectTrace(failing)).toContain('!  ECONNRESET');

    const thrown = await new RedirectChainInspector({
      fetchImpl: (() => Promise.reject('boom')) as unknown as typeof fetch,
    }).inspect('https://a.test/a');
    expect(thrown.hops[0]?.error).toBe('boom');
  });

  it('warns when the chain ends in a non-2xx response', async () => {
    const { fetchImpl } = server({
      'https://a.test/a': { status: 302, headers: { location: '/missing' } },
    });
    const report = await new RedirectChainInspector({ fetchImpl }).inspect('https://a.test/a');
    expect(report.findings.find((f) => f.rule === REDIRECT_RULES.finalStatus)?.message).toContain(
      '404',
    );
    expect(report.recommendedUrl).toBeUndefined();
  });

  it('rejects start URLs that are not absolute http(s)', async () => {
    const { fetchImpl, calls } = server({});
    const inspector = new RedirectChainInspector({ fetchImpl });
    for (const bad of ['nope', 'ftp://a.test/x']) {
      const report = await inspector.inspect(bad);
      expect(rules(report)).toEqual([REDIRECT_RULES.invalidUrl]);
      expect(report.finalUrl).toBe(bad);
      expect(report.ok).toBe(false);
    }
    expect(calls).toHaveLength(0);
  });

  it('uses the global fetch and default settings when none are injected', async () => {
    const inspector = new RedirectChainInspector();
    const report = await inspector.inspect('nope');
    expect(report.ok).toBe(false);
  });

  it('times out slow hops', async () => {
    const fetchImpl = ((_: string, init: RequestInit) =>
      new Promise((_resolve, reject) => {
        init.signal?.addEventListener('abort', () => reject(new Error('aborted')));
      })) as unknown as typeof fetch;
    const report = await new RedirectChainInspector({ fetchImpl, timeoutMs: 20 }).inspect(
      'https://a.test/a',
    );
    expect(rules(report)).toEqual([REDIRECT_RULES.fetchFailed]);
  });

  it('renders Location arrows for redirect hops', async () => {
    const { fetchImpl } = server({
      'https://a.test/a': { status: 301, headers: { location: 'http://' } },
    });
    const report = await new RedirectChainInspector({ fetchImpl }).inspect('https://a.test/a');
    expect(renderRedirectTrace(report)).toContain('(unresolved)');
  });
});
