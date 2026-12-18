import { describe, expect, it, vi } from 'vitest';
import { createHash } from 'node:crypto';
import {
  SRI_RULES,
  SriIntegrityVerifier,
  parseIntegrity,
  runSriCli,
  verifySriIntegrity,
} from '../src/supply-chain/sriVerifier.js';

function sri(content: string, algorithm: 'sha256' | 'sha384' | 'sha512'): string {
  return `${algorithm}-${createHash(algorithm).update(content).digest('base64')}`;
}

const PAGE_URL = 'https://anchor.example/sep24';

function htmlResponse(body: string, status = 200): Response {
  return new Response(body, { status, headers: { 'content-type': 'text/html' } });
}

function assetResponse(body: string, status = 200): Response {
  return new Response(body, { status });
}

function fetchMap(map: Record<string, () => Response | Promise<Response>>): typeof fetch {
  return vi.fn(async (input: string | URL | Request) => {
    const url =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const handler = map[url];
    if (handler === undefined) return assetResponse('missing', 404);
    return handler();
  }) as unknown as typeof fetch;
}

describe('SRI helpers', () => {
  it('parses space-separated integrity tokens and ignores unknown ones', () => {
    expect(parseIntegrity('sha256-abc  sha384-def')).toEqual([
      { algorithm: 'sha256', digest: 'abc' },
      { algorithm: 'sha384', digest: 'def' },
    ]);
    expect(parseIntegrity('md5-abc sha512-')).toEqual([]);
    expect(parseIntegrity('badtoken')).toEqual([]);
  });

  it('verifies using the strongest declared algorithm per W3C SRI', () => {
    const content = 'hello';
    const sha384 = sri(content, 'sha384');
    const sha512 = sri(content, 'sha512');

    expect(verifySriIntegrity(sha384, content)).toMatchObject({ valid: true, checked: true });
    expect(verifySriIntegrity(`${sha384} sha384-wrong`, content)).toMatchObject({ valid: true });
    expect(verifySriIntegrity(`sha384-wrong ${sha384}`, content)).toMatchObject({ valid: true });
    // Strongest is sha512, so a matching sha384 alone is not enough.
    expect(verifySriIntegrity(`${sha384} ${sri('other', 'sha512')}`, content)).toMatchObject({
      valid: false,
      checked: true,
    });
    expect(verifySriIntegrity(sha512, content)).toMatchObject({ valid: true });
    expect(verifySriIntegrity('md5-abc', content)).toMatchObject({ valid: false, checked: false });
  });
});

describe('SriIntegrityVerifier', () => {
  it('extracts external scripts and stylesheets and skips inline/invalid tags', () => {
    const verifier = new SriIntegrityVerifier({ fetchAssets: false });
    const html = `
      <script>inline()</script>
      <script src="https://cdn.example/app.js" integrity="${sri('app', 'sha384')}" crossorigin="anonymous"></script>
      <script src='https://cdn.example/single.js'></script>
      <script src=//cdn.example/bare.js></script>
      <link rel="preload stylesheet" href="/local.css">
      <link href="https://cdn.example/theme.css" rel="Stylesheet">
      <link rel="icon" href="/favicon.ico">
      <link rel="stylesheet">
      <script src="data:text/javascript,evil()"></script>
      <script src="http://[bad"></script>
    `;
    const assets = verifier.parseHtml(html, PAGE_URL);
    expect(assets.map((a) => a.url)).toEqual([
      'https://cdn.example/app.js',
      'https://cdn.example/single.js',
      'https://cdn.example/bare.js',
      'https://anchor.example/local.css',
      'https://cdn.example/theme.css',
    ]);
    expect(assets.find((a) => a.url === 'https://cdn.example/app.js')?.integrity).toBe(
      sri('app', 'sha384'),
    );
    expect(assets.find((a) => a.url === 'https://cdn.example/app.js')?.crossOrigin).toBe(true);
    expect(assets.find((a) => a.url === 'https://anchor.example/local.css')?.crossOrigin).toBe(
      false,
    );
    expect(assets.find((a) => a.url === 'https://anchor.example/local.css')?.integrity).toBeNull();
    expect(verifier.parseHtml('<script src="x"></script>', 'not-a-url')).toEqual([]);
  });

  it('reports no findings on a compliant page with matching digests', async () => {
    const app = 'console.log("app");';
    const css = 'body{color:red}';
    const fetchImpl = fetchMap({
      [PAGE_URL]: () =>
        htmlResponse(`
          <script src="https://cdn.example/app.js" integrity="${sri(app, 'sha384')} ${sri(app, 'sha512')}" crossorigin="anonymous"></script>
          <link rel="stylesheet" href="https://cdn.example/app.css" integrity="${sri(css, 'sha512')}" crossorigin="anonymous">
          <script src="/inline-local.js"></script>
        `),
      'https://cdn.example/app.js': () => assetResponse(app),
      'https://cdn.example/app.css': () => assetResponse(css),
      'https://anchor.example/inline-local.js': () => assetResponse('local()'),
    });
    const verifier = new SriIntegrityVerifier({ fetchImpl });
    const report = await verifier.audit(PAGE_URL);
    expect(report.ok).toBe(true);
    expect(report.findings).toEqual([]);
    expect(report.assets).toHaveLength(3);
  });

  it('flags missing integrity, weak sha256, and missing crossorigin with fix snippets', () => {
    const verifier = new SriIntegrityVerifier({ fetchAssets: false });
    const missing = verifier.checkAsset({
      tag: 'script',
      url: 'https://cdn.example/a.js',
      rawUrl: 'https://cdn.example/a.js',
      crossOrigin: true,
      integrity: null,
      crossorigin: null,
    });
    expect(missing.map((f) => f.rule)).toEqual([
      SRI_RULES.missingIntegrity,
      SRI_RULES.missingCrossorigin,
    ]);
    expect(missing.every((f) => f.snippet === undefined)).toBe(true);

    const weak = verifier.checkAsset(
      {
        tag: 'link',
        url: 'https://cdn.example/a.css',
        rawUrl: 'https://cdn.example/a.css',
        crossOrigin: true,
        integrity: sri('a', 'sha256'),
        crossorigin: 'use-credentials',
      },
      'a',
    );
    expect(weak.map((f) => f.rule)).toEqual([
      SRI_RULES.weakAlgorithm,
      SRI_RULES.missingCrossorigin,
    ]);
    expect(weak[0]?.snippet).toContain('integrity="sha512-');
    expect(weak[1]?.snippet).toContain('crossorigin="anonymous"');
  });

  it('includes a ready-to-paste sha384 snippet for missing integrity', () => {
    const verifier = new SriIntegrityVerifier({ fetchAssets: false });
    const findings = verifier.checkAsset(
      {
        tag: 'script',
        url: 'https://cdn.example/a.js',
        rawUrl: 'https://cdn.example/a.js',
        crossOrigin: true,
        integrity: null,
        crossorigin: 'anonymous',
      },
      'asset-body',
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]?.snippet).toBe(
      `integrity="${sri('asset-body', 'sha384')}" crossorigin="anonymous"`,
    );
  });

  it('detects tampered CDN payloads and suggests corrected integrity', () => {
    const verifier = new SriIntegrityVerifier({ fetchAssets: false });
    const findings = verifier.checkAsset(
      {
        tag: 'script',
        url: 'https://cdn.example/a.js',
        rawUrl: 'https://cdn.example/a.js',
        crossOrigin: true,
        integrity: sri('good', 'sha384'),
        crossorigin: 'anonymous',
      },
      'evil',
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]?.rule).toBe(SRI_RULES.mismatch);
    expect(findings[0]?.severity).toBe('error');
    expect(findings[0]?.snippet).toBe(
      `integrity="${sri('evil', 'sha384')}" crossorigin="anonymous"`,
    );
  });

  it('ignores same-origin tags without integrity and unknown algorithms', () => {
    const verifier = new SriIntegrityVerifier({ fetchAssets: false });
    const sameOrigin = verifier.checkAsset(
      {
        tag: 'script',
        url: 'https://anchor.example/local.js',
        rawUrl: '/local.js',
        crossOrigin: false,
        integrity: null,
        crossorigin: null,
      },
      'local',
    );
    expect(sameOrigin).toEqual([]);

    const unknown = verifier.checkAsset(
      {
        tag: 'script',
        url: 'https://cdn.example/a.js',
        rawUrl: 'https://cdn.example/a.js',
        crossOrigin: true,
        integrity: 'md5-abc',
        crossorigin: 'anonymous',
      },
      'body',
    );
    expect(unknown).toEqual([]);
  });

  it('reports unreachable pages, assets, and HTTP errors', async () => {
    const unreachable = new SriIntegrityVerifier({
      fetchImpl: (async () => {
        throw new Error('offline');
      }) as unknown as typeof fetch,
    });
    const r1 = await unreachable.audit(PAGE_URL);
    expect(r1.ok).toBe(false);
    expect(r1.findings[0]?.rule).toBe(SRI_RULES.unreachable);
    expect(r1.findings[0]?.message).toContain('offline');

    const httpError = await new SriIntegrityVerifier({
      fetchImpl: async () => htmlResponse('nope', 503),
    }).audit(PAGE_URL);
    expect(httpError.ok).toBe(false);
    expect(httpError.findings[0]?.message).toContain('HTTP 503');

    const assetIssues = new SriIntegrityVerifier({
      fetchImpl: fetchMap({
        [PAGE_URL]: () =>
          htmlResponse(`
            <script src="https://cdn.example/missing.js" integrity="${sri('a', 'sha384')}" crossorigin="anonymous"></script>
            <script src="https://cdn.example/throws.js" integrity="${sri('a', 'sha384')}" crossorigin="anonymous"></script>
          `),
        'https://cdn.example/throws.js': () => {
          throw new Error('refused');
        },
      }),
    });
    const r2 = await assetIssues.audit(PAGE_URL);
    expect(r2.ok).toBe(true);
    expect(r2.findings.filter((f) => f.rule === SRI_RULES.assetUnreachable)).toHaveLength(2);
    expect(r2.findings.map((f) => f.message).join(' ')).toContain('HTTP 404');
    expect(r2.findings.map((f) => f.message).join(' ')).toContain('refused');
  });

  it('supports disabling asset fetches', async () => {
    const fetchImpl = fetchMap({
      [PAGE_URL]: () => htmlResponse('<script src="https://cdn.example/a.js"></script>'),
    });
    const verifier = new SriIntegrityVerifier({ fetchImpl, fetchAssets: false });
    const report = await verifier.audit(PAGE_URL);
    expect(report.ok).toBe(false);
    expect(report.findings.some((f) => f.rule === SRI_RULES.missingIntegrity)).toBe(true);
    expect(report.findings.every((f) => f.snippet === undefined)).toBe(true);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });
});

describe('runSriCli', () => {
  function capture(): { out: string[]; err: string[]; restore: () => void } {
    const out: string[] = [];
    const err: string[] = [];
    const outSpy = vi.spyOn(process.stdout, 'write').mockImplementation((chunk: unknown) => {
      out.push(String(chunk));
      return true;
    });
    const errSpy = vi.spyOn(process.stderr, 'write').mockImplementation((chunk: unknown) => {
      err.push(String(chunk));
      return true;
    });
    return {
      out,
      err,
      restore: () => {
        outSpy.mockRestore();
        errSpy.mockRestore();
      },
    };
  }

  it('validates arguments and supports --help', async () => {
    const io = capture();
    try {
      expect(await runSriCli([])).toBe(2);
      expect(await runSriCli(['--url'])).toBe(2);
      expect(await runSriCli(['--url', 'not a url'])).toBe(2);
      expect(await runSriCli(['--wat'])).toBe(2);
      expect(await runSriCli(['--help'])).toBe(0);
      expect(io.err.join('')).toContain('--url is required');
      expect(io.out.join('')).toContain('USAGE');
    } finally {
      io.restore();
    }
  });

  it('prints JSON and text reports with exit codes', async () => {
    const io = capture();
    const goodFetch = fetchMap({
      [PAGE_URL]: () =>
        htmlResponse(
          `<script src="https://cdn.example/a.js" integrity="${sri('a', 'sha384')}" crossorigin="anonymous"></script>`,
        ),
      'https://cdn.example/a.js': () => assetResponse('a'),
    });
    try {
      expect(await runSriCli(['--url', PAGE_URL, '--json'], { fetchImpl: goodFetch })).toBe(0);
      expect(JSON.parse(io.out.join('')).ok).toBe(true);

      const badFetch = fetchMap({
        [PAGE_URL]: () => htmlResponse('<script src="https://cdn.example/a.js"></script>'),
        'https://cdn.example/a.js': () => assetResponse('a'),
      });
      expect(await runSriCli(['-u', PAGE_URL], { fetchImpl: badFetch })).toBe(1);
      expect(io.out.join('')).toContain('Fix: integrity="sha384-');
      expect(io.out.join('')).toContain('[error]');

      const noIssuesFetch = fetchMap({
        [PAGE_URL]: () => htmlResponse('<script src="/local.js"></script>'),
        'https://anchor.example/local.js': () => assetResponse('local'),
      });
      expect(await runSriCli(['--url', PAGE_URL], { fetchImpl: noIssuesFetch })).toBe(0);
      expect(io.out.join('')).toContain('No SRI issues found.');

      const noFetch = fetchMap({
        [PAGE_URL]: () => htmlResponse('<script src="https://cdn.example/a.js"></script>'),
      });
      expect(
        await runSriCli(['--url', PAGE_URL, '--no-fetch-assets'], { fetchImpl: noFetch }),
      ).toBe(1);
    } finally {
      io.restore();
    }
  });
});
