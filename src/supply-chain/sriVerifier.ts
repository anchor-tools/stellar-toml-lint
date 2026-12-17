/**
 * Subresource Integrity (SRI) verifier for SEP-24 interactive webviews.
 *
 * Extracts external scripts and stylesheets from anchor HTML, flags missing or
 * weak integrity protections on cross-origin assets, and optionally fetches
 * each asset to verify that its SHA-384/SHA-512 digest matches the declared
 * `integrity` attribute.
 */
import { createHash } from 'node:crypto';

export type SriSeverity = 'error' | 'warning';

export interface SriAsset {
  tag: 'script' | 'link';
  url: string;
  rawUrl: string;
  crossOrigin: boolean;
  integrity: string | null;
  crossorigin: string | null;
}

export interface SriFinding {
  rule: string;
  severity: SriSeverity;
  url: string;
  message: string;
  suggestion?: string;
  snippet?: string;
}

export interface SriReport {
  url: string;
  assets: SriAsset[];
  findings: SriFinding[];
  ok: boolean;
}

export interface SriVerifierOptions {
  fetchImpl?: typeof fetch;
  /** Fetch referenced assets to verify digests. Default: true. */
  fetchAssets?: boolean;
}

export const SRI_RULES = {
  missingIntegrity: 'supply-chain/sri-missing-integrity',
  weakAlgorithm: 'supply-chain/sri-weak-algorithm',
  missingCrossorigin: 'supply-chain/sri-missing-crossorigin',
  mismatch: 'supply-chain/sri-integrity-mismatch',
  unreachable: 'supply-chain/sri-unreachable',
  assetUnreachable: 'supply-chain/sri-asset-unreachable',
} as const;

type Algorithm = 'sha256' | 'sha384' | 'sha512';

const ALGORITHM_RANK: Record<Algorithm, number> = { sha256: 1, sha384: 2, sha512: 3 };

export interface IntegrityToken {
  algorithm: Algorithm;
  digest: string;
}

/** Parses a space-separated W3C integrity attribute into its hash tokens. */
export function parseIntegrity(value: string): IntegrityToken[] {
  const tokens: IntegrityToken[] = [];
  for (const part of value.trim().split(/\s+/)) {
    const dash = part.indexOf('-');
    if (dash <= 0) continue;
    const algorithm = part.slice(0, dash).toLowerCase();
    const digest = part.slice(dash + 1);
    if (
      (algorithm === 'sha256' || algorithm === 'sha384' || algorithm === 'sha512') &&
      digest !== ''
    ) {
      tokens.push({ algorithm, digest });
    }
  }
  return tokens;
}

function digestBase64(content: string | Buffer, algorithm: Algorithm): string {
  return createHash(algorithm).update(content).digest('base64');
}

function strongestAlgorithm(tokens: IntegrityToken[]): Algorithm | null {
  let strongest: Algorithm | null = null;
  for (const token of tokens) {
    if (strongest === null || ALGORITHM_RANK[token.algorithm] > ALGORITHM_RANK[strongest]) {
      strongest = token.algorithm;
    }
  }
  return strongest;
}

/** Verifies declared SRI tokens against content per the W3C strongest-hash rule. */
export function verifySriIntegrity(
  integrity: string,
  content: string | Buffer,
): { valid: boolean; checked: boolean; actual: Partial<Record<Algorithm, string>> } {
  const tokens = parseIntegrity(integrity);
  const actual: Partial<Record<Algorithm, string>> = {};
  for (const algorithm of ['sha256', 'sha384', 'sha512'] as const) {
    actual[algorithm] = digestBase64(content, algorithm);
  }
  const strongest = strongestAlgorithm(tokens);
  if (strongest === null) return { valid: false, checked: false, actual };
  const expected = actual[strongest] as string;
  const matching = tokens.some(
    (token) => token.algorithm === strongest && token.digest === expected,
  );
  return { valid: matching, checked: true, actual };
}

function attrOf(attrs: string, name: string): string | null {
  const pattern = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'>]+))`, 'i');
  const match = pattern.exec(attrs);
  if (match === null) return null;
  return match[1] ?? match[2] ?? match[3] ?? null;
}

interface ParsedAttributes {
  src: string | null;
  href: string | null;
  rel: string | null;
  integrity: string | null;
  crossorigin: string | null;
}

function parseAttributes(tagText: string): ParsedAttributes {
  const crossorigin = /\bcrossorigin\b/i.test(tagText)
    ? (attrOf(tagText, 'crossorigin') ?? '')
    : null;
  return {
    src: attrOf(tagText, 'src'),
    href: attrOf(tagText, 'href'),
    rel: attrOf(tagText, 'rel'),
    integrity: attrOf(tagText, 'integrity'),
    crossorigin,
  };
}

export class SriIntegrityVerifier {
  private readonly fetchImpl: typeof fetch;
  private readonly fetchAssets: boolean;

  constructor(options: SriVerifierOptions = {}) {
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.fetchAssets = options.fetchAssets ?? true;
  }

  /** Extracts all external script and stylesheet resources from HTML. */
  parseHtml(html: string, baseUrl: string): SriAsset[] {
    const assets: SriAsset[] = [];
    let baseOrigin: string;
    try {
      baseOrigin = new URL(baseUrl).origin;
    } catch {
      return assets;
    }

    const addAsset = (tag: 'script' | 'link', attrs: ParsedAttributes, rawUrl: string): void => {
      let resolved: URL;
      try {
        resolved = new URL(rawUrl, baseUrl);
      } catch {
        return;
      }
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return;
      const integrity =
        attrs.integrity !== null && attrs.integrity.trim() !== '' ? attrs.integrity.trim() : null;
      assets.push({
        tag,
        url: resolved.toString(),
        rawUrl,
        crossOrigin: resolved.origin !== baseOrigin,
        integrity,
        crossorigin: attrs.crossorigin,
      });
    };

    const scriptPattern = /<script\b([^>]*)>/gi;
    for (const match of html.matchAll(scriptPattern)) {
      const attrs = parseAttributes(match[1] ?? '');
      const src = attrs.src?.trim();
      if (src === undefined || src === '') continue; // inline script
      addAsset('script', attrs, src);
    }

    const linkPattern = /<link\b([^>]*)>/gi;
    for (const match of html.matchAll(linkPattern)) {
      const attrs = parseAttributes(match[1] ?? '');
      const rel = (attrs.rel ?? '').toLowerCase().split(/\s+/);
      if (!rel.includes('stylesheet')) continue;
      const href = attrs.href?.trim();
      if (href === undefined || href === '') continue;
      addAsset('link', attrs, href);
    }

    return assets;
  }

  /** Checks integrity, algorithm strength, and crossorigin attributes. */
  checkAsset(asset: SriAsset, content?: string | Buffer): SriFinding[] {
    const findings: SriFinding[] = [];
    const snippet = content !== undefined ? this.buildSnippet(content) : undefined;

    if (asset.crossOrigin) {
      if (asset.integrity === null) {
        findings.push({
          rule: SRI_RULES.missingIntegrity,
          severity: 'error',
          url: asset.url,
          message: `Cross-origin ${asset.tag} "${asset.url}" is missing an integrity attribute`,
          suggestion: 'Add a SHA-384 or SHA-512 integrity hash and crossorigin="anonymous".',
          ...(snippet !== undefined ? { snippet } : {}),
        });
      } else {
        const strongest = strongestAlgorithm(parseIntegrity(asset.integrity));
        if (strongest === 'sha256') {
          findings.push({
            rule: SRI_RULES.weakAlgorithm,
            severity: 'warning',
            url: asset.url,
            message: `Cross-origin ${asset.tag} "${asset.url}" uses weak sha256 instead of sha384 or sha512`,
            suggestion: 'Use sha384 or sha512 for Subresource Integrity hashes.',
            ...(snippet !== undefined
              ? { snippet: this.buildSnippet(content as string | Buffer, 'sha512') }
              : {}),
          });
        }
      }
      if (asset.crossorigin === null || asset.crossorigin.toLowerCase() !== 'anonymous') {
        findings.push({
          rule: SRI_RULES.missingCrossorigin,
          severity: 'warning',
          url: asset.url,
          message: `Cross-origin ${asset.tag} "${asset.url}" is missing crossorigin="anonymous"`,
          suggestion: 'Add crossorigin="anonymous" so the browser enforces SRI.',
          ...(snippet !== undefined ? { snippet } : {}),
        });
      }
    }

    if (content !== undefined && asset.integrity !== null) {
      const result = verifySriIntegrity(asset.integrity, content);
      if (result.checked && !result.valid) {
        findings.push({
          rule: SRI_RULES.mismatch,
          severity: 'error',
          url: asset.url,
          message: `Declared integrity for "${asset.url}" does not match the fetched content`,
          suggestion: 'Update the integrity attribute to match the reviewed asset content.',
          ...(snippet !== undefined ? { snippet } : {}),
        });
      }
    }

    return findings;
  }

  /** Builds a ready-to-paste integrity/crossorigin snippet from asset content. */
  buildSnippet(content: string | Buffer, algorithm: Algorithm = 'sha384'): string {
    const digest = digestBase64(content, algorithm);
    return `integrity="${algorithm}-${digest}" crossorigin="anonymous"`;
  }

  /** Fetches an interactive page, extracts assets, and verifies them. */
  async audit(url: string, options: { fetchImpl?: typeof fetch } = {}): Promise<SriReport> {
    const send = options.fetchImpl ?? this.fetchImpl;
    let html: string;
    try {
      const response = await send(url, { headers: { Accept: 'text/html' } });
      if (!response.ok) {
        return {
          url,
          assets: [],
          findings: [
            {
              rule: SRI_RULES.unreachable,
              severity: 'error',
              url,
              message: `Interactive page at ${url} returned HTTP ${response.status}`,
              suggestion: 'Confirm the SEP-24 interactive URL is reachable.',
            },
          ],
          ok: false,
        };
      }
      html = await response.text();
    } catch (error) {
      return {
        url,
        assets: [],
        findings: [
          {
            rule: SRI_RULES.unreachable,
            severity: 'error',
            url,
            message: `Could not reach ${url}: ${error instanceof Error ? error.message : String(error)}`,
            suggestion: 'Confirm the SEP-24 interactive URL is reachable.',
          },
        ],
        ok: false,
      };
    }

    const assets = this.parseHtml(html, url);
    const findings: SriFinding[] = [];

    for (const asset of assets) {
      let content: string | Buffer | undefined;
      if (this.fetchAssets) {
        try {
          const response = await send(asset.url);
          if (!response.ok) {
            findings.push({
              rule: SRI_RULES.assetUnreachable,
              severity: 'warning',
              url: asset.url,
              message: `Asset at ${asset.url} returned HTTP ${response.status}; digest could not be verified`,
              suggestion: 'Confirm the asset URL is publicly reachable from client browsers.',
            });
          } else {
            content = Buffer.from(await response.arrayBuffer());
          }
        } catch (error) {
          findings.push({
            rule: SRI_RULES.assetUnreachable,
            severity: 'warning',
            url: asset.url,
            message: `Could not fetch asset ${asset.url}: ${error instanceof Error ? error.message : String(error)}`,
            suggestion: 'Confirm the asset URL is publicly reachable from client browsers.',
          });
        }
      }
      findings.push(...this.checkAsset(asset, content));
    }

    findings.sort((a, b) => {
      const byUrl = a.url.localeCompare(b.url);
      if (byUrl !== 0) return byUrl;
      return a.rule.localeCompare(b.rule);
    });

    return {
      url,
      assets,
      findings,
      ok: !findings.some((finding) => finding.severity === 'error'),
    };
  }
}

/** Parses and runs `stellar-toml-lint audit-sri --url <interactive_url>`. */
export async function runSriCli(
  argv: string[],
  deps: { fetchImpl?: typeof fetch } = {},
): Promise<number> {
  let url: string | undefined;
  let json = false;
  let fetchAssets = true;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (arg === '--url' || arg === '-u') {
      const value = argv[++i];
      if (value === undefined || value.startsWith('-')) {
        process.stderr.write('audit-sri: --url expects a value.\n');
        return 2;
      }
      url = value;
    } else if (arg === '--no-fetch-assets') {
      fetchAssets = false;
    } else if (arg === '--json') {
      json = true;
    } else if (arg === '--help' || arg === '-h') {
      process.stdout.write(
        'USAGE\n  stellar-toml-lint audit-sri --url <interactive_url> [--no-fetch-assets] [--json]\n',
      );
      return 0;
    } else {
      process.stderr.write(`audit-sri: unknown argument "${arg}".\n`);
      return 2;
    }
  }

  if (url === undefined) {
    process.stderr.write('audit-sri: --url is required.\n');
    return 2;
  }
  try {
    new URL(url);
  } catch {
    process.stderr.write('audit-sri: --url must be a valid URL.\n');
    return 2;
  }

  const verifier = new SriIntegrityVerifier({
    ...(deps.fetchImpl !== undefined ? { fetchImpl: deps.fetchImpl } : {}),
    fetchAssets,
  });
  const report = await verifier.audit(url);

  if (json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    const lines = [`SRI audit for ${url}`];
    for (const finding of report.findings) {
      lines.push(`  [${finding.severity}] ${finding.rule}: ${finding.message}`);
      if (finding.snippet !== undefined) lines.push(`    Fix: ${finding.snippet}`);
    }
    if (report.findings.length === 0) lines.push('  No SRI issues found.');
    process.stdout.write(lines.join('\n') + '\n');
  }

  return report.ok ? 0 : 1;
}
