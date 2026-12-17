export type DeepLinkPlatform = 'android' | 'ios' | 'cross-platform';

export interface DeepLinkDiagnostic {
  platform: DeepLinkPlatform;
  severity: 'error' | 'warning';
  code: string;
  message: string;
}

export interface DeepLinkVerificationResult {
  domain: string;
  valid: boolean;
  android: {
    url: string;
    valid: boolean;
    packages: string[];
  };
  ios: {
    url: string;
    valid: boolean;
    appIds: string[];
    paths: string[];
  };
  diagnostics: DeepLinkDiagnostic[];
}

export interface DeepLinkFetchResponse {
  status: number;
  headers: {
    get(name: string): string | null;
  };
  text(): Promise<string>;
}

export type DeepLinkFetchFn = (
  url: string,
  init?: { redirect?: 'manual' | 'follow' | 'error' },
) => Promise<DeepLinkFetchResponse>;

export interface MobileDeepLinkVerifierOptions {
  fetchFn?: DeepLinkFetchFn;
  /** Expected SEP-24 / SEP-7 callback path prefixes (defaults to common SEP paths) */
  expectedCallbackPaths?: string[];
}

export const APPLE_AASA_MAX_BYTES = 128 * 1024; // 128 KB

const ANDROID_PACKAGE_REGEX = /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/;
const SHA256_FINGERPRINT_REGEX = /^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$/;
const APPLE_APP_ID_REGEX = /^[A-Z0-9]{10}\.[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$/;

const DEFAULT_SEP_CALLBACK_KEYWORDS = [
  'sep24',
  'sep7',
  'sep-24',
  'sep-7',
  'callback',
  'interactive',
];

function normalizeDomain(domain: string): string {
  return domain
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '')
    .toLowerCase();
}

export class MobileDeepLinkVerifier {
  private readonly fetchFn: DeepLinkFetchFn;
  private readonly expectedCallbackPaths: string[];

  constructor(options: MobileDeepLinkVerifierOptions = {}) {
    this.fetchFn = options.fetchFn ?? ((url, init) => fetch(url, init));
    this.expectedCallbackPaths = options.expectedCallbackPaths ?? [];
  }

  public async verify(rawDomain: string): Promise<DeepLinkVerificationResult> {
    const domain = normalizeDomain(rawDomain);
    const diagnostics: DeepLinkDiagnostic[] = [];

    const androidUrl = `https://${domain}/.well-known/assetlinks.json`;
    const iosUrl = `https://${domain}/.well-known/apple-app-site-association`;

    const androidPackages = await this.verifyAndroid(androidUrl, diagnostics);
    const iosResult = await this.verifyIos(iosUrl, diagnostics);

    this.verifyCallbackPaths(iosResult.paths, diagnostics);

    const androidValid = !diagnostics.some(
      (d) => d.platform === 'android' && d.severity === 'error',
    );
    const iosValid = !diagnostics.some((d) => d.platform === 'ios' && d.severity === 'error');

    return {
      domain,
      valid: !diagnostics.some((d) => d.severity === 'error'),
      android: {
        url: androidUrl,
        valid: androidValid,
        packages: androidPackages,
      },
      ios: {
        url: iosUrl,
        valid: iosValid,
        appIds: iosResult.appIds,
        paths: iosResult.paths,
      },
      diagnostics,
    };
  }

  private async verifyAndroid(url: string, diagnostics: DeepLinkDiagnostic[]): Promise<string[]> {
    const packages: string[] = [];
    let res: DeepLinkFetchResponse;
    try {
      res = await this.fetchFn(url, { redirect: 'follow' });
    } catch (err) {
      diagnostics.push({
        platform: 'android',
        severity: 'error',
        code: 'android/fetch-failed',
        message: `Failed to fetch ${url}: ${err instanceof Error ? err.message : String(err)}`,
      });
      return packages;
    }

    if (res.status !== 200) {
      diagnostics.push({
        platform: 'android',
        severity: 'error',
        code: 'android/http-status',
        message: `Expected HTTP 200 for assetlinks.json, received ${res.status}.`,
      });
      return packages;
    }

    const body = await res.text();
    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      diagnostics.push({
        platform: 'android',
        severity: 'error',
        code: 'android/invalid-json',
        message: 'assetlinks.json is not valid JSON.',
      });
      return packages;
    }

    if (!Array.isArray(parsed) || parsed.length === 0) {
      diagnostics.push({
        platform: 'android',
        severity: 'error',
        code: 'android/invalid-schema',
        message: 'assetlinks.json must be a non-empty JSON array.',
      });
      return packages;
    }

    for (let i = 0; i < parsed.length; i++) {
      const entry = parsed[i];
      if (typeof entry !== 'object' || entry === null) {
        diagnostics.push({
          platform: 'android',
          severity: 'error',
          code: 'android/invalid-entry',
          message: `assetlinks.json[${i}] must be an object.`,
        });
        continue;
      }

      const record = entry as Record<string, unknown>;
      const relation = record.relation;
      if (
        !Array.isArray(relation) ||
        !relation.includes('delegate_permission/common.handle_all_urls')
      ) {
        diagnostics.push({
          platform: 'android',
          severity: 'error',
          code: 'android/missing-relation',
          message: `assetlinks.json[${i}] must include relation "delegate_permission/common.handle_all_urls".`,
        });
      }

      const target =
        typeof record.target === 'object' && record.target !== null
          ? (record.target as Record<string, unknown>)
          : null;

      if (!target || target.namespace !== 'android_app') {
        diagnostics.push({
          platform: 'android',
          severity: 'error',
          code: 'android/invalid-target',
          message: `assetlinks.json[${i}].target.namespace must be "android_app".`,
        });
        continue;
      }

      if (
        typeof target.package_name !== 'string' ||
        !ANDROID_PACKAGE_REGEX.test(target.package_name)
      ) {
        diagnostics.push({
          platform: 'android',
          severity: 'error',
          code: 'android/invalid-package-name',
          message: `assetlinks.json[${i}] has invalid Android package_name "${String(target.package_name)}".`,
        });
      } else {
        packages.push(target.package_name);
      }

      const fingerprints = target.sha256_cert_fingerprints;
      if (!Array.isArray(fingerprints) || fingerprints.length === 0) {
        diagnostics.push({
          platform: 'android',
          severity: 'error',
          code: 'android/missing-fingerprints',
          message: `assetlinks.json[${i}] must include at least one SHA-256 certificate fingerprint.`,
        });
      } else {
        for (const fp of fingerprints) {
          if (typeof fp !== 'string' || !SHA256_FINGERPRINT_REGEX.test(fp)) {
            diagnostics.push({
              platform: 'android',
              severity: 'error',
              code: 'android/invalid-fingerprint',
              message: `assetlinks.json[${i}] contains malformed SHA-256 fingerprint "${String(fp)}".`,
            });
          }
        }
      }
    }

    return packages;
  }

  private async verifyIos(
    url: string,
    diagnostics: DeepLinkDiagnostic[],
  ): Promise<{ appIds: string[]; paths: string[] }> {
    const appIds: string[] = [];
    const paths: string[] = [];

    let res: DeepLinkFetchResponse;
    try {
      res = await this.fetchFn(url, { redirect: 'manual' });
    } catch (err) {
      diagnostics.push({
        platform: 'ios',
        severity: 'error',
        code: 'ios/fetch-failed',
        message: `Failed to fetch ${url}: ${err instanceof Error ? err.message : String(err)}`,
      });
      return { appIds, paths };
    }

    if (res.status >= 300 && res.status < 400) {
      diagnostics.push({
        platform: 'ios',
        severity: 'error',
        code: 'ios/redirect-forbidden',
        message: `apple-app-site-association returned HTTP ${res.status} redirect; Apple requires HTTP 200 with zero redirects.`,
      });
      return { appIds, paths };
    }

    if (res.status !== 200) {
      diagnostics.push({
        platform: 'ios',
        severity: 'error',
        code: 'ios/http-status',
        message: `Expected HTTP 200 for apple-app-site-association, received ${res.status}.`,
      });
      return { appIds, paths };
    }

    const contentType = res.headers.get('content-type') ?? '';
    if (!contentType.toLowerCase().includes('application/json')) {
      diagnostics.push({
        platform: 'ios',
        severity: 'error',
        code: 'ios/invalid-content-type',
        message: `apple-app-site-association must serve Content-Type: application/json (received "${contentType || 'none'}").`,
      });
    }

    const body = await res.text();
    const byteLength = Buffer.byteLength(body, 'utf8');
    if (byteLength > APPLE_AASA_MAX_BYTES) {
      diagnostics.push({
        platform: 'ios',
        severity: 'error',
        code: 'ios/file-too-large',
        message: `apple-app-site-association is ${byteLength} bytes, exceeding Apple's 128KB (${APPLE_AASA_MAX_BYTES} bytes) limit.`,
      });
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      diagnostics.push({
        platform: 'ios',
        severity: 'error',
        code: 'ios/invalid-json',
        message: 'apple-app-site-association is not valid JSON.',
      });
      return { appIds, paths };
    }

    if (typeof parsed !== 'object' || parsed === null) {
      diagnostics.push({
        platform: 'ios',
        severity: 'error',
        code: 'ios/invalid-schema',
        message: 'apple-app-site-association must be a JSON object.',
      });
      return { appIds, paths };
    }

    const applinks = (parsed as Record<string, unknown>).applinks;
    if (typeof applinks !== 'object' || applinks === null) {
      diagnostics.push({
        platform: 'ios',
        severity: 'error',
        code: 'ios/missing-applinks',
        message: 'apple-app-site-association is missing the "applinks" object.',
      });
      return { appIds, paths };
    }

    const details = (applinks as Record<string, unknown>).details;
    if (!Array.isArray(details) || details.length === 0) {
      diagnostics.push({
        platform: 'ios',
        severity: 'error',
        code: 'ios/missing-details',
        message: 'apple-app-site-association "applinks.details" must be a non-empty array.',
      });
      return { appIds, paths };
    }

    for (let i = 0; i < details.length; i++) {
      const detail = details[i];
      if (typeof detail !== 'object' || detail === null) {
        diagnostics.push({
          platform: 'ios',
          severity: 'error',
          code: 'ios/invalid-detail',
          message: `applinks.details[${i}] must be an object.`,
        });
        continue;
      }

      const rec = detail as Record<string, unknown>;
      const candidateIds: string[] = [];
      if (typeof rec.appID === 'string') candidateIds.push(rec.appID);
      if (Array.isArray(rec.appIDs)) {
        for (const id of rec.appIDs) {
          if (typeof id === 'string') candidateIds.push(id);
        }
      }

      if (candidateIds.length === 0) {
        diagnostics.push({
          platform: 'ios',
          severity: 'error',
          code: 'ios/missing-app-id',
          message: `applinks.details[${i}] must specify "appID" or "appIDs".`,
        });
      } else {
        for (const id of candidateIds) {
          if (!APPLE_APP_ID_REGEX.test(id)) {
            diagnostics.push({
              platform: 'ios',
              severity: 'error',
              code: 'ios/invalid-app-id',
              message: `applinks.details[${i}] has invalid TEAMID.bundle.id "${id}".`,
            });
          } else {
            appIds.push(id);
          }
        }
      }

      const entryPaths: string[] = [];
      if (Array.isArray(rec.paths)) {
        for (const p of rec.paths) {
          if (typeof p === 'string') entryPaths.push(p);
        }
      }
      if (Array.isArray(rec.components)) {
        for (const c of rec.components) {
          if (
            typeof c === 'object' &&
            c !== null &&
            typeof (c as Record<string, unknown>)['/'] === 'string'
          ) {
            entryPaths.push((c as Record<string, unknown>)['/'] as string);
          }
        }
      }

      if (entryPaths.length === 0) {
        diagnostics.push({
          platform: 'ios',
          severity: 'error',
          code: 'ios/missing-paths',
          message: `applinks.details[${i}] must declare "paths" or "components".`,
        });
      } else {
        paths.push(...entryPaths);
      }
    }

    return { appIds, paths };
  }

  private verifyCallbackPaths(paths: string[], diagnostics: DeepLinkDiagnostic[]): void {
    if (paths.length === 0) return;

    const overlyPermissive = paths.filter((p) => p === '*' || p === '/*' || p === '/**');
    if (overlyPermissive.length > 0) {
      diagnostics.push({
        platform: 'cross-platform',
        severity: 'warning',
        code: 'deeplink/overly-permissive-wildcard',
        message: `Declared wildcard path (${overlyPermissive.join(', ')}) is overly permissive and may expose open-redirect flows.`,
      });
    }

    if (this.expectedCallbackPaths.length > 0) {
      for (const expected of this.expectedCallbackPaths) {
        const covered = paths.some((p) => {
          const prefix = p.replace(/\*+$/, '');
          return expected.startsWith(prefix);
        });
        if (!covered) {
          diagnostics.push({
            platform: 'cross-platform',
            severity: 'warning',
            code: 'deeplink/missing-callback-path',
            message: `Expected SEP callback path "${expected}" is not covered by declared Universal Link paths.`,
          });
        }
      }
    } else {
      const hasSepPath = paths.some((p) =>
        DEFAULT_SEP_CALLBACK_KEYWORDS.some((kw) => p.toLowerCase().includes(kw)),
      );
      if (!hasSepPath) {
        diagnostics.push({
          platform: 'cross-platform',
          severity: 'warning',
          code: 'deeplink/no-sep-callback-path',
          message:
            'No declared Universal Link path references SEP-24, SEP-7, interactive, or callback routes.',
        });
      }
    }
  }
}
