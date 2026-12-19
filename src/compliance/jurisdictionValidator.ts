import { errorMessage, record } from './common.js';
import type { ComplianceFinding } from './common.js';
import {
  DEPRECATED_COUNTRY_CODES,
  FATF_BLACK_LIST,
  FATF_GREY_LIST,
  normalizeCountryCode,
} from './iso3166Data.js';

export interface JurisdictionValidatorOptions {
  strictCompliance?: boolean;
}

export interface NormalizedJurisdictionLists {
  allowed: string[];
  blocked: string[];
}

export interface JurisdictionValidationReport {
  ok: boolean;
  strictCompliance: boolean;
  normalizedSources: Record<string, NormalizedJurisdictionLists>;
  findings: ComplianceFinding[];
}

interface ExtractedScope {
  name: string;
  allowed: Set<string>;
  blocked: Set<string>;
}

/**
 * Validates ISO 3166-1 jurisdictional allowlists, denylists, and cross-endpoint
 * geo-fencing consistency across stellar.toml, SEP-6, SEP-24, and SEP-38 payloads.
 */
export class JurisdictionPolicyValidator {
  private readonly strictDefault: boolean;

  constructor(options: JurisdictionValidatorOptions = {}) {
    this.strictDefault = options.strictCompliance ?? false;
  }

  validate(input: unknown): JurisdictionValidationReport {
    const findings: ComplianceFinding[] = [];
    const normalizedSources: Record<string, NormalizedJurisdictionLists> = {};
    const add = (
      rule: string,
      path: string,
      message: string,
      severity: ComplianceFinding['severity'] = 'error',
    ): void => {
      findings.push({ rule: `jurisdiction/${rule}`, path, message, severity });
    };

    let root: Record<string, unknown>;
    try {
      root = record(input);
    } catch (error) {
      add('invalid-input', '', errorMessage(error));
      return {
        ok: false,
        strictCompliance: this.strictDefault,
        normalizedSources,
        findings,
      };
    }

    const strictCompliance =
      typeof root.strict_compliance === 'boolean' ? root.strict_compliance : this.strictDefault;

    const scopes = new Map<string, ExtractedScope>();
    const ensureScope = (name: string): ExtractedScope => {
      let scope = scopes.get(name);
      if (!scope) {
        scope = { name, allowed: new Set<string>(), blocked: new Set<string>() };
        scopes.set(name, scope);
      }
      return scope;
    };

    const parseCountryArray = (raw: unknown, path: string, target: Set<string>): void => {
      if (!Array.isArray(raw)) {
        add('invalid-country-list', path, 'Expected an array of ISO 3166-1 country codes');
        return;
      }
      const formats = new Set<'alpha2' | 'alpha3'>();
      const seen = new Set<string>();
      for (const [index, entry] of raw.entries()) {
        const entryPath = `${path}[${index}]`;
        if (typeof entry !== 'string' || entry.trim() === '') {
          add('invalid-code-type', entryPath, 'Country code must be a nonempty string');
          continue;
        }
        const upper = entry.trim().toUpperCase();
        const deprecated = DEPRECATED_COUNTRY_CODES[upper];
        if (deprecated) {
          const hint = deprecated.replacement
            ? ` Use canonical code "${deprecated.replacement}" instead.`
            : '';
          add(
            'deprecated-code',
            entryPath,
            `Deprecated or non-ISO country code "${entry}": ${deprecated.reason}.${hint}`,
          );
          continue;
        }
        const normalized = normalizeCountryCode(entry);
        if (!normalized) {
          add('unknown-code', entryPath, `Unknown ISO 3166-1 country code "${entry}"`);
          continue;
        }
        if (!normalized.canonicalCase) {
          add(
            'non-canonical-case',
            entryPath,
            `Country code "${entry}" must use uppercase canonical form "${normalized.format === 'alpha2' ? normalized.alpha2 : normalized.alpha3}"`,
          );
        }
        formats.add(normalized.format);
        if (seen.has(normalized.alpha2)) {
          add(
            'duplicate-code',
            entryPath,
            `Duplicate country code "${entry}" (canonical ${normalized.alpha2})`,
            'warning',
          );
        } else {
          seen.add(normalized.alpha2);
        }
        target.add(normalized.alpha2);
      }
      if (formats.size > 1) {
        add(
          'mixed-code-format',
          path,
          'Country list mixes ISO 3166-1 alpha-2 and alpha-3 codes; standardize on one format',
          'warning',
        );
      }
    };

    const inspectContainer = (
      container: Record<string, unknown>,
      prefix: string,
      scopeName: string,
    ): void => {
      const scope = ensureScope(scopeName);
      const joinPath = (key: string): string => (prefix ? `${prefix}.${key}` : key);

      for (const allowKey of ['allowed_countries', 'country_codes', 'supported_countries']) {
        if (container[allowKey] !== undefined) {
          parseCountryArray(container[allowKey], joinPath(allowKey), scope.allowed);
        }
      }
      for (const denyKey of ['blocked_countries', 'restricted_countries', 'denied_countries']) {
        if (container[denyKey] !== undefined) {
          parseCountryArray(container[denyKey], joinPath(denyKey), scope.blocked);
        }
      }
    };

    const inspectAssetMap = (rawMap: unknown, path: string, scopeName: string): void => {
      if (rawMap === undefined) return;
      if (typeof rawMap !== 'object' || rawMap === null || Array.isArray(rawMap)) {
        add('invalid-section', path, 'Expected an object mapping asset codes to configurations');
        return;
      }
      for (const [asset, cfg] of Object.entries(rawMap as Record<string, unknown>)) {
        if (typeof cfg === 'object' && cfg !== null && !Array.isArray(cfg)) {
          inspectContainer(cfg as Record<string, unknown>, `${path}.${asset}`, scopeName);
        }
      }
    };

    // Direct top-level lists (e.g., standalone stellar.toml or single policy object)
    if (
      root.allowed_countries !== undefined ||
      root.blocked_countries !== undefined ||
      root.restricted_countries !== undefined ||
      root.denied_countries !== undefined ||
      root.country_codes !== undefined ||
      root.supported_countries !== undefined
    ) {
      inspectContainer(root, '', 'policy');
    }

    // stellar.toml section
    if (root.stellar_toml !== undefined) {
      try {
        const toml = record(root.stellar_toml);
        inspectContainer(toml, 'stellar_toml', 'stellar_toml');
        const currencies = toml.currencies ?? toml.CURRENCIES;
        if (Array.isArray(currencies)) {
          for (const [idx, cur] of currencies.entries()) {
            if (typeof cur === 'object' && cur !== null && !Array.isArray(cur)) {
              inspectContainer(
                cur as Record<string, unknown>,
                `stellar_toml.currencies[${idx}]`,
                'stellar_toml',
              );
            }
          }
        }
      } catch (error) {
        add('invalid-section', 'stellar_toml', errorMessage(error));
      }
    }

    // SEP-6 & SEP-24 sections
    for (const sepKey of ['sep6', 'sep24'] as const) {
      if (root[sepKey] !== undefined) {
        try {
          const sep = record(root[sepKey]);
          inspectContainer(sep, sepKey, sepKey);
          inspectAssetMap(sep.deposit, `${sepKey}.deposit`, sepKey);
          inspectAssetMap(sep.withdraw, `${sepKey}.withdraw`, sepKey);
        } catch (error) {
          add('invalid-section', sepKey, errorMessage(error));
        }
      }
    }

    // SEP-38 section
    if (root.sep38 !== undefined) {
      try {
        const sep38 = record(root.sep38);
        inspectContainer(sep38, 'sep38', 'sep38');
        if (Array.isArray(sep38.assets)) {
          for (const [idx, asset] of sep38.assets.entries()) {
            if (typeof asset === 'object' && asset !== null && !Array.isArray(asset)) {
              inspectContainer(asset as Record<string, unknown>, `sep38.assets[${idx}]`, 'sep38');
            }
          }
        }
      } catch (error) {
        add('invalid-section', 'sep38', errorMessage(error));
      }
    }

    // Intra-scope allow/deny conflicts and FATF strict checks
    for (const [name, scope] of scopes.entries()) {
      normalizedSources[name] = {
        allowed: [...scope.allowed].sort(),
        blocked: [...scope.blocked].sort(),
      };

      for (const code of [...scope.allowed].sort()) {
        if (scope.blocked.has(code)) {
          add(
            'allow-deny-conflict',
            name,
            `Country "${code}" appears in both allowed and blocked lists in "${name}"`,
          );
        }
      }

      if (strictCompliance) {
        for (const code of [...scope.allowed].sort()) {
          if (FATF_BLACK_LIST.has(code)) {
            add(
              'fatf-blacklist-exposure',
              name,
              `Strict compliance violation: FATF black-listed jurisdiction "${code}" is allowed in "${name}"`,
              'critical',
            );
          } else if (FATF_GREY_LIST.has(code)) {
            add(
              'fatf-greylist-exposure',
              name,
              `Strict compliance warning: FATF grey-listed jurisdiction "${code}" is allowed in "${name}"`,
              'warning',
            );
          }
        }
      }
    }

    // Cross-SEP consistency checks
    const checkCrossConflict = (advertiserName: string, blockerName: string): void => {
      const advertiser = scopes.get(advertiserName);
      const blocker = scopes.get(blockerName);
      if (!advertiser || !blocker) return;

      for (const code of [...advertiser.allowed].sort()) {
        if (blocker.blocked.has(code)) {
          add(
            'cross-sep-conflict',
            `${advertiserName}<->${blockerName}`,
            `Cross-endpoint conflict: "${advertiserName}" advertises country "${code}" which is explicitly blocked by "${blockerName}"`,
          );
        } else if (blocker.allowed.size > 0 && !blocker.allowed.has(code)) {
          add(
            'cross-sep-conflict',
            `${advertiserName}<->${blockerName}`,
            `Cross-endpoint conflict: "${advertiserName}" advertises country "${code}" which is not permitted by "${blockerName}" allowlist`,
          );
        }
      }
    };

    checkCrossConflict('sep24', 'sep38');
    checkCrossConflict('sep6', 'sep38');
    checkCrossConflict('sep24', 'stellar_toml');
    checkCrossConflict('sep6', 'stellar_toml');
    checkCrossConflict('sep38', 'stellar_toml');

    const ok = findings.every((f) => f.severity !== 'error' && f.severity !== 'critical');
    return {
      ok,
      strictCompliance,
      normalizedSources,
      findings,
    };
  }
}
