import { record, errorMessage } from './common.js';
import type { ComplianceFinding } from './common.js';
import {
  ISO4217_SNAPSHOT_DATE,
  ISO4217_ACTIVE,
  ISO4217_WITHDRAWN,
  ISO4217_REPLACEMENTS,
} from './iso4217Data.js';

export interface Iso4217Validation {
  snapshotDate: string;
  ok: boolean;
  code: string | null;
  numeric: string | null;
  minorUnits: number | null;
  kind: 'currency' | 'fund' | 'metal' | 'test' | 'no-currency' | 'withdrawn' | 'unknown';
  notes: string[];
  findings: ComplianceFinding[];
}
const FUNDS = new Set(
  'BOV CHE CHW CLF COU MXV USN UYI UYW XAD XBA XBB XBC XBD XDR XSU XUA'.split(' '),
);
const METALS = new Set(['XAU', 'XAG', 'XPD', 'XPT']);

/** Exact, offline membership and display-scale checks against a dated SIX snapshot. */
export class Iso4217CurrencyValidator {
  validateAsset(
    identifier: unknown,
    displayDecimals?: unknown,
    intentionalSubCentPrecision = false,
    path = 'asset',
  ): Iso4217Validation {
    const result: Iso4217Validation = {
      snapshotDate: ISO4217_SNAPSHOT_DATE,
      ok: false,
      code: null,
      numeric: null,
      minorUnits: null,
      kind: 'unknown',
      notes: [],
      findings: [],
    };
    const add = (
      rule: string,
      message: string,
      severity: ComplianceFinding['severity'] = 'error',
    ): void => {
      result.findings.push({ rule: 'iso4217/' + rule, path, severity, message });
    };
    const match =
      typeof identifier === 'string' ? /^(?:iso4217:)?([A-Z]{3})$/.exec(identifier) : null;
    if (!match) {
      add('syntax', 'Use an uppercase ISO 4217 alphabetic code or iso4217:XXX identifier');
      return result;
    }
    const code = match[1]!;
    result.code = code;
    if (!Object.hasOwn(ISO4217_ACTIVE, code)) {
      if (Object.hasOwn(ISO4217_WITHDRAWN, code)) {
        const entry = ISO4217_WITHDRAWN[code]!;
        result.kind = 'withdrawn';
        result.numeric = entry.numeric;
        const replacement = ISO4217_REPLACEMENTS[code];
        add(
          'withdrawn',
          `${code} is withdrawn (${entry.withdrawn}); ${replacement ? `current successor ${replacement}` : 'consult the SIX historic list for its successor'}. No conversion rate is implied`,
          'warning',
        );
      } else add('unknown-code', `${code} is absent from the active and historic ISO 4217 tables`);
      return result;
    }
    const entry = ISO4217_ACTIVE[code]!;
    result.numeric = entry.numeric;
    result.minorUnits = entry.minorUnits;
    result.kind =
      code === 'XTS'
        ? 'test'
        : code === 'XXX'
          ? 'no-currency'
          : METALS.has(code)
            ? 'metal'
            : FUNDS.has(code)
              ? 'fund'
              : 'currency';
    if (result.kind !== 'currency')
      add(
        'non-fiat',
        `${code} is an ISO 4217 ${result.kind} code, not an ordinary fiat currency`,
        'warning',
      );
    if (displayDecimals !== undefined) {
      if (
        !Number.isSafeInteger(displayDecimals) ||
        (displayDecimals as number) < 0 ||
        (displayDecimals as number) > 7
      )
        add(
          'display-decimals',
          'display_decimals must be a whole number in 0–7 for a Stellar mapping',
        );
      else if (entry.minorUnits === null)
        add(
          'unspecified-minor-unit',
          `${code} has no ISO minor-unit exponent; a bank scale cannot be inferred`,
          'warning',
        );
      else if (displayDecimals !== entry.minorUnits) {
        if (intentionalSubCentPrecision && (displayDecimals as number) > entry.minorUnits)
          result.notes.push(
            `Intentional sub-cent display precision ${displayDecimals}; ${code} bank minor units remain ${entry.minorUnits}. A settlement rounding policy is still required`,
          );
        else
          add(
            'minor-unit-mismatch',
            `${code} uses ${entry.minorUnits} minor-unit decimals, but display_decimals is ${displayDecimals}; explicitly disclose intentional sub-cent precision if applicable`,
            'warning',
          );
      }
    }
    result.ok = result.findings.length === 0;
    return result;
  }

  validate(
    input: unknown,
    sep38Assets: readonly unknown[] = [],
  ): { ok: boolean; currencies: Iso4217Validation[]; findings: ComplianceFinding[] } {
    const currencies: Iso4217Validation[] = [],
      findings: ComplianceFinding[] = [];
    try {
      const doc = record(input);
      if (doc.CURRENCIES !== undefined) {
        if (!Array.isArray(doc.CURRENCIES)) throw new Error('CURRENCIES must be an array');
        doc.CURRENCIES.forEach((raw: unknown, index: number) => {
          const currency = record(raw);
          if (currency.anchor_asset_type !== 'fiat') return;
          currencies.push(
            this.validateAsset(
              currency.anchor_asset,
              currency.display_decimals,
              currency.iso4217_sub_cent_precision === true,
              `CURRENCIES[${index}].anchor_asset`,
            ),
          );
        });
      }
      sep38Assets.forEach((identifier, index) =>
        currencies.push(this.validateAsset(identifier, undefined, false, `SEP38.assets[${index}]`)),
      );
    } catch (error) {
      findings.push({
        rule: 'iso4217/invalid-document',
        path: '',
        severity: 'error',
        message: errorMessage(error),
      });
    }
    for (const currency of currencies) findings.push(...currency.findings);
    return { ok: findings.length === 0, currencies, findings };
  }
}
