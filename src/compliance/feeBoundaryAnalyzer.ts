import { errorMessage, record } from './common.js';
import type { ComplianceFinding } from './common.js';

export const STROOP_DECIMALS = 7;
export const STROOPS_PER_UNIT = 10_000_000n;

export interface ExactDecimal {
  unscaled: bigint;
  scale: number;
  negative: boolean;
}

export interface FeeBoundaryFinding extends ComplianceFinding {
  hint?: string;
}

export interface AssetFeeAudit {
  path: string;
  asset: string;
  operation: string;
  minAmountStroops: string | null;
  maxAmountStroops: string | null;
  feeAtMinStroops: string | null;
  netPayoutAtMinStroops: string | null;
  feeAtMaxStroops: string | null;
  netPayoutAtMaxStroops: string | null;
  breakEvenMinAmount: string | null;
  recommendedMinAmount: string | null;
}

export interface FeeBoundaryReport {
  ok: boolean;
  assetsAudited: number;
  audits: AssetFeeAudit[];
  findings: FeeBoundaryFinding[];
}

function expandScientific(raw: string): string {
  const match = /^([+-]?)(\d+)(?:\.(\d+))?[eE]([+-]?\d+)$/.exec(raw);
  if (!match) return raw;
  const sign = match[1] ?? '';
  const intPart = match[2]!;
  const fracPart = match[3] ?? '';
  const exp = Number(match[4]!);
  const digits = intPart + fracPart;
  const pointPos = intPart.length + exp;
  if (pointPos <= 0) {
    return `${sign}0.${'0'.repeat(-pointPos)}${digits}`;
  }
  if (pointPos >= digits.length) {
    return `${sign}${digits}${'0'.repeat(pointPos - digits.length)}`;
  }
  return `${sign}${digits.slice(0, pointPos)}.${digits.slice(pointPos)}`;
}

/**
 * Parse a decimal string or finite number into an exact BigInt representation
 * with zero IEEE-754 arithmetic.
 */
export function parseExactDecimal(input: unknown): ExactDecimal {
  let raw: string;
  if (typeof input === 'number') {
    if (!Number.isFinite(input)) throw new Error('Expected a finite decimal number');
    raw = String(input);
  } else if (typeof input === 'string') {
    raw = input.trim();
    if (raw === '') throw new Error('Expected a nonempty decimal value');
  } else {
    throw new Error('Expected a decimal string or number');
  }

  const expanded = expandScientific(raw);
  const match = /^([+-]?)(\d+)(?:\.(\d+))?$/.exec(expanded);
  if (!match) throw new Error(`Invalid decimal value "${raw}"`);

  const negative = match[1] === '-';
  const intPart = match[2]!;
  let fracPart = match[3] ?? '';
  // Strip trailing fractional zeros to obtain exact minimal scale (O(n), avoids regex backtracking).
  let fracEnd = fracPart.length;
  while (fracEnd > 0 && fracPart.charCodeAt(fracEnd - 1) === 48) {
    fracEnd -= 1;
  }
  fracPart = fracPart.slice(0, fracEnd);
  const scale = fracPart.length;
  const combined = (intPart + fracPart).replace(/^0+(?=\d)/, '');
  const magnitude = BigInt(combined);
  const isZero = magnitude === 0n;
  return {
    unscaled: negative && !isZero ? -magnitude : magnitude,
    scale,
    negative: negative && !isZero,
  };
}

export function exactToStroops(dec: ExactDecimal): bigint {
  if (dec.scale > STROOP_DECIMALS) {
    throw new Error('Decimal exceeds 7-decimal stroop precision');
  }
  return dec.unscaled * 10n ** BigInt(STROOP_DECIMALS - dec.scale);
}

export function formatStroops(stroops: bigint): string {
  const negative = stroops < 0n;
  const abs = negative ? -stroops : stroops;
  const intPart = abs / STROOPS_PER_UNIT;
  const fracPart = abs % STROOPS_PER_UNIT;
  if (fracPart === 0n) {
    return `${negative ? '-' : ''}${intPart.toString()}`;
  }
  const fracStr = fracPart.toString().padStart(STROOP_DECIMALS, '0').replace(/0+$/, '');
  return `${negative ? '-' : ''}${intPart.toString()}.${fracStr}`;
}

function ceilDiv(numerator: bigint, denominator: bigint): bigint {
  if (numerator <= 0n) return 0n;
  return (numerator + denominator - 1n) / denominator;
}

interface ParsedSchedule {
  path: string;
  asset: string;
  operation: string;
  raw: Record<string, unknown>;
}

/**
 * Mathematical fee-schedule boundary and dust-threshold analyzer using exact
 * 7-decimal stroop-scale BigInt arithmetic.
 */
export class FeeBoundaryAnalyzer {
  analyze(input: unknown): FeeBoundaryReport {
    const findings: FeeBoundaryFinding[] = [];
    const audits: AssetFeeAudit[] = [];
    const add = (
      rule: string,
      path: string,
      message: string,
      severity: ComplianceFinding['severity'] = 'error',
      hint?: string,
    ): void => {
      const finding: FeeBoundaryFinding = { rule: `fee-bounds/${rule}`, path, message, severity };
      if (hint !== undefined) finding.hint = hint;
      findings.push(finding);
    };

    let root: Record<string, unknown>;
    try {
      root = record(input);
    } catch (error) {
      add('invalid-input', '', errorMessage(error));
      return { ok: false, assetsAudited: 0, audits, findings };
    }

    const schedules = this.extractSchedules(root);
    if (schedules.length === 0) {
      add('no-fee-schedules', '', 'No deposit, withdraw, or currency fee schedules found');
      return { ok: false, assetsAudited: 0, audits, findings };
    }

    for (const schedule of schedules) {
      audits.push(this.auditSchedule(schedule, add));
    }

    const ok = findings.every((f) => f.severity !== 'error' && f.severity !== 'critical');
    return {
      ok,
      assetsAudited: audits.length,
      audits,
      findings,
    };
  }

  private extractSchedules(root: Record<string, unknown>): ParsedSchedule[] {
    const out: ParsedSchedule[] = [];

    // SEP-6 / SEP-24 / SEP-31 operation maps: deposit, withdraw, receive, send
    for (const op of ['deposit', 'withdraw', 'receive', 'send'] as const) {
      const section = root[op];
      if (typeof section === 'object' && section !== null && !Array.isArray(section)) {
        for (const [asset, cfg] of Object.entries(section as Record<string, unknown>)) {
          if (typeof cfg === 'object' && cfg !== null && !Array.isArray(cfg)) {
            const cfgObj = cfg as Record<string, unknown>;
            if (cfgObj.enabled === false) continue;
            out.push({ path: `${op}.${asset}`, asset, operation: op, raw: cfgObj });
          }
        }
      }
    }

    // stellar.toml [[CURRENCIES]] array
    const currencies = root.CURRENCIES ?? root.currencies;
    if (Array.isArray(currencies)) {
      for (const [idx, item] of currencies.entries()) {
        if (typeof item === 'object' && item !== null && !Array.isArray(item)) {
          const obj = item as Record<string, unknown>;
          if (
            obj.min_amount !== undefined ||
            obj.max_amount !== undefined ||
            obj.fee_fixed !== undefined ||
            obj.fee_percent !== undefined ||
            obj.fee_minimum !== undefined
          ) {
            const code =
              typeof obj.code === 'string' && obj.code !== '' ? obj.code : `currency_${idx}`;
            out.push({
              path: `CURRENCIES[${idx}]`,
              asset: code,
              operation: 'currency',
              raw: obj,
            });
          }
        }
      }
    }

    // Direct single schedule object
    if (
      out.length === 0 &&
      (root.min_amount !== undefined ||
        root.max_amount !== undefined ||
        root.fee_fixed !== undefined ||
        root.fee_percent !== undefined ||
        root.fee_minimum !== undefined)
    ) {
      const code = typeof root.asset === 'string' && root.asset !== '' ? root.asset : 'ASSET';
      out.push({ path: '', asset: code, operation: 'schedule', raw: root });
    }

    return out;
  }

  private auditSchedule(
    schedule: ParsedSchedule,
    add: (
      rule: string,
      path: string,
      message: string,
      severity?: ComplianceFinding['severity'],
      hint?: string,
    ) => void,
  ): AssetFeeAudit {
    const { raw, path, asset, operation } = schedule;
    const fieldPath = (field: string): string => (path ? `${path}.${field}` : field);

    const audit: AssetFeeAudit = {
      path,
      asset,
      operation,
      minAmountStroops: null,
      maxAmountStroops: null,
      feeAtMinStroops: null,
      netPayoutAtMinStroops: null,
      feeAtMaxStroops: null,
      netPayoutAtMaxStroops: null,
      breakEvenMinAmount: null,
      recommendedMinAmount: null,
    };

    // Validate display_decimals if present
    let displayDecimals: number | null = null;
    if (raw.display_decimals !== undefined) {
      if (
        typeof raw.display_decimals !== 'number' ||
        !Number.isInteger(raw.display_decimals) ||
        raw.display_decimals < 0 ||
        raw.display_decimals > STROOP_DECIMALS
      ) {
        add(
          'invalid-display-decimals',
          fieldPath('display_decimals'),
          `display_decimals must be an integer between 0 and ${STROOP_DECIMALS}`,
        );
      } else {
        displayDecimals = raw.display_decimals;
      }
    }

    const parseAmountField = (
      field: string,
      required: boolean,
    ): { dec: ExactDecimal; stroops: bigint } | null => {
      const val = raw[field];
      if (val === undefined) {
        if (required) {
          add('missing-field', fieldPath(field), `Missing required field "${field}"`);
        }
        return null;
      }
      let dec: ExactDecimal;
      try {
        dec = parseExactDecimal(val);
      } catch (error) {
        add('invalid-decimal', fieldPath(field), errorMessage(error));
        return null;
      }
      if (dec.scale > STROOP_DECIMALS) {
        add(
          'stroop-underflow',
          fieldPath(field),
          `Field "${field}" has ${dec.scale} decimal places, underflowing Stellar's 7-decimal stroop floor (0.0000001)`,
        );
        return null;
      }
      if (displayDecimals !== null && dec.scale > displayDecimals) {
        add(
          'display-decimals-mismatch',
          fieldPath(field),
          `Field "${field}" has ${dec.scale} decimal places, exceeding display_decimals (${displayDecimals})`,
          'warning',
        );
      }
      return { dec, stroops: exactToStroops(dec) };
    };

    const minParsed = parseAmountField('min_amount', true);
    const maxParsed = parseAmountField('max_amount', false);
    const feeFixedParsed = parseAmountField('fee_fixed', false);
    const feeMinParsed = parseAmountField('fee_minimum', false);

    // Parse fee_percent as exact rational (pctNum / pctDen) where percent = pctNum * 100 / pctDen
    let pctNum = 0n;
    let pctDen = 100n;
    let feePercentValid = true;
    if (raw.fee_percent !== undefined) {
      try {
        const pctDec = parseExactDecimal(raw.fee_percent);
        const den = 100n * 10n ** BigInt(pctDec.scale);
        if (pctDec.unscaled < 0n || pctDec.unscaled >= den) {
          add(
            'invalid-fee-percent',
            fieldPath('fee_percent'),
            'fee_percent must be within [0, 100)',
          );
          feePercentValid = false;
        } else {
          pctNum = pctDec.unscaled;
          pctDen = den;
        }
      } catch (error) {
        add('invalid-fee-percent', fieldPath('fee_percent'), errorMessage(error));
        feePercentValid = false;
      }
    }

    let feeFixedStroops = 0n;
    if (feeFixedParsed !== null) {
      if (feeFixedParsed.stroops < 0n) {
        add('negative-fee', fieldPath('fee_fixed'), 'fee_fixed must be non-negative');
        feePercentValid = false;
      } else {
        feeFixedStroops = feeFixedParsed.stroops;
      }
    }

    let feeMinStroops = 0n;
    if (feeMinParsed !== null) {
      if (feeMinParsed.stroops < 0n) {
        add('negative-fee', fieldPath('fee_minimum'), 'fee_minimum must be non-negative');
        feePercentValid = false;
      } else {
        feeMinStroops = feeMinParsed.stroops;
      }
    }

    if (minParsed !== null) {
      audit.minAmountStroops = minParsed.stroops.toString();
      if (minParsed.stroops <= 0n) {
        add('non-positive-bound', fieldPath('min_amount'), 'min_amount must be strictly positive');
      }
    }

    if (maxParsed !== null) {
      audit.maxAmountStroops = maxParsed.stroops.toString();
      if (maxParsed.stroops <= 0n) {
        add('non-positive-bound', fieldPath('max_amount'), 'max_amount must be strictly positive');
      }
    }

    if (minParsed !== null && maxParsed !== null && minParsed.stroops >= maxParsed.stroops) {
      add(
        'inverted-bounds',
        path || 'min_amount',
        `min_amount (${formatStroops(minParsed.stroops)}) must be strictly less than max_amount (${formatStroops(maxParsed.stroops)})`,
      );
    }

    if (!feePercentValid || minParsed === null || minParsed.stroops <= 0n) {
      return audit;
    }

    const computeFee = (amountStroops: bigint): bigint => {
      const percentFee = ceilDiv(amountStroops * pctNum, pctDen);
      const combined = feeFixedStroops + percentFee;
      return combined > feeMinStroops ? combined : feeMinStroops;
    };

    const computeBreakEven = (): bigint => {
      const remDen = pctDen - pctNum;
      const estFromFixed = ceilDiv((feeFixedStroops + 1n) * pctDen, remDen);
      const estFromMin = feeMinStroops + 1n;
      const cand = estFromFixed > estFromMin ? estFromFixed : estFromMin;
      return cand < 1n ? 1n : cand;
    };

    const computeRecommended = (breakEven: bigint): bigint | null => {
      if (pctNum * 2n >= pctDen) return null;
      const denom = pctDen - 2n * pctNum;
      const estFromFixed = ceilDiv(2n * feeFixedStroops * pctDen, denom);
      const estFromMin = feeMinStroops * 2n;
      let cand = estFromFixed > estFromMin ? estFromFixed : estFromMin;
      if (cand < breakEven) cand = breakEven;
      while (computeFee(cand) * 2n > cand) {
        cand += 1n;
      }
      return cand;
    };

    const breakEven = computeBreakEven();
    const recommended = computeRecommended(breakEven);
    audit.breakEvenMinAmount = formatStroops(breakEven);
    audit.recommendedMinAmount = recommended === null ? null : formatStroops(recommended);

    const feeAtMin = computeFee(minParsed.stroops);
    const netAtMin = minParsed.stroops - feeAtMin;
    audit.feeAtMinStroops = feeAtMin.toString();
    audit.netPayoutAtMinStroops = netAtMin.toString();

    if (netAtMin < 0n) {
      const hint = `Increase min_amount to at least ${audit.breakEvenMinAmount} (break-even for 1 stroop net payout)${
        audit.recommendedMinAmount ? ` or ${audit.recommendedMinAmount} (<=50% fee ratio)` : ''
      }`;
      add(
        'negative-net-payout',
        fieldPath('min_amount'),
        `Negative net payout (${formatStroops(netAtMin)}) at min_amount (${formatStroops(minParsed.stroops)}) with effective fee ${formatStroops(feeAtMin)}`,
        'critical',
        hint,
      );
    } else if (netAtMin === 0n) {
      const hint = `Increase min_amount to at least ${audit.breakEvenMinAmount} (break-even for 1 stroop net payout)${
        audit.recommendedMinAmount ? ` or ${audit.recommendedMinAmount} (<=50% fee ratio)` : ''
      }`;
      add(
        'zero-net-payout',
        fieldPath('min_amount'),
        `Zero net payout at min_amount (${formatStroops(minParsed.stroops)}); fees consume 100% of the minimum deposit`,
        'error',
        hint,
      );
    } else if (feeAtMin * 2n > minParsed.stroops) {
      const hint =
        audit.recommendedMinAmount !== null
          ? `Increase min_amount to at least ${audit.recommendedMinAmount} so effective fees do not exceed 50% (break-even: ${audit.breakEvenMinAmount})`
          : `Reduce fee_percent below 50% (break-even min_amount: ${audit.breakEvenMinAmount})`;
      add(
        'high-fee-ratio',
        fieldPath('min_amount'),
        `Effective fee (${formatStroops(feeAtMin)}) consumes >50% of min_amount (${formatStroops(minParsed.stroops)})`,
        'warning',
        hint,
      );
    }

    if (maxParsed !== null && maxParsed.stroops > 0n) {
      const feeAtMax = computeFee(maxParsed.stroops);
      const netAtMax = maxParsed.stroops - feeAtMax;
      audit.feeAtMaxStroops = feeAtMax.toString();
      audit.netPayoutAtMaxStroops = netAtMax.toString();
      if (netAtMax <= 0n) {
        add(
          'non-positive-max-payout',
          fieldPath('max_amount'),
          `Non-positive net payout (${formatStroops(netAtMax)}) at max_amount (${formatStroops(maxParsed.stroops)})`,
          'critical',
          `Increase max_amount above ${audit.breakEvenMinAmount}`,
        );
      }
    }

    return audit;
  }
}
