/**
 * Soroban vault share-inflation and first-depositor rounding-attack auditor.
 *
 * A vault that mints `floor(assets * totalSupply / totalAssets)` shares
 * without virtual offsets or dead shares can be attacked: the attacker mints
 * 1 stroop, donates assets directly to the vault, and the next depositor's
 * shares round down to zero. All math here uses exact BigInt arithmetic.
 */
import type { Diagnostic } from '../types.js';

export const VAULT_SHARE_INFLATION_RULE = 'soroban/vault-share-inflation';
export const VAULT_VIRTUAL_OFFSET_RULE = 'soroban/vault-missing-virtual-offset';
export const VAULT_ROUNDING_DIRECTION_RULE = 'soroban/vault-rounding-direction';

export type RoundingDirection = 'floor' | 'ceil';

export interface VaultSimConfig {
  name?: string;
  decimals: number;
  totalAssets?: string | number | bigint;
  totalSupply?: string | number | bigint;
  /** OpenZeppelin-style virtual offset exponent (>= 3 is protected). */
  decimalOffset?: number;
  virtualShares?: string | number | bigint;
  virtualAssets?: string | number | bigint;
  usesInternalAccounting?: boolean;
  deadSharesBurned?: string | number | bigint;
  victimDeposit?: string | number | bigint;
  attackerDonation?: string | number | bigint;
  depositRounding?: RoundingDirection;
  redeemRounding?: RoundingDirection;
  mintRounding?: RoundingDirection;
  withdrawRounding?: RoundingDirection;
}

export interface AttackSimulation {
  attackerShares: bigint;
  victimShares: bigint;
  victimLoss: bigint;
  attackerProfit: bigint;
  /** Victim loss as basis points of the victim deposit (10000 = 100%). */
  lossRatioBps: bigint;
  vulnerable: boolean;
}

export type VaultClassification =
  | 'protected-virtual-offset'
  | 'protected-internal-accounting'
  | 'protected-dead-shares'
  | 'vulnerable-share-inflation';

export interface VaultAuditResult {
  simulation: AttackSimulation;
  classification: VaultClassification;
  diagnostics: Diagnostic[];
  remediation: string[];
  safe: boolean;
}

function toBigInt(value: string | number | bigint | undefined, fallback = 0n): bigint {
  if (value === undefined) return fallback;
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') return BigInt(Math.trunc(value));
  try {
    return BigInt(value);
  } catch {
    return fallback;
  }
}

function divRounding(numerator: bigint, denominator: bigint, direction: RoundingDirection): bigint {
  if (denominator === 0n) return 0n;
  const quotient = numerator / denominator;
  if (direction === 'ceil' && numerator % denominator !== 0n) return quotient + 1n;
  return quotient;
}

function error(message: string): never {
  throw new Error(message);
}

export class VaultInflationAuditor {
  /** Simulates the canonical 3-step first-depositor attack. */
  simulate(config: VaultSimConfig): AttackSimulation {
    const decimals = config.decimals;
    if (!Number.isInteger(decimals) || decimals < 0 || decimals > 38) {
      error('decimals must be an integer between 0 and 38.');
    }
    const offset = config.decimalOffset ?? 0;
    const virtualShares =
      config.virtualShares !== undefined
        ? toBigInt(config.virtualShares)
        : offset > 0
          ? 10n ** BigInt(offset)
          : 0n;
    const virtualAssets =
      config.virtualAssets !== undefined ? toBigInt(config.virtualAssets) : offset > 0 ? 1n : 0n;

    const victimDeposit = toBigInt(config.victimDeposit, 10n ** BigInt(decimals));
    const donation =
      config.attackerDonation !== undefined ? toBigInt(config.attackerDonation) : victimDeposit;
    if (victimDeposit <= 0n) error('victimDeposit must be positive.');

    const internal = config.usesInternalAccounting === true;
    let supply = toBigInt(config.totalSupply);
    let assets = toBigInt(config.totalAssets);

    // Step 1: attacker mints with 1 stroop. An empty vault mints 1:1.
    const attackerShares =
      supply === 0n && assets === 0n && virtualShares === 0n && virtualAssets === 0n
        ? 1n
        : divRounding(1n * (supply + virtualShares), assets + virtualAssets, 'floor');
    supply += attackerShares;
    assets += 1n;

    // Step 2: attacker donates directly to the vault (internal accounting
    // ignores unsolicited token transfers, so only supply changes).
    if (!internal) assets += donation;

    // Step 3: victim deposits.
    const victimShares = divRounding(
      victimDeposit * (supply + virtualShares),
      assets + virtualAssets,
      'floor',
    );

    const victimValueBefore = victimDeposit;
    const victimValueIfRedeemed = divRounding(
      victimShares * (assets + victimDeposit + virtualAssets),
      supply + victimShares + virtualShares,
      'floor',
    );
    const victimLoss = victimValueBefore - victimValueIfRedeemed;
    const lossRatioBps = victimDeposit > 0n ? (victimLoss * 10000n) / victimDeposit : 0n;
    const attackerProfit = victimLoss - donation + (victimShares === 0n ? 0n : 0n);
    const vulnerable = victimShares === 0n && victimLoss > 0n;

    return {
      attackerShares,
      victimShares,
      victimLoss,
      attackerProfit: internal ? 0n : attackerProfit,
      lossRatioBps,
      vulnerable,
    };
  }

  /** Fully audits a vault configuration and returns classifications. */
  audit(config: VaultSimConfig): VaultAuditResult {
    const simulation = this.simulate(config);
    const diagnostics: Diagnostic[] = [];
    const remediation: string[] = [];
    const decimalOffset = config.decimalOffset ?? 0;
    const deadShares = toBigInt(config.deadSharesBurned);
    const internal = config.usesInternalAccounting === true;

    let classification: VaultClassification;
    if (internal) {
      classification = 'protected-internal-accounting';
    } else if (simulation.vulnerable && decimalOffset < 3 && deadShares <= 0n) {
      classification = 'vulnerable-share-inflation';
    } else if (decimalOffset >= 3) {
      classification = 'protected-virtual-offset';
    } else if (deadShares > 0n) {
      classification = 'protected-dead-shares';
    } else {
      classification = 'vulnerable-share-inflation';
    }

    if (classification === 'vulnerable-share-inflation') {
      diagnostics.push({
        rule: VAULT_SHARE_INFLATION_RULE,
        severity: 'error',
        category: 'security',
        message: `Vault ${config.name ?? '(unnamed)'} is vulnerable to first-depositor share inflation: victim shares round to zero and the loss ratio is ${simulation.lossRatioBps} bps`,
        suggestion:
          'Add virtual shares/assets offsets (decimal offset >= 3) or lock dead shares at initialization.',
      });
      remediation.push(
        'Add a decimal offset of at least 3 (virtualShares = 10^offset, virtualAssets = 1).',
        'Burn minimum initial liquidity (dead shares) so totalSupply can never return to zero.',
        'Track balances internally so direct token donations do not change totalAssets.',
      );
    }

    if (!internal && decimalOffset < 3 && deadShares <= 0n) {
      diagnostics.push({
        rule: VAULT_VIRTUAL_OFFSET_RULE,
        severity: 'warning',
        category: 'security',
        message: `Vault ${config.name ?? '(unnamed)'} has no virtual share/asset offset (decimalOffset < 3) and no burned dead shares`,
        suggestion: 'Set decimalOffset >= 3 or burn dead shares on initialization.',
      });
    }

    const wrongRounding: string[] = [];
    if (config.depositRounding !== undefined && config.depositRounding !== 'floor') {
      wrongRounding.push('deposit');
    }
    if (config.redeemRounding !== undefined && config.redeemRounding !== 'floor') {
      wrongRounding.push('redeem');
    }
    if (config.mintRounding !== undefined && config.mintRounding !== 'ceil') {
      wrongRounding.push('mint');
    }
    if (config.withdrawRounding !== undefined && config.withdrawRounding !== 'ceil') {
      wrongRounding.push('withdraw');
    }
    if (wrongRounding.length > 0) {
      diagnostics.push({
        rule: VAULT_ROUNDING_DIRECTION_RULE,
        severity: 'error',
        category: 'security',
        message: `Vault ${config.name ?? '(unnamed)'} rounds ${wrongRounding.join(', ')} in the unsafe direction`,
        suggestion:
          'Always round deposits and redeems down (floor) and mints and withdrawals up (ceil), favouring the vault.',
      });
      remediation.push(
        'Round deposit/redeem down (floor) and mint/withdraw up (ceil) to favour the vault.',
      );
    }

    return {
      simulation,
      classification,
      diagnostics,
      remediation,
      safe: diagnostics.length === 0,
    };
  }
}

export function auditVaultInflation(config: VaultSimConfig): VaultAuditResult {
  return new VaultInflationAuditor().audit(config);
}
