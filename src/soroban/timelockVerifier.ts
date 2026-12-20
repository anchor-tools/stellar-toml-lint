/**
 * Soroban timelock governance delay-bound and proposal-hash verifier.
 *
 * High-value anchor contracts should put privileged operations behind a
 * timelock with a mandatory delay, a bounded grace period, separated roles,
 * and proposal hashes that commit to every parameter. This verifier recomputes
 * the deterministic proposal hash and audits the timelock configuration for
 * zero-delay backdoors, unbounded delays, and role overlap.
 */
import { createHash } from 'node:crypto';
import type { Diagnostic } from '../types.js';

export const TIMELOCK_DELAY_TOO_SHORT_RULE = 'soroban/timelock-delay-too-short';
export const TIMELOCK_DELAY_UNCAPPED_RULE = 'soroban/timelock-delay-uncapped';
export const TIMELOCK_GRACE_INVALID_RULE = 'soroban/timelock-grace-invalid';
export const TIMELOCK_ROLE_OVERLAP_RULE = 'soroban/timelock-role-overlap';
export const TIMELOCK_SINGLE_EOA_BACKDOOR_RULE = 'soroban/timelock-single-eoa-backdoor';
export const TIMELOCK_PROPOSAL_HASH_MISMATCH_RULE = 'soroban/timelock-proposal-hash-mismatch';

/** Minimum acceptable delay for mainnet admin contracts: 24 hours. */
export const MIN_MAINNET_DELAY_SECONDS = 24 * 60 * 60;
/** Maximum sensible delay cap: 30 days. */
export const MAX_DELAY_CAP_SECONDS = 30 * 24 * 60 * 60;
/** Maximum sensible grace period: 14 days. */
export const MAX_GRACE_PERIOD_SECONDS = 14 * 24 * 60 * 60;

export interface TimelockRoles {
  proposer?: string[];
  executor?: string[];
  canceller?: string[];
  emergencyAdmin?: string[];
  bypassRoles?: string[];
  /** Multisig threshold for privileged roles; > 1 means multisig. */
  multisigQuorum?: number;
}

export interface TimelockProposal {
  id?: string;
  targetContract: string;
  fnName: string;
  argsXdr: string;
  salt: string;
  eta: number;
  expectedHash?: string;
  queuedAt?: number;
  executed?: boolean;
  cancelled?: boolean;
}

export interface TimelockConfig {
  network?: string;
  minDelaySeconds?: number;
  maxDelaySeconds?: number;
  gracePeriodSeconds?: number;
  roles?: TimelockRoles;
  proposals?: TimelockProposal[];
}

export interface ProposalTimeline {
  id?: string;
  hash: string;
  status: 'pending' | 'executable' | 'expired' | 'executed' | 'cancelled';
  executableAt: number;
  expiresAt: number;
  secondsUntilExecutable: number;
  secondsUntilExpiry: number;
}

function decodeArgs(argsXdr: string): Buffer {
  try {
    return Buffer.from(argsXdr, 'base64');
  } catch {
    return Buffer.from(argsXdr, 'utf8');
  }
}

function decodeSalt(salt: string): Buffer {
  if (/^[0-9a-fA-F]*$/.test(salt) && salt.length % 2 === 0) {
    try {
      return Buffer.from(salt, 'hex');
    } catch {
      // fall through to utf8
    }
  }
  return Buffer.from(salt, 'utf8');
}

/**
 * Deterministic proposal hash:
 * `SHA256(targetContract || fnName || argsXdr || salt || eta)`.
 * `eta` is encoded as an 8-byte big-endian unsigned integer.
 */
export function computeProposalHash(proposal: TimelockProposal): string {
  const eta = Buffer.alloc(8);
  eta.writeBigUInt64BE(BigInt(proposal.eta));
  return createHash('sha256')
    .update(Buffer.from(proposal.targetContract, 'utf8'))
    .update(Buffer.from(proposal.fnName, 'utf8'))
    .update(decodeArgs(proposal.argsXdr))
    .update(decodeSalt(proposal.salt))
    .update(eta)
    .digest('hex');
}

function isMainnet(network?: string): boolean {
  if (network === undefined) return true;
  return !/test|future/i.test(network);
}

function isEoa(address: string): boolean {
  return /^G[A-Z2-7]{55}$/.test(address);
}

function overlaps(a: string[] = [], b: string[] = []): string[] {
  const setA = new Set(a);
  return b.filter((item) => setA.has(item));
}

export interface TimelockAuditOptions {
  /** Current time in Unix seconds, injectable for deterministic tests. */
  now?: number;
}

export interface TimelockAuditResult {
  diagnostics: Diagnostic[];
  timelines: ProposalTimeline[];
  compliant: boolean;
}

export class TimelockGovernanceVerifier {
  private readonly now: number;

  constructor(options: TimelockAuditOptions = {}) {
    this.now = options.now ?? Math.floor(Date.now() / 1000);
  }

  /** Audits a timelock configuration object. */
  audit(config: TimelockConfig): TimelockAuditResult {
    const diagnostics: Diagnostic[] = [];
    const minDelay = config.minDelaySeconds ?? 0;
    const grace = config.gracePeriodSeconds ?? 0;
    const maxDelay = config.maxDelaySeconds;

    if (isMainnet(config.network) && minDelay < MIN_MAINNET_DELAY_SECONDS) {
      diagnostics.push({
        rule: TIMELOCK_DELAY_TOO_SHORT_RULE,
        severity: 'error',
        category: 'network',
        message: `Timelock minimum delay is ${minDelay}s, below the 24h minimum for mainnet admin contracts`,
        suggestion: 'Set minDelaySeconds to at least 86400 for mainnet governance.',
      });
    }
    if (maxDelay !== undefined && maxDelay > MAX_DELAY_CAP_SECONDS) {
      diagnostics.push({
        rule: TIMELOCK_DELAY_UNCAPPED_RULE,
        severity: 'warning',
        category: 'network',
        message: `Timelock maximum delay cap of ${maxDelay}s exceeds the recommended 30-day cap`,
        suggestion:
          'Cap maxDelaySeconds at 2592000 or less so queued proposals cannot be stuck forever.',
      });
    }
    if (grace <= 0 || grace > MAX_GRACE_PERIOD_SECONDS) {
      diagnostics.push({
        rule: TIMELOCK_GRACE_INVALID_RULE,
        severity: 'error',
        category: 'network',
        message: `Timelock grace period of ${grace}s is outside the valid 1s..14d range`,
        suggestion: 'Set a positive gracePeriodSeconds no larger than 1209600.',
      });
    }

    const roles = config.roles ?? {};
    const proposerExecutor = overlaps(roles.proposer, roles.executor);
    const proposerCanceller = overlaps(roles.proposer, roles.canceller);
    if (proposerExecutor.length > 0 || proposerCanceller.length > 0) {
      diagnostics.push({
        rule: TIMELOCK_ROLE_OVERLAP_RULE,
        severity: 'warning',
        category: 'security',
        message: `Timelock role overlap detected: ${[...new Set([...proposerExecutor, ...proposerCanceller])].join(', ')}`,
        suggestion: 'Use separate proposer, executor, and canceller accounts.',
      });
    }

    const privileged = new Set([
      ...(roles.proposer ?? []),
      ...(roles.emergencyAdmin ?? []),
      ...(roles.bypassRoles ?? []),
    ]);
    const quorum = roles.multisigQuorum ?? 1;
    for (const address of privileged) {
      const isPrivilegedDual =
        (roles.proposer ?? []).includes(address) &&
        ((roles.emergencyAdmin ?? []).includes(address) ||
          (roles.bypassRoles ?? []).includes(address));
      if (isPrivilegedDual && isEoa(address) && quorum <= 1) {
        diagnostics.push({
          rule: TIMELOCK_SINGLE_EOA_BACKDOOR_RULE,
          severity: 'error',
          category: 'security',
          message: `Single EOA ${address} holds both proposer and emergency/bypass roles without a multisig quorum`,
          suggestion:
            'Move emergency/bypass privilege behind a multisig and use distinct proposer accounts.',
        });
      }
    }

    const timelines: ProposalTimeline[] = [];
    for (const proposal of config.proposals ?? []) {
      const hash = computeProposalHash(proposal);
      if (proposal.expectedHash !== undefined && proposal.expectedHash !== hash) {
        diagnostics.push({
          rule: TIMELOCK_PROPOSAL_HASH_MISMATCH_RULE,
          severity: 'error',
          category: 'network',
          message: `Proposal ${proposal.id ?? proposal.fnName} hash does not match the queued on-chain hash`,
          suggestion:
            'Recompute the proposal hash from the exact target, function, args, salt, and eta.',
        });
      }
      const queuedAt = proposal.queuedAt ?? this.now;
      const executableAt = queuedAt + minDelay;
      const expiresAt = executableAt + grace;
      let status: ProposalTimeline['status'];
      if (proposal.executed === true) status = 'executed';
      else if (proposal.cancelled === true) status = 'cancelled';
      else if (this.now >= expiresAt) status = 'expired';
      else if (this.now >= executableAt) status = 'executable';
      else status = 'pending';
      timelines.push({
        ...(proposal.id !== undefined ? { id: proposal.id } : {}),
        hash,
        status,
        executableAt,
        expiresAt,
        secondsUntilExecutable: Math.max(0, executableAt - this.now),
        secondsUntilExpiry: Math.max(0, expiresAt - this.now),
      });
    }

    return { diagnostics, timelines, compliant: diagnostics.length === 0 };
  }
}

export function auditTimelock(
  config: TimelockConfig,
  options: TimelockAuditOptions = {},
): TimelockAuditResult {
  return new TimelockGovernanceVerifier(options).audit(config);
}
