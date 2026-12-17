/**
 * `AccountMergeOp` precondition simulator.
 *
 * Decommissioning a retired distribution account or a temporary escrow wallet with
 * `AccountMergeOp` fails on chain unless every sub-entry, trustline, offer, data entry,
 * signer and sponsorship is cleared first, and the destination can actually receive the
 * funds. This module audits a source account (and its destination) from a Horizon account
 * record or a JSON snapshot of one, names each blocker with the Horizon result code the
 * network would return, and produces an ordered, deterministic list of the operations that
 * clear them before the final merge.
 *
 * Nothing here signs or submits anything. The functions that build the report are pure; only
 * {@link fetchAccountSnapshot} touches the network, and only to read.
 *
 * Result codes (Horizon `op_*` names, from `AccountMergeResultCode`):
 *
 * | Horizon code          | Meaning                                                           |
 * | --------------------- | ----------------------------------------------------------------- |
 * | `op_malformed`        | the destination is the source account                             |
 * | `op_no_account`       | the destination account does not exist                            |
 * | `op_immutable_set`    | the source has `AUTH_IMMUTABLE` set                               |
 * | `op_has_sub_entries`  | the source still owns trustlines, offers, data entries or signers |
 * | `op_seqnum_too_far`   | the source's sequence number is at or past `ledger << 32`         |
 * | `op_dest_full`        | the merged balance would overflow the destination                 |
 * | `op_is_sponsor`       | the source still sponsors ledger entries for other accounts       |
 *
 * `op_is_sponsor` is the code Horizon returns for a source that still sponsors entries
 * (`ACCOUNT_MERGE_IS_SPONSOR`); the audit report calls the same condition "sponsoring".
 */
import { StrKey } from '@stellar/stellar-base';

/** Largest value of an `int64`: the ceiling for a balance in stroops. */
export const INT64_MAX = 9223372036854775807n;

/** Horizon result codes of a failed `AccountMergeOp`. */
export type MergeResultCode =
  | 'op_malformed'
  | 'op_no_account'
  | 'op_immutable_set'
  | 'op_has_sub_entries'
  | 'op_seqnum_too_far'
  | 'op_dest_full'
  | 'op_is_sponsor';

/**
 * `policy` is not a network result code. It marks a merge the network would accept but that
 * this audit refuses to call safe, such as merging into a blackholed account.
 */
export type BlockerCode = MergeResultCode | 'policy';

/** The all-zero ed25519 key: no private key exists for it, so funds sent there are burned. */
export const ZERO_ACCOUNT = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';

export interface HorizonAssetRef {
  asset_type: string;
  asset_code?: string;
  asset_issuer?: string;
}

export interface HorizonBalance extends HorizonAssetRef {
  balance: string;
  liquidity_pool_id?: string;
  buying_liabilities?: string;
  selling_liabilities?: string;
}

export interface HorizonSigner {
  key: string;
  weight: number;
  type?: string;
}

export interface HorizonOffer {
  id: string | number;
  selling: HorizonAssetRef;
  buying: HorizonAssetRef;
  amount?: string;
}

/**
 * The part of a Horizon `/accounts/{id}` record the simulator reads, plus two optional lists
 * that Horizon serves from other endpoints (`offers`, and `sponsored_claimable_balances`).
 */
export interface AccountSnapshot {
  id?: string;
  account_id: string;
  sequence?: string | number;
  subentry_count: number;
  num_sponsoring?: number;
  num_sponsored?: number;
  flags?: {
    auth_required?: boolean;
    auth_revocable?: boolean;
    auth_immutable?: boolean;
    auth_clawback_enabled?: boolean;
  };
  thresholds?: { low_threshold: number; med_threshold: number; high_threshold: number };
  balances: HorizonBalance[];
  data?: Record<string, string>;
  signers?: HorizonSigner[];
  /** Open offers, from `/accounts/{id}/offers`. When absent their number is derived. */
  offers?: HorizonOffer[];
  /** Ids of claimable balances sponsored by this account, from `/claimable_balances?sponsor=`. */
  sponsored_claimable_balances?: string[];
}

export type BlockerId =
  | 'self-merge'
  | 'destination-missing'
  | 'destination-blackholed'
  | 'destination-full'
  | 'immutable'
  | 'sequence-too-far'
  | 'sponsoring'
  | 'offers'
  | 'liquidity-pool-shares'
  | 'trustlines-nonzero'
  | 'trustlines-zero'
  | 'data-entries'
  | 'signers'
  | 'unknown-subentries';

export interface MergeBlocker {
  id: BlockerId;
  /** What the network answers while this is unresolved. */
  code: BlockerCode;
  message: string;
  /** How many ledger entries (or which amount) the blocker covers, when it is a count. */
  count?: number;
  /** `false` when no operation can clear it: another destination, or no merge at all. */
  fixable: boolean;
}

export interface MergeWarning {
  id: string;
  message: string;
}

export type RemediationOperation =
  | 'CreateAccount'
  | 'Wait'
  | 'ManageSellOffer'
  | 'LiquidityPoolWithdraw'
  | 'Payment'
  | 'ChangeTrust'
  | 'ManageData'
  | 'SetOptions'
  | 'ClaimClaimableBalance'
  | 'RevokeSponsorship'
  | 'AccountMerge';

export interface RemediationStep {
  /** 1-based position in the plan. */
  order: number;
  operation: RemediationOperation;
  description: string;
  params: Record<string, string | number | boolean | null>;
  /** The blockers this step helps clear. */
  clears: BlockerId[];
  /** Who has to submit it, when that is not the source account. */
  signer?: string;
}

export interface MergeReport {
  source: string;
  destination: string;
  /** `true` when an `AccountMergeOp` submitted now would succeed and nothing was flagged. */
  mergeable: boolean;
  /** `true` when some blocker cannot be cleared by any operation. */
  unfixable: boolean;
  blockers: MergeBlocker[];
  warnings: MergeWarning[];
  /** Operations that clear every fixable blocker, then the merge. Empty when `mergeable`. */
  plan: RemediationStep[];
  /** Reserve-bearing entries counted from the snapshot. */
  breakdown: {
    offers: number;
    trustlines: number;
    poolShares: number;
    dataEntries: number;
    signers: number;
    declaredSubentries: number;
  };
}

export interface SimulationInput {
  source: AccountSnapshot;
  /** `null` is "the destination does not exist". */
  destination: AccountSnapshot | null;
  /** Account id of the destination, which is also its name when {@link SimulationInput.destination} is `null`. */
  destinationId: string;
  /** Ledger the merge would be applied in, for the sequence-number rule. Skipped when absent. */
  ledgerSequence?: number | bigint;
}

function isCredit(b: HorizonAssetRef): boolean {
  return b.asset_type === 'credit_alphanum4' || b.asset_type === 'credit_alphanum12';
}

function assetLabel(a: HorizonAssetRef): string {
  if (a.asset_type === 'native') return 'native';
  if (a.asset_type === 'liquidity_pool_shares') return 'pool-shares';
  return `${a.asset_code ?? '?'}:${a.asset_issuer ?? '?'}`;
}

/** Decimal amount with up to seven fractional digits, as Horizon prints it, to stroops. */
export function toStroops(amount: string | undefined): bigint {
  if (amount === undefined) return 0n;
  if (!/^\d+(?:\.\d{1,7})?$/.test(amount)) throw new Error(`Invalid Horizon amount "${amount}"`);
  const [whole = '0', fraction = ''] = amount.split('.');
  return BigInt(whole) * 10_000_000n + BigInt(fraction.padEnd(7, '0'));
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareIds(a: string, b: string): number {
  // Offer and claimable-balance ids sort numerically when they are numbers, else as text.
  if (/^\d+$/.test(a) && /^\d+$/.test(b)) {
    const x = BigInt(a);
    const y = BigInt(b);
    return x < y ? -1 : x > y ? 1 : 0;
  }
  return compareStrings(a, b);
}

function accountId(snapshot: AccountSnapshot): string {
  return snapshot.account_id;
}

/** The signer-key form `SetOptions` takes for a Horizon signer key. */
function signerParams(key: string): Record<string, string> {
  switch (key.charAt(0)) {
    case 'T':
      return { preAuthTx: key };
    case 'X':
      return { sha256Hash: key };
    case 'P':
      return { ed25519SignedPayload: key };
    default:
      return { ed25519PublicKey: key };
  }
}

/**
 * Why the destination could never move funds again, or `undefined` when it can.
 * A destination that nobody can sign for burns whatever is merged into it.
 */
export function blackholeReason(destination: AccountSnapshot): string | undefined {
  if (accountId(destination) === ZERO_ACCOUNT) {
    return 'it is the all-zero account, which has no private key';
  }
  const signers = destination.signers ?? [];
  if (signers.length === 0 && destination.thresholds === undefined) return undefined;
  const total = signers.reduce((sum, s) => sum + (s.weight > 0 ? s.weight : 0), 0);
  if (signers.length > 0 && total === 0) {
    return 'every signer, including the master key, has weight 0';
  }
  const med = destination.thresholds?.med_threshold ?? 0;
  if (signers.length > 0 && total < med) {
    return `its signers add up to weight ${total}, below the medium threshold ${med} that payments need`;
  }
  return undefined;
}

/**
 * Audits `input` and returns every blocker with its result code and the ordered operations
 * that clear them. Pure and deterministic: the same input always gives the same report, and
 * the entries of each category are ordered by id.
 */
export function simulateAccountMerge(input: SimulationInput): MergeReport {
  const { source, destination } = input;
  const sourceId = accountId(source);
  const destinationId = input.destinationId;

  const blockers: MergeBlocker[] = [];
  const warnings: MergeWarning[] = [];
  const plan: Omit<RemediationStep, 'order'>[] = [];

  const balances = source.balances;
  const data = source.data ?? {};
  const dataKeys = Object.keys(data).sort(compareStrings);
  const signers = (source.signers ?? [])
    .filter((s) => s.key !== sourceId)
    .sort((a, b) => compareStrings(a.key, b.key));
  const trustlines = balances
    .filter(isCredit)
    .sort((a, b) => compareStrings(assetLabel(a), assetLabel(b)));
  const poolShares = balances
    .filter((b) => b.asset_type === 'liquidity_pool_shares')
    .sort((a, b) => compareStrings(a.liquidity_pool_id ?? '', b.liquidity_pool_id ?? ''));

  // A pool-share trustline holds two sub-entries (CAP-38).
  const explicit = trustlines.length + 2 * poolShares.length + dataKeys.length + signers.length;
  const declared = source.subentry_count;
  const listedOffers = source.offers;
  const offerCount =
    listedOffers !== undefined ? listedOffers.length : Math.max(declared - explicit, 0);
  const offers = [...(listedOffers ?? [])].sort((a, b) => compareIds(String(a.id), String(b.id)));
  const breakdown = {
    offers: offerCount,
    trustlines: trustlines.length,
    poolShares: poolShares.length,
    dataEntries: dataKeys.length,
    signers: signers.length,
    declaredSubentries: declared,
  };

  if (declared !== explicit + offerCount || (listedOffers === undefined && offerCount > 0)) {
    warnings.push({
      id: 'subentry-count-mismatch',
      message:
        listedOffers === undefined
          ? `subentry_count is ${declared}, but the snapshot lists ${explicit} entries besides offers; the remaining ${offerCount} are assumed to be open offers. Add the account's offers to the snapshot for an exact plan.`
          : `subentry_count is ${declared}, but the snapshot lists ${explicit + offerCount} entries; the snapshot is incomplete or out of date.`,
    });
  }

  // ---- destination ----
  if (destinationId === sourceId) {
    blockers.push({
      id: 'self-merge',
      code: 'op_malformed',
      message: 'the destination is the source account; an account cannot merge into itself',
      fixable: false,
    });
  } else if (destination === null) {
    blockers.push({
      id: 'destination-missing',
      code: 'op_no_account',
      message: `the destination ${destinationId} does not exist on the ledger`,
      fixable: true,
    });
    plan.push({
      operation: 'CreateAccount',
      description: 'Create and fund the destination account from another funded account.',
      params: { destination: destinationId, startingBalance: '1' },
      clears: ['destination-missing'],
      signer: 'any funded account other than the source',
    });
  } else {
    const reason = blackholeReason(destination);
    if (reason !== undefined) {
      blockers.push({
        id: 'destination-blackholed',
        code: 'policy',
        message: `the destination cannot move funds again: ${reason}. Whatever is merged into it is burned`,
        fixable: false,
      });
    }
    const sourceNative = toStroops(balances.find((b) => b.asset_type === 'native')?.balance);
    const destNative = destination.balances.find((b) => b.asset_type === 'native');
    const room = INT64_MAX - toStroops(destNative?.buying_liabilities);
    if (toStroops(destNative?.balance) + sourceNative > room) {
      blockers.push({
        id: 'destination-full',
        code: 'op_dest_full',
        message:
          'the destination balance plus the merged balance would exceed the largest amount an account can hold',
        fixable: false,
      });
    }
  }

  // ---- source flags and sequence ----
  if (source.flags?.auth_immutable === true) {
    blockers.push({
      id: 'immutable',
      code: 'op_immutable_set',
      message:
        'the source has AUTH_IMMUTABLE set. The flag can never be cleared, so this account can never be merged',
      fixable: false,
    });
  }

  if (input.ledgerSequence === undefined || source.sequence === undefined) {
    warnings.push({
      id: 'sequence-not-checked',
      message:
        'the op_seqnum_too_far rule was not evaluated: it needs both the ledger sequence (--ledger <n>) and the source account sequence.',
    });
  } else {
    const sequence = BigInt(source.sequence);
    const startingSequence = BigInt(input.ledgerSequence) << 32n;
    if (sequence >= startingSequence) {
      const waitUntil = (sequence >> 32n) + 1n;
      blockers.push({
        id: 'sequence-too-far',
        code: 'op_seqnum_too_far',
        message: `the source sequence ${sequence} is at or past ledger ${input.ledgerSequence} << 32 (${startingSequence})`,
        fixable: true,
      });
      plan.push({
        operation: 'Wait',
        description: `Wait until the ledger sequence is at least ${waitUntil}; a merge before then fails with op_seqnum_too_far.`,
        params: { untilLedger: waitUntil.toString() },
        clears: ['sequence-too-far'],
      });
    }
  }

  // ---- sub-entries, in the order they have to be cleared ----
  if (offerCount > 0) {
    blockers.push({
      id: 'offers',
      code: 'op_has_sub_entries',
      message: `${offerCount} open DEX offer(s) hold sub-entries and liabilities`,
      count: offerCount,
      fixable: true,
    });
    if (listedOffers === undefined) {
      plan.push({
        operation: 'ManageSellOffer',
        description: `Cancel the ${offerCount} open offer(s): one ManageSellOffer with amount 0 for each offer id (list them at /accounts/${sourceId}/offers).`,
        params: { amount: '0', offers: offerCount },
        clears: ['offers'],
      });
    }
    for (const offer of offers) {
      plan.push({
        operation: 'ManageSellOffer',
        description: `Cancel offer ${offer.id} (sells ${assetLabel(offer.selling)} for ${assetLabel(offer.buying)}).`,
        params: {
          offerId: String(offer.id),
          selling: assetLabel(offer.selling),
          buying: assetLabel(offer.buying),
          amount: '0',
        },
        clears: ['offers'],
      });
    }
  }

  if (poolShares.length > 0) {
    blockers.push({
      id: 'liquidity-pool-shares',
      code: 'op_has_sub_entries',
      message: `${poolShares.length} liquidity pool share trustline(s), two sub-entries each`,
      count: poolShares.length,
      fixable: true,
    });
    for (const pool of poolShares) {
      plan.push({
        operation: 'LiquidityPoolWithdraw',
        description: `Withdraw all shares of pool ${pool.liquidity_pool_id ?? '?'}.`,
        params: {
          liquidityPoolId: pool.liquidity_pool_id ?? '',
          amount: pool.balance,
          minAmountA: '0',
          minAmountB: '0',
        },
        clears: ['liquidity-pool-shares'],
      });
    }
  }

  const nonzero = trustlines.filter((t) => toStroops(t.balance) > 0n);
  if (nonzero.length > 0) {
    blockers.push({
      id: 'trustlines-nonzero',
      code: 'op_has_sub_entries',
      message: `${nonzero.length} trustline(s) still hold a balance: ${nonzero
        .map((t) => `${assetLabel(t)} ${t.balance}`)
        .join(', ')}`,
      count: nonzero.length,
      fixable: true,
    });
    for (const t of nonzero) {
      plan.push({
        operation: 'Payment',
        description: `Move ${t.balance} ${assetLabel(t)} out of the account: send it back to the issuer, or to a destination that trusts the asset, or sell it on the DEX.`,
        params: {
          destination: t.asset_issuer ?? '',
          asset: assetLabel(t),
          amount: t.balance,
        },
        clears: ['trustlines-nonzero'],
      });
    }
  }
  const zero = trustlines.filter((t) => toStroops(t.balance) === 0n);
  if (zero.length > 0) {
    blockers.push({
      id: 'trustlines-zero',
      code: 'op_has_sub_entries',
      message: `${zero.length} empty trustline(s) still hold a sub-entry each: ${zero
        .map(assetLabel)
        .join(', ')}`,
      count: zero.length,
      fixable: true,
    });
  }
  for (const t of trustlines) {
    plan.push({
      operation: 'ChangeTrust',
      description: `Remove the trustline to ${assetLabel(t)} (limit 0).`,
      params: { asset: assetLabel(t), limit: '0' },
      clears: toStroops(t.balance) > 0n ? ['trustlines-nonzero'] : ['trustlines-zero'],
    });
  }
  for (const pool of poolShares) {
    plan.push({
      operation: 'ChangeTrust',
      description: `Remove the pool share trustline for ${pool.liquidity_pool_id ?? '?'} (limit 0).`,
      params: { liquidityPoolId: pool.liquidity_pool_id ?? '', limit: '0' },
      clears: ['liquidity-pool-shares'],
    });
  }

  if (dataKeys.length > 0) {
    blockers.push({
      id: 'data-entries',
      code: 'op_has_sub_entries',
      message: `${dataKeys.length} data entr${dataKeys.length === 1 ? 'y' : 'ies'}: ${dataKeys.join(', ')}`,
      count: dataKeys.length,
      fixable: true,
    });
    for (const key of dataKeys) {
      plan.push({
        operation: 'ManageData',
        description: `Delete data entry "${key}" (ManageData with a null value).`,
        params: { name: key, value: null },
        clears: ['data-entries'],
      });
    }
  }

  if (signers.length > 0) {
    blockers.push({
      id: 'signers',
      code: 'op_has_sub_entries',
      message: `${signers.length} additional signer(s) hold a sub-entry each: ${signers
        .map((s) => s.key)
        .join(', ')}`,
      count: signers.length,
      fixable: true,
    });
    for (const s of signers) {
      plan.push({
        operation: 'SetOptions',
        description: `Remove signer ${s.key} (set its weight to 0).`,
        params: { ...signerParams(s.key), weight: 0 },
        clears: ['signers'],
      });
    }
  }

  const known =
    offerCount + poolShares.length * 2 + trustlines.length + dataKeys.length + signers.length;
  if (declared > 0 && known === 0) {
    blockers.push({
      id: 'unknown-subentries',
      code: 'op_has_sub_entries',
      message: `subentry_count is ${declared} but the snapshot lists no entries to remove`,
      count: declared,
      fixable: false,
    });
  }

  // ---- sponsorship ----
  const sponsoring = source.num_sponsoring ?? 0;
  if (sponsoring > 0) {
    const balancesSponsored = [...(source.sponsored_claimable_balances ?? [])].sort(compareIds);
    blockers.push({
      id: 'sponsoring',
      code: 'op_is_sponsor',
      message:
        balancesSponsored.length > 0
          ? `the source still sponsors ${sponsoring} ledger entr${sponsoring === 1 ? 'y' : 'ies'}, ${balancesSponsored.length} of them claimable balance(s)`
          : `the source still sponsors ${sponsoring} ledger entr${sponsoring === 1 ? 'y' : 'ies'} for other accounts`,
      count: sponsoring,
      fixable: true,
    });
    for (const id of balancesSponsored) {
      plan.push({
        operation: 'ClaimClaimableBalance',
        description: `Claimable balance ${id} is sponsored by the source. Only a claimant can remove it (the sponsor cannot), so have a claimant claim it, or claw it back if the asset allows.`,
        params: { balanceId: id },
        clears: ['sponsoring'],
        signer: 'a claimant of the balance',
      });
    }
    const otherSponsored = Math.max(sponsoring - balancesSponsored.length, 0);
    if (otherSponsored > 0) {
      plan.push({
        operation: 'RevokeSponsorship',
        description: `Hand over or remove the ${otherSponsored} other sponsored entr${otherSponsored === 1 ? 'y' : 'ies'}: each sponsored account, trustline, offer, data entry or signer needs a RevokeSponsorship signed by the source (the sponsored account then carries its own reserve, or the entry is deleted).`,
        params: { entries: otherSponsored },
        clears: ['sponsoring'],
      });
    }
  }
  if ((source.num_sponsored ?? 0) > 0) {
    warnings.push({
      id: 'sponsored-entries',
      message: `${source.num_sponsored} of the source's entries are sponsored by other accounts. They are released as the entries above are removed, and the sponsor's reserve is freed.`,
    });
  }

  const unfixable = blockers.some((b) => !b.fixable);
  const mergeable = blockers.length === 0;
  if (!mergeable && !unfixable) {
    plan.push({
      operation: 'AccountMerge',
      description: `Merge ${sourceId} into ${destinationId}, once every step above has been applied.`,
      params: { destination: destinationId },
      clears: blockers.map((b) => b.id),
    });
  }

  return {
    source: sourceId,
    destination: destinationId,
    mergeable,
    unfixable,
    blockers,
    warnings,
    plan: plan.map((step, index) => ({ order: index + 1, ...step })),
    breakdown,
  };
}

// --------------------------------------------------------------------------------------
// Snapshots
// --------------------------------------------------------------------------------------

/**
 * Validates untrusted JSON as an {@link AccountSnapshot}. Throws a message that names the
 * first field that is wrong, so a hand-edited snapshot fails clearly rather than silently
 * giving an empty plan.
 */
export function parseAccountSnapshot(raw: unknown, label = 'snapshot'): AccountSnapshot {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new Error(`${label}: expected a Horizon account object`);
  }
  const o = raw as Record<string, unknown>;
  const id = typeof o.account_id === 'string' ? o.account_id : o.id;
  if (typeof id !== 'string' || !StrKey.isValidEd25519PublicKey(id)) {
    throw new Error(`${label}: account_id must be a valid G... account id`);
  }
  if (
    typeof o.subentry_count !== 'number' ||
    !Number.isInteger(o.subentry_count) ||
    o.subentry_count < 0
  ) {
    throw new Error(`${label}: subentry_count must be a non-negative integer`);
  }
  if (!Array.isArray(o.balances)) throw new Error(`${label}: balances must be an array`);
  for (const [i, b] of o.balances.entries()) {
    if (
      typeof b !== 'object' ||
      b === null ||
      typeof (b as { balance?: unknown }).balance !== 'string'
    ) {
      throw new Error(`${label}: balances[${i}].balance must be a string`);
    }
    toStroops((b as { balance: string }).balance);
  }
  for (const key of ['num_sponsoring', 'num_sponsored'] as const) {
    const v = o[key];
    if (v !== undefined && (typeof v !== 'number' || !Number.isInteger(v) || v < 0)) {
      throw new Error(`${label}: ${key} must be a non-negative integer`);
    }
  }
  if (o.sequence !== undefined && !/^\d+$/.test(String(o.sequence))) {
    throw new Error(`${label}: sequence must be a decimal integer`);
  }
  if (o.signers !== undefined && !Array.isArray(o.signers)) {
    throw new Error(`${label}: signers must be an array`);
  }
  if (
    o.data !== undefined &&
    (typeof o.data !== 'object' || o.data === null || Array.isArray(o.data))
  ) {
    throw new Error(`${label}: data must be an object`);
  }
  const offers = o.offers ?? undefined;
  const records = Array.isArray(offers)
    ? offers
    : typeof offers === 'object' && offers !== null
      ? (offers as { _embedded?: { records?: unknown } })._embedded?.records
      : undefined;
  const snapshot = { ...(raw as object), account_id: id } as AccountSnapshot;
  if (offers !== undefined) {
    if (!Array.isArray(records)) throw new Error(`${label}: offers must be an array of offers`);
    snapshot.offers = records as HorizonOffer[];
  }
  return snapshot;
}

export interface SnapshotFetchOptions {
  /** Horizon base URL. Defaults to the public network. */
  horizonUrl?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
  /** Most pages followed for each paginated list. */
  maxPages?: number;
}

export const DEFAULT_HORIZON = 'https://horizon.stellar.org';

async function getJson(
  base: string,
  path: string,
  options: SnapshotFetchOptions,
): Promise<{ status: number; body: unknown }> {
  const doFetch = options.fetch ?? fetch;
  const url = new URL(path, base.endsWith('/') ? base : `${base}/`);
  const res = await doFetch(url, {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
  });
  if (res.status === 404) return { status: 404, body: null };
  if (!res.ok) throw new Error(`Horizon returned HTTP ${res.status} for ${url.pathname}`);
  return { status: res.status, body: await res.json() };
}

async function getRecords(
  base: string,
  path: string,
  options: SnapshotFetchOptions,
): Promise<Record<string, unknown>[]> {
  const records: Record<string, unknown>[] = [];
  let next: string | undefined = path;
  for (let page = 0; next !== undefined && page < (options.maxPages ?? 10); page++) {
    const { body } = await getJson(base, next, options);
    const pageRecords = (body as { _embedded?: { records?: unknown } } | null)?._embedded?.records;
    if (!Array.isArray(pageRecords) || pageRecords.length === 0) break;
    records.push(...(pageRecords as Record<string, unknown>[]));
    const href = (body as { _links?: { next?: { href?: string } } })._links?.next?.href;
    // Follow Horizon's own next link, but only as a path on the same host.
    next =
      href !== undefined
        ? `${new URL(href, base).pathname.replace(/^\//, '')}${new URL(href, base).search}`
        : undefined;
  }
  return records;
}

/**
 * Reads an account from Horizon, with its open offers and, when it sponsors entries, the
 * claimable balances it sponsors. Returns `null` when the account does not exist (HTTP 404).
 */
export async function fetchAccountSnapshot(
  id: string,
  options: SnapshotFetchOptions = {},
): Promise<AccountSnapshot | null> {
  if (!StrKey.isValidEd25519PublicKey(id)) throw new Error(`${id} is not a valid G... account id`);
  const base = options.horizonUrl ?? DEFAULT_HORIZON;
  if (!/^https?:\/\//.test(base)) throw new Error('--horizon must be an http(s) URL');
  const { status, body } = await getJson(base, `accounts/${id}`, options);
  if (status === 404) return null;
  const snapshot = parseAccountSnapshot(body, `Horizon account ${id}`);
  const offers = await getRecords(base, `accounts/${id}/offers?limit=200`, options);
  snapshot.offers = offers as unknown as HorizonOffer[];
  if ((snapshot.num_sponsoring ?? 0) > 0) {
    const balances = await getRecords(base, `claimable_balances?sponsor=${id}&limit=200`, options);
    snapshot.sponsored_claimable_balances = balances
      .map((b) => b.id)
      .filter((v): v is string => typeof v === 'string');
  }
  return snapshot;
}

// --------------------------------------------------------------------------------------
// Rendering
// --------------------------------------------------------------------------------------

/** Plain-text report: verdict, blockers with their result codes, then the ordered plan. */
export function renderMergeReport(report: MergeReport): string {
  const lines: string[] = [];
  lines.push(`AccountMerge simulation: ${report.source} -> ${report.destination}`);
  lines.push(
    report.mergeable
      ? 'Result: mergeable now. An AccountMergeOp would succeed.'
      : report.unfixable
        ? 'Result: NOT mergeable, and at least one blocker cannot be cleared by any operation.'
        : 'Result: NOT mergeable yet. Clear the blockers below, in order.',
  );
  lines.push('');
  if (report.blockers.length > 0) {
    lines.push('Blockers:');
    for (const b of report.blockers) {
      lines.push(`  - [${b.code}] ${b.message}${b.fixable ? '' : ' (cannot be fixed)'}`);
    }
    lines.push('');
  }
  if (report.warnings.length > 0) {
    lines.push('Warnings:');
    for (const w of report.warnings) lines.push(`  - ${w.message}`);
    lines.push('');
  }
  if (report.plan.length > 0) {
    lines.push('Plan:');
    for (const step of report.plan) {
      const who = step.signer !== undefined ? ` (signed by ${step.signer})` : '';
      lines.push(
        `  ${String(step.order).padStart(2)}. ${step.operation}: ${step.description}${who}`,
      );
    }
    lines.push('');
  }
  return `${lines.join('\n')}\n`;
}

// --------------------------------------------------------------------------------------
// Entry point
// --------------------------------------------------------------------------------------

export interface MergeRunOptions {
  source: string;
  destination: string;
  /** Use this snapshot instead of reading the source from Horizon. */
  sourceSnapshot?: AccountSnapshot;
  /** Use this snapshot instead of reading the destination; `null` means it does not exist. */
  destinationSnapshot?: AccountSnapshot | null;
  /** Ledger the merge would be applied in, for the sequence-number rule. */
  ledgerSequence?: number | bigint;
}

/**
 * Audits an `AccountMergeOp` before it is signed: reads the source and destination (from
 * Horizon or from snapshots), then reports every blocker with its Horizon result code and an
 * ordered plan that clears them.
 */
export class AccountMergeSimulator {
  constructor(private readonly fetchOptions: SnapshotFetchOptions = {}) {}

  /** The pure audit of two snapshots. */
  simulate(input: SimulationInput): MergeReport {
    return simulateAccountMerge(input);
  }

  /** Loads what is not supplied, then audits. */
  async run(options: MergeRunOptions): Promise<MergeReport> {
    for (const [label, id] of [
      ['source', options.source],
      ['destination', options.destination],
    ] as const) {
      if (!StrKey.isValidEd25519PublicKey(id)) {
        throw new Error(`The ${label} "${id}" is not a valid G... account id`);
      }
    }
    const source =
      options.sourceSnapshot ?? (await fetchAccountSnapshot(options.source, this.fetchOptions));
    if (source === null) throw new Error(`The source account ${options.source} does not exist`);
    if (accountId(source) !== options.source) {
      throw new Error(`The source snapshot is for ${accountId(source)}, not ${options.source}`);
    }
    let destination: AccountSnapshot | null;
    if (options.destination === options.source) {
      destination = source;
    } else if (options.destinationSnapshot !== undefined) {
      destination = options.destinationSnapshot;
      if (destination !== null && accountId(destination) !== options.destination) {
        throw new Error(
          `The destination snapshot is for ${accountId(destination)}, not ${options.destination}`,
        );
      }
    } else {
      destination = await fetchAccountSnapshot(options.destination, this.fetchOptions);
    }
    return this.simulate({
      source,
      destination,
      destinationId: options.destination,
      ...(options.ledgerSequence !== undefined ? { ledgerSequence: options.ledgerSequence } : {}),
    });
  }
}
