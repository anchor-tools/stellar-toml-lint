import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign,
  verify,
} from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { errorMessage, record, text } from './common.js';

export const MAX_LIABILITY_SUM = (1n << 128n) - 1n;
const SCHEME = 'maxwell-merkle-sum-v1';
const MAX_LEAVES = 1_000_000;

export interface LiabilityLeaf {
  accountHash: string;
  assetCode: string;
  balanceStroops: string;
  salt?: string;
}
export interface MerkleSumNode {
  hash: string;
  sum: string;
}
export interface SignedLiabilityRoot extends MerkleSumNode {
  scheme: typeof SCHEME;
  assetCode: string;
  leafCount: number;
  publicKey: string;
  signature: string;
}
export interface LiabilityReceipt {
  leaf: Required<LiabilityLeaf>;
  leafIndex: number;
  path: (MerkleSumNode & { side: 'left' | 'right' })[];
  root: SignedLiabilityRoot;
}
export type LiabilityReserveTotal =
  | { source: 'bank' | 'horizon'; assetCode: string; totalStroops: string; amount?: never }
  | { source: 'horizon'; assetCode: string; amount: string; totalStroops?: never };
export interface LiabilityVerificationOptions {
  /** Out-of-band auditor key; never trust the key carried by the receipt itself. */
  trustedPublicKey: string | KeyObject;
  /** Totals must come from separately authenticated bank/Horizon evidence. */
  reserves: readonly LiabilityReserveTotal[];
}
export interface LiabilityVerification {
  ok: boolean;
  errors: string[];
  liabilitySum?: string;
  assetCode?: string;
}

function amount(value: unknown): bigint {
  if (typeof value !== 'string' || !/^(0|[1-9]\d{0,38})$/.test(value))
    throw new Error('Expected canonical non-negative decimal uint128 stroops');
  const number = BigInt(value);
  if (number > MAX_LIABILITY_SUM) throw new Error('Liability sum exceeds uint128');
  return number;
}
/** Convert a Horizon asset's decimal issued amount without IEEE-754 rounding. */
export function horizonSupplyStroops(value: unknown): string {
  if (typeof value !== 'string' || !/^(0|[1-9]\d*)(?:\.\d{1,7})?$/.test(value))
    throw new Error('Expected a non-negative Horizon amount with at most 7 decimal places');
  const [whole, fraction = ''] = value.split('.');
  return amount(
    (BigInt(whole!) * 10_000_000n + BigInt(fraction.padEnd(7, '0'))).toString(),
  ).toString();
}
function bytes32(value: unknown): Buffer {
  const hex = text(value);
  if (!/^[a-f0-9]{64}$/.test(hex)) throw new Error('Expected canonical lowercase 32-byte hex');
  return Buffer.from(hex, 'hex');
}
function uint128(value: bigint): Buffer {
  // Check before encoding: never let truncation turn an overflow into a small sum.
  amount(value.toString());
  return Buffer.from(value.toString(16).padStart(32, '0'), 'hex');
}
function asset(value: unknown): string {
  const code = text(value);
  if (!/^[A-Za-z0-9]{1,12}$/.test(code)) throw new Error('Expected a 1–12 character asset code');
  return code;
}
function digest(...parts: Buffer[]): string {
  const hash = createHash('sha256');
  for (const part of parts) hash.update(part);
  return hash.digest('hex');
}
function leafNode(leaf: Required<LiabilityLeaf>): MerkleSumNode {
  const code = Buffer.from(asset(leaf.assetCode), 'utf8');
  const sum = amount(leaf.balanceStroops);
  return {
    hash: digest(
      Buffer.from([0]),
      bytes32(leaf.accountHash),
      Buffer.from([code.length]),
      code,
      uint128(sum),
      bytes32(leaf.salt),
    ),
    sum: sum.toString(),
  };
}
function parent(left: MerkleSumNode, right: MerkleSumNode): MerkleSumNode {
  const leftSum = amount(left.sum),
    rightSum = amount(right.sum);
  const sum = leftSum + rightSum;
  amount(sum.toString());
  return {
    hash: digest(
      Buffer.from([1]),
      bytes32(left.hash),
      uint128(leftSum),
      bytes32(right.hash),
      uint128(rightSum),
    ),
    sum: sum.toString(),
  };
}
function commitment(root: Omit<SignedLiabilityRoot, 'publicKey' | 'signature'>): Buffer {
  // Fixed ordered tuple, not input object serialization: no key-order ambiguities.
  return Buffer.from(
    JSON.stringify([root.scheme, root.assetCode, root.leafCount, root.hash, root.sum]),
    'utf8',
  );
}
function publicKey(value: string | KeyObject): KeyObject {
  const key = typeof value === 'string' ? createPublicKey(value) : value;
  if (key.type !== 'public' || key.asymmetricKeyType !== 'ed25519')
    throw new Error('Expected an Ed25519 public key');
  return key;
}

/** Domain-separated, unsigned-128-bit Maxwell Merkle-sum trees, one asset per root. */
export class MerkleSumLiabilityEngine {
  build(
    input: unknown,
    signingKey: string | KeyObject,
  ): { root: SignedLiabilityRoot; receipts: LiabilityReceipt[] } {
    if (!Array.isArray(input) || input.length === 0 || input.length > MAX_LEAVES)
      throw new Error('Provide 1–1000000 liability leaves');
    const key = typeof signingKey === 'string' ? createPrivateKey(signingKey) : signingKey;
    if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
      throw new Error('Expected an Ed25519 private signing key');
    const seen = new Set<string>();
    const leaves = input.map((raw): Required<LiabilityLeaf> => {
      const item = record(raw);
      const leaf = {
        accountHash: text(item.accountHash),
        assetCode: asset(item.assetCode),
        balanceStroops: text(item.balanceStroops),
        salt: item.salt === undefined ? randomBytes(32).toString('hex') : text(item.salt),
      };
      bytes32(leaf.accountHash);
      if (seen.has(leaf.accountHash)) throw new Error('Duplicate account hash');
      seen.add(leaf.accountHash);
      return leaf;
    });
    const assetCode = leaves[0]!.assetCode;
    if (leaves.some((leaf) => leaf.assetCode !== assetCode))
      throw new Error('A liability root must contain exactly one asset');
    const levels: MerkleSumNode[][] = [leaves.map(leafNode)];
    while (levels[levels.length - 1]!.length > 1) {
      const previous = levels[levels.length - 1]!;
      const next: MerkleSumNode[] = [];
      for (let i = 0; i < previous.length; i += 2) {
        // Promote an odd unpaired node without counting its balance twice.
        next.push(i + 1 < previous.length ? parent(previous[i]!, previous[i + 1]!) : previous[i]!);
      }
      levels.push(next);
    }
    const unsigned: Omit<SignedLiabilityRoot, 'publicKey' | 'signature'> = {
      scheme: SCHEME,
      assetCode,
      leafCount: leaves.length,
      ...levels[levels.length - 1]![0]!,
    };
    const root: SignedLiabilityRoot = {
      ...unsigned,
      publicKey: createPublicKey(key).export({ type: 'spki', format: 'pem' }).toString(),
      signature: sign(null, commitment(unsigned), key).toString('base64'),
    };
    const receipts = leaves.map((leaf, leafIndex): LiabilityReceipt => {
      const path: LiabilityReceipt['path'] = [];
      let index = leafIndex;
      for (const level of levels.slice(0, -1)) {
        const sibling = index % 2 === 0 ? index + 1 : index - 1;
        if (sibling < level.length)
          path.push({ ...level[sibling]!, side: index % 2 === 0 ? 'right' : 'left' });
        index = Math.floor(index / 2);
      }
      return { leaf, leafIndex, path, root: { ...root } };
    });
    return { root, receipts };
  }

  verify(input: unknown, options: LiabilityVerificationOptions): LiabilityVerification {
    try {
      const receipt = record(input),
        rawLeaf = record(receipt.leaf),
        rawRoot = record(receipt.root);
      const leaf: Required<LiabilityLeaf> = {
        accountHash: text(rawLeaf.accountHash),
        assetCode: asset(rawLeaf.assetCode),
        balanceStroops: text(rawLeaf.balanceStroops),
        salt: text(rawLeaf.salt),
      };
      if (rawRoot.scheme !== SCHEME) throw new Error('Unsupported Merkle-sum scheme');
      const count = rawRoot.leafCount,
        index = receipt.leafIndex;
      if (
        typeof count !== 'number' ||
        !Number.isSafeInteger(count) ||
        count < 1 ||
        count > MAX_LEAVES ||
        typeof index !== 'number' ||
        !Number.isSafeInteger(index) ||
        index < 0 ||
        index >= count
      )
        throw new Error('Invalid leaf count or index');
      const root: SignedLiabilityRoot = {
        scheme: SCHEME,
        assetCode: asset(rawRoot.assetCode),
        leafCount: count,
        hash: text(rawRoot.hash),
        sum: text(rawRoot.sum),
        publicKey: text(rawRoot.publicKey),
        signature: text(rawRoot.signature),
      };
      bytes32(root.hash);
      amount(root.sum);
      if (leaf.assetCode !== root.assetCode)
        throw new Error('Leaf asset does not match root asset');
      const trusted = publicKey(options.trustedPublicKey);
      if (
        !trusted
          .export({ type: 'spki', format: 'der' })
          .equals(publicKey(root.publicKey).export({ type: 'spki', format: 'der' }))
      )
        throw new Error('Root signer is not trusted');
      if (!/^[A-Za-z0-9+/]{86}==$/.test(root.signature))
        throw new Error('Invalid Ed25519 root signature encoding');
      if (Buffer.from(root.signature, 'base64').toString('base64') !== root.signature)
        throw new Error('Non-canonical Ed25519 root signature encoding');
      if (!verify(null, commitment(root), trusted, Buffer.from(root.signature, 'base64')))
        throw new Error('Invalid signed root commitment');
      if (!Array.isArray(receipt.path) || receipt.path.length > 20)
        throw new Error('Invalid sibling path');
      let node = leafNode(leaf),
        width = count,
        position = index,
        step = 0;
      while (width > 1) {
        const siblingExists = position % 2 === 1 || position + 1 < width;
        if (siblingExists) {
          const sibling = record(receipt.path[step++]);
          const side = position % 2 === 0 ? 'right' : 'left';
          if (sibling.side !== side) throw new Error('Invalid sibling side');
          const entry = { hash: text(sibling.hash), sum: text(sibling.sum) };
          node = side === 'right' ? parent(node, entry) : parent(entry, node);
        }
        position = Math.floor(position / 2);
        width = Math.ceil(width / 2);
      }
      if (step !== receipt.path.length || node.hash !== root.hash || node.sum !== root.sum)
        throw new Error('Receipt does not reconstruct the committed root hash and sum');
      if (!Array.isArray(options.reserves) || options.reserves.length === 0)
        throw new Error('Provide independently authenticated reserve totals');
      for (const reserve of options.reserves) {
        if (
          (reserve.source !== 'bank' && reserve.source !== 'horizon') ||
          reserve.assetCode !== root.assetCode
        )
          throw new Error('Reserve source or asset does not match the root');
        if (
          reserve.amount !== undefined &&
          (reserve.source !== 'horizon' || reserve.totalStroops !== undefined)
        )
          throw new Error(
            'Only Horizon evidence may supply a decimal amount, without totalStroops',
          );
        const total =
          reserve.amount === undefined
            ? amount(reserve.totalStroops)
            : amount(horizonSupplyStroops(reserve.amount));
        if (total < amount(root.sum)) throw new Error('Liabilities exceed audited reserves');
      }
      return { ok: true, errors: [], liabilitySum: root.sum, assetCode: root.assetCode };
    } catch (error) {
      return { ok: false, errors: [errorMessage(error)] };
    }
  }
}
