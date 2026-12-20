/**
 * Soroban fee-abstraction paymaster relay policy and safety-cap verifier.
 *
 * Paymasters wrap user-signed `SorobanAuthorizationEntry` sub-invocations in
 * relayer-funded transactions or fee-bump transactions. A permissive policy
 * (wildcard targets, no fee ceiling, no nonce checks) lets anyone drain the
 * relayer. This verifier audits the policy manifest and inspects relayed
 * transaction envelopes against it.
 */
import { Address, StrKey, xdr } from '@stellar/stellar-base';
import type { Diagnostic } from '../types.js';

export const PAYMASTER_OPEN_RELAY_RULE = 'soroban/paymaster-open-relay';
export const PAYMASTER_TARGET_NOT_ALLOWED_RULE = 'soroban/paymaster-target-not-allowed';
export const PAYMASTER_FUNCTION_NOT_ALLOWED_RULE = 'soroban/paymaster-function-not-allowed';
export const PAYMASTER_FEE_CAP_RULE = 'soroban/paymaster-fee-cap-exceeded';
export const PAYMASTER_AUTH_EXPIRED_RULE = 'soroban/paymaster-auth-expired';
export const PAYMASTER_NONCE_REPLAY_RULE = 'soroban/paymaster-nonce-replay';
export const PAYMASTER_RELAYER_SEPARATION_RULE = 'soroban/paymaster-relayer-separation';
export const PAYMASTER_FEE_RECIPIENT_RULE = 'soroban/paymaster-fee-recipient';

export interface PaymasterPolicy {
  allowedContracts: string[];
  allowedFunctions: string[];
  maxFeePerTx: string | number;
  maxDailyPerUser: string | number;
  /** Max ledgers ahead of currentLedger an auth entry may expire. */
  maxExpirationLedgerHorizon?: number;
  allowedFeeRecipients?: string[];
  /** Already-used nonces, hex-encoded. */
  usedNonces?: string[];
}

export interface PaymasterInvocation {
  contractId: string;
  functionName: string;
  nonce?: string;
  signatureExpirationLedger?: number;
  credentialAddress?: string;
}

export interface PaymasterEnvelopeInfo {
  kind: 'transaction' | 'fee-bump' | 'transaction-v0';
  sourceAccount: string;
  feeSource?: string;
  fee: bigint;
  innerFee?: bigint;
  invocations: PaymasterInvocation[];
}

export interface PaymasterAuditResult {
  diagnostics: Diagnostic[];
  rating: 'strict' | 'moderate' | 'open';
  maxDailyAbuseCost: bigint;
  invocations: PaymasterInvocation[];
  safe: boolean;
}

function toBigInt(value: string | number | bigint | undefined): bigint {
  if (value === undefined) return 0n;
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') return BigInt(Math.trunc(value));
  try {
    return BigInt(value);
  } catch {
    return 0n;
  }
}

function muxedAccountString(account: xdr.MuxedAccount): string {
  const kind = account.switch().name;
  if (kind === 'keyTypeEd25519') return StrKey.encodeEd25519PublicKey(account.ed25519());
  if (kind === 'keyTypeMuxedEd25519') {
    return StrKey.encodeEd25519PublicKey(account.med25519().ed25519());
  }
  return kind;
}

function isWildcard(values: readonly string[]): boolean {
  return values.includes('*') || values.includes('all');
}

interface AuthEntryInfo {
  invocation: PaymasterInvocation;
  sourceAccountCredential: boolean;
}

function invocationInLeaf(value: xdr.SorobanAuthorizedInvocation): {
  contractId: string;
  functionName: string;
} {
  const fn = value.function();
  const kind = fn.switch().name;
  if (kind === 'sorobanAuthorizedFunctionTypeContractFn') {
    const contractFn = fn.contractFn();
    const address = contractFn.contractAddress();
    return {
      contractId: Address.fromScAddress(address).toString(),
      functionName: contractFn.functionName().toString(),
    };
  }
  // Contract creation auth: derive a pseudo target from the host function name.
  if (kind === 'sorobanAuthorizedFunctionTypeCreateContractHostFn') {
    return { contractId: '(create-contract)', functionName: 'create_contract' };
  }
  return { contractId: '(create-contract-v2)', functionName: 'create_contract_v2' };
}

function collectAuthEntries(entry: xdr.SorobanAuthorizationEntry, out: AuthEntryInfo[]): void {
  const credentials = entry.credentials();
  const credKind = credentials.switch().name;
  let nonce: string | undefined;
  let expiration: number | undefined;
  let credentialAddress: string | undefined;
  if (credKind === 'sorobanCredentialsAddress') {
    const addrCreds = credentials.address();
    nonce = Buffer.from(addrCreds.nonce().toXDR()).toString('hex');
    expiration = addrCreds.signatureExpirationLedger();
    credentialAddress = Address.fromScAddress(addrCreds.address()).toString();
  }

  // Walk the invocation tree iteratively to avoid recursion on hostile input.
  const stack: xdr.SorobanAuthorizedInvocation[] = [entry.rootInvocation()];
  while (stack.length > 0) {
    const current = stack.pop() as xdr.SorobanAuthorizedInvocation;
    const { contractId, functionName } = invocationInLeaf(current);
    out.push({
      invocation: {
        contractId,
        functionName,
        ...(nonce !== undefined ? { nonce } : {}),
        ...(expiration !== undefined ? { signatureExpirationLedger: expiration } : {}),
        ...(credentialAddress !== undefined ? { credentialAddress } : {}),
      },
      sourceAccountCredential: credKind === 'sorobanCredentialsSourceAccount',
    });
    for (const child of current.subInvocations() ?? []) stack.push(child);
  }
}

function feeToBigInt(value: unknown): bigint {
  try {
    return BigInt(String(value));
  } catch {
    return 0n;
  }
}

function invocationsOf(operations: xdr.Operation[]): PaymasterInvocation[] {
  const authInfos: AuthEntryInfo[] = [];
  for (const operation of operations) {
    const body = operation.body();
    if (body.switch().name !== 'invokeHostFunction') continue;
    for (const entry of body.invokeHostFunctionOp().auth()) {
      collectAuthEntries(entry, authInfos);
    }
  }
  return authInfos.map((info) => info.invocation);
}

function decodeEnvelope(envelopeXdr: string): PaymasterEnvelopeInfo {
  const envelope = xdr.TransactionEnvelope.fromXDR(envelopeXdr, 'base64');
  const kind = envelope.switch().name;
  let sourceAccount: string;
  let fee: bigint;
  let feeSource: string | undefined;
  let innerFee: bigint | undefined;
  let envelopeKind: PaymasterEnvelopeInfo['kind'];
  let operations: xdr.Operation[];

  if (kind === 'envelopeTypeTxFeeBump') {
    const feeBump = envelope.feeBump().tx();
    fee = feeToBigInt(feeBump.fee());
    feeSource = muxedAccountString(feeBump.feeSource());
    const innerV1 = feeBump.innerTx().v1();
    const tx = innerV1.tx();
    sourceAccount = muxedAccountString(tx.sourceAccount());
    innerFee = feeToBigInt(tx.fee());
    operations = tx.operations();
    envelopeKind = 'fee-bump';
  } else if (kind === 'envelopeTypeTxV0') {
    const v0 = envelope.v0().tx();
    sourceAccount = StrKey.encodeEd25519PublicKey(v0.sourceAccountEd25519());
    fee = feeToBigInt(v0.fee());
    operations = v0.operations();
    envelopeKind = 'transaction-v0';
  } else {
    const tx = envelope.v1().tx();
    sourceAccount = muxedAccountString(tx.sourceAccount());
    fee = feeToBigInt(tx.fee());
    operations = tx.operations();
    envelopeKind = 'transaction';
  }

  return {
    kind: envelopeKind,
    sourceAccount,
    ...(feeSource !== undefined ? { feeSource } : {}),
    fee,
    ...(innerFee !== undefined ? { innerFee } : {}),
    invocations: invocationsOf(operations),
  };
}

export class PaymasterRelayVerifier {
  /** Audits a policy manifest on its own. */
  verifyPolicy(policy: PaymasterPolicy): Diagnostic[] {
    const diagnostics: Diagnostic[] = [];
    if (isWildcard(policy.allowedContracts) || isWildcard(policy.allowedFunctions)) {
      diagnostics.push({
        rule: PAYMASTER_OPEN_RELAY_RULE,
        severity: 'error',
        category: 'security',
        message:
          'Paymaster policy uses a wildcard contract or function target, creating an open relay',
        suggestion: 'Enumerate explicit target contract IDs and function names.',
      });
    }
    if (toBigInt(policy.maxFeePerTx) <= 0n) {
      diagnostics.push({
        rule: PAYMASTER_OPEN_RELAY_RULE,
        severity: 'error',
        category: 'security',
        message: 'Paymaster policy has no positive per-transaction fee cap',
        suggestion: 'Set maxFeePerTx to a bounded stroop ceiling.',
      });
    }
    if (toBigInt(policy.maxDailyPerUser) <= 0n) {
      diagnostics.push({
        rule: PAYMASTER_OPEN_RELAY_RULE,
        severity: 'error',
        category: 'security',
        message: 'Paymaster policy has no positive per-user daily sponsorship cap',
        suggestion: 'Set maxDailyPerUser to bound abuse cost per account.',
      });
    }
    return diagnostics;
  }

  /** Audits a policy and, when given, the relayed transaction envelope. */
  audit(policy: PaymasterPolicy, envelopeXdr?: string, currentLedger = 0): PaymasterAuditResult {
    const diagnostics = this.verifyPolicy(policy);
    let invocations: PaymasterInvocation[] = [];

    if (envelopeXdr !== undefined) {
      let info: PaymasterEnvelopeInfo;
      try {
        info = decodeEnvelope(envelopeXdr);
      } catch (error) {
        throw new Error(
          `Could not decode transaction envelope: ${error instanceof Error ? error.message : String(error)}`,
          { cause: error },
        );
      }
      invocations = info.invocations;

      const fee = info.fee > (info.innerFee ?? 0n) ? info.fee : (info.innerFee ?? info.fee);
      if (fee > toBigInt(policy.maxFeePerTx)) {
        diagnostics.push({
          rule: PAYMASTER_FEE_CAP_RULE,
          severity: 'error',
          category: 'security',
          message: `Relayed transaction fee ${fee} exceeds the policy cap ${policy.maxFeePerTx}`,
          suggestion: 'Reject the relay or lower the transaction fee below maxFeePerTx.',
        });
      }

      const relayer = info.feeSource ?? info.sourceAccount;
      const allowedRecipients = policy.allowedFeeRecipients ?? [];
      if (allowedRecipients.length > 0 && !allowedRecipients.includes(relayer)) {
        diagnostics.push({
          rule: PAYMASTER_FEE_RECIPIENT_RULE,
          severity: 'error',
          category: 'security',
          message: `Relayer fee source ${relayer} is not in the allowed fee-recipient list`,
          suggestion:
            'Pin the relayer fee source to a known account to stop fee-recipient swapping.',
        });
      }

      const seenNonces = new Set<string>(policy.usedNonces ?? []);
      for (const invocation of invocations) {
        const contractAllowed = policy.allowedContracts.includes(invocation.contractId);
        if (!contractAllowed && !isWildcard(policy.allowedContracts)) {
          diagnostics.push({
            rule: PAYMASTER_TARGET_NOT_ALLOWED_RULE,
            severity: 'error',
            category: 'network',
            message: `Relayed auth targets contract ${invocation.contractId}, which is not in the whitelist`,
            suggestion: 'Add the contract to allowedContracts only after review.',
          });
        }
        const fnAllowed =
          policy.allowedFunctions.includes(invocation.functionName) ||
          policy.allowedFunctions.includes(`${invocation.contractId}.${invocation.functionName}`);
        if (!fnAllowed && !isWildcard(policy.allowedFunctions)) {
          diagnostics.push({
            rule: PAYMASTER_FUNCTION_NOT_ALLOWED_RULE,
            severity: 'error',
            category: 'network',
            message: `Relayed auth calls function ${invocation.functionName}, which is not whitelisted`,
            suggestion: 'Whitelist only the exact functions the paymaster sponsors.',
          });
        }

        if (invocation.signatureExpirationLedger !== undefined) {
          const horizon = policy.maxExpirationLedgerHorizon;
          if (
            invocation.signatureExpirationLedger <= currentLedger ||
            (horizon !== undefined &&
              invocation.signatureExpirationLedger > currentLedger + horizon)
          ) {
            diagnostics.push({
              rule: PAYMASTER_AUTH_EXPIRED_RULE,
              severity: 'error',
              category: 'network',
              message: `Relayed auth signature expiration ledger ${invocation.signatureExpirationLedger} is outside the allowed window around ledger ${currentLedger}`,
              suggestion:
                'Reject expired auth entries and cap signatureExpirationLedger at the policy horizon.',
            });
          }
        }

        if (invocation.nonce !== undefined) {
          if (seenNonces.has(invocation.nonce)) {
            diagnostics.push({
              rule: PAYMASTER_NONCE_REPLAY_RULE,
              severity: 'error',
              category: 'security',
              message: `Relayed auth nonce ${invocation.nonce.slice(0, 12)}... is reused or already spent`,
              suggestion: 'Require a unique per-user nonce and reject replays.',
            });
          }
          seenNonces.add(invocation.nonce);
        }

        if (
          invocation.credentialAddress !== undefined &&
          invocation.credentialAddress === relayer
        ) {
          diagnostics.push({
            rule: PAYMASTER_RELAYER_SEPARATION_RULE,
            severity: 'warning',
            category: 'security',
            message: 'Relayed auth credential address matches the relayer account',
            suggestion: 'Keep the user auth credential separate from the relayer source account.',
          });
        }
      }
    }

    const openRelay = diagnostics.some(
      (diagnostic) => diagnostic.rule === PAYMASTER_OPEN_RELAY_RULE,
    );
    const rating: PaymasterAuditResult['rating'] = openRelay
      ? 'open'
      : diagnostics.length === 0
        ? 'strict'
        : 'moderate';
    const maxDailyAbuseCost = toBigInt(policy.maxFeePerTx) * 1n + toBigInt(policy.maxDailyPerUser);

    return {
      diagnostics,
      rating,
      maxDailyAbuseCost,
      invocations,
      safe: diagnostics.length === 0,
    };
  }
}

export function auditPaymaster(
  policy: PaymasterPolicy,
  envelopeXdr?: string,
  currentLedger = 0,
): PaymasterAuditResult {
  return new PaymasterRelayVerifier().audit(policy, envelopeXdr, currentLedger);
}
