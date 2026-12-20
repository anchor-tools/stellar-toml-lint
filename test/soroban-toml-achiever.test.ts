import { describe, expect, it } from 'vitest';
import { Account, Address, Keypair, TransactionBuilder, xdr } from '@stellar/stellar-base';
import {
  MIN_MAINNET_DELAY_SECONDS,
  TIMELOCK_DELAY_TOO_SHORT_RULE,
  TIMELOCK_DELAY_UNCAPPED_RULE,
  TIMELOCK_GRACE_INVALID_RULE,
  TIMELOCK_PROPOSAL_HASH_MISMATCH_RULE,
  TIMELOCK_ROLE_OVERLAP_RULE,
  TIMELOCK_SINGLE_EOA_BACKDOOR_RULE,
  TimelockGovernanceVerifier,
  auditTimelock,
  computeProposalHash,
} from '../src/soroban/timelockVerifier.js';
import {
  VAULT_ROUNDING_DIRECTION_RULE,
  VAULT_SHARE_INFLATION_RULE,
  VAULT_VIRTUAL_OFFSET_RULE,
  VaultInflationAuditor,
  auditVaultInflation,
} from '../src/soroban/vaultInflationAuditor.js';
import {
  PAYMASTER_AUTH_EXPIRED_RULE,
  PAYMASTER_FEE_CAP_RULE,
  PAYMASTER_FUNCTION_NOT_ALLOWED_RULE,
  PAYMASTER_OPEN_RELAY_RULE,
  PAYMASTER_RELAYER_SEPARATION_RULE,
  PAYMASTER_TARGET_NOT_ALLOWED_RULE,
  PaymasterRelayVerifier,
  auditPaymaster,
  type PaymasterPolicy,
} from '../src/soroban/paymasterVerifier.js';

const PUBLIC = 'Public Global Stellar Network ; September 2015';
const CONTRACT = 'CACTZSQPCQSSZ5YG3PI3N7WO6JEERKEUHTPILKB4MBANF2K4D2UHKDDU';
const OTHER_CONTRACT = 'CABQ4GJEF45EKUC3MZYXZB4STWULHPWJ2TP6V5IABMLCCLBXIJGVQKFK';
const USER = 'GCM5YCQPFIW4ICBPPSKACX56ZTGG6KZ7A53JGUWWAFRZW462YFIK4BZS';
const RELAYER = Keypair.fromSecret('SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN');

// ---------------------------------------------------------------------------
// Timelock verifier
// ---------------------------------------------------------------------------

describe('timelock governance verifier', () => {
  const baseProposal = {
    targetContract: CONTRACT,
    fnName: 'set_fee',
    argsXdr: Buffer.from('args').toString('base64'),
    salt: 'abcd',
    eta: 1_700_000_000,
  };

  it('computes a deterministic proposal hash bound to every parameter', () => {
    const h1 = computeProposalHash(baseProposal);
    const h2 = computeProposalHash({ ...baseProposal });
    expect(h1).toBe(h2);
    expect(h1).toMatch(/^[0-9a-f]{64}$/);
    expect(computeProposalHash({ ...baseProposal, eta: 1_700_000_001 })).not.toBe(h1);
    expect(computeProposalHash({ ...baseProposal, fnName: 'withdraw' })).not.toBe(h1);
    expect(computeProposalHash({ ...baseProposal, salt: 'abcd01' })).not.toBe(h1);
  });

  it('accepts a compliant 48h timelock with separate roles', () => {
    const config = {
      network: PUBLIC,
      minDelaySeconds: MIN_MAINNET_DELAY_SECONDS,
      maxDelaySeconds: 7 * 24 * 60 * 60,
      gracePeriodSeconds: 7 * 24 * 60 * 60,
      roles: {
        proposer: [USER],
        executor: [OTHER_CONTRACT],
        canceller: ['GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H'],
      },
    };
    const result = auditTimelock(config, { now: 1000 });
    expect(result.compliant).toBe(true);
    expect(result.diagnostics).toEqual([]);
  });

  it('flags zero-delay, uncapped delay, and invalid grace period', () => {
    const result = auditTimelock({
      network: PUBLIC,
      minDelaySeconds: 0,
      maxDelaySeconds: 999 * 24 * 60 * 60,
      gracePeriodSeconds: 0,
    });
    const rules = result.diagnostics.map((d) => d.rule);
    expect(rules).toContain(TIMELOCK_DELAY_TOO_SHORT_RULE);
    expect(rules).toContain(TIMELOCK_DELAY_UNCAPPED_RULE);
    expect(rules).toContain(TIMELOCK_GRACE_INVALID_RULE);
  });

  it('allows short delays on testnet', () => {
    expect(
      auditTimelock({ network: 'testnet', minDelaySeconds: 60, gracePeriodSeconds: 60 }).compliant,
    ).toBe(true);
  });

  it('detects role overlap and single-EOA backdoor', () => {
    const result = auditTimelock({
      network: PUBLIC,
      minDelaySeconds: 48 * 3600,
      gracePeriodSeconds: 48 * 3600,
      roles: {
        proposer: [USER],
        executor: [USER],
        emergencyAdmin: [USER],
        bypassRoles: [USER],
        multisigQuorum: 1,
      },
    });
    const rules = result.diagnostics.map((d) => d.rule);
    expect(rules).toContain(TIMELOCK_ROLE_OVERLAP_RULE);
    expect(rules).toContain(TIMELOCK_SINGLE_EOA_BACKDOOR_RULE);
  });

  it('allows a dual role when backed by a multisig quorum', () => {
    const result = auditTimelock({
      network: PUBLIC,
      minDelaySeconds: 48 * 3600,
      gracePeriodSeconds: 48 * 3600,
      roles: {
        proposer: [USER],
        bypassRoles: [USER],
        multisigQuorum: 3,
      },
    });
    expect(result.diagnostics.map((d) => d.rule)).not.toContain(TIMELOCK_SINGLE_EOA_BACKDOOR_RULE);
  });

  it('flags tampered proposal hashes and reports pending timelines', () => {
    const hash = computeProposalHash(baseProposal);
    const now = 1_700_000_000;
    const result = new TimelockGovernanceVerifier({ now }).audit({
      network: PUBLIC,
      minDelaySeconds: 48 * 3600,
      gracePeriodSeconds: 48 * 3600,
      proposals: [
        { ...baseProposal, expectedHash: 'deadbeef', queuedAt: now },
        { ...baseProposal, id: 'p2', expectedHash: hash, queuedAt: now - 200_000 },
      ],
    });
    expect(result.diagnostics.map((d) => d.rule)).toContain(TIMELOCK_PROPOSAL_HASH_MISMATCH_RULE);
    expect(result.timelines[0]?.status).toBe('pending');
    expect(result.timelines[0]?.secondsUntilExecutable).toBe(48 * 3600);
    expect(result.timelines[1]?.status).toBe('executable');
  });

  it('marks expired, executed, and cancelled proposals', () => {
    const now = 2_000_000;
    const result = new TimelockGovernanceVerifier({ now }).audit({
      network: PUBLIC,
      minDelaySeconds: 3600,
      gracePeriodSeconds: 100,
      proposals: [
        { ...baseProposal, queuedAt: now - 10_000 },
        { ...baseProposal, id: 'done', executed: true, queuedAt: now },
        { ...baseProposal, id: 'cancel', cancelled: true, queuedAt: now },
      ],
    });
    expect(result.timelines[0]?.status).toBe('expired');
    expect(result.timelines[1]?.status).toBe('executed');
    expect(result.timelines[2]?.status).toBe('cancelled');
  });
});

// ---------------------------------------------------------------------------
// Vault inflation auditor
// ---------------------------------------------------------------------------

describe('vault inflation auditor', () => {
  it('flags a naive empty vault as vulnerable to share inflation', () => {
    const auditor = new VaultInflationAuditor();
    const result = auditor.audit({ decimals: 7, victimDeposit: 10_000_000n });
    expect(result.classification).toBe('vulnerable-share-inflation');
    expect(result.simulation.vulnerable).toBe(true);
    expect(result.simulation.victimShares).toBe(0n);
    expect(result.simulation.lossRatioBps).toBe(10000n);
    expect(result.diagnostics.map((d) => d.rule)).toContain(VAULT_SHARE_INFLATION_RULE);
    expect(result.diagnostics.map((d) => d.rule)).toContain(VAULT_VIRTUAL_OFFSET_RULE);
    expect(result.remediation.length).toBeGreaterThan(0);
    expect(result.safe).toBe(false);
  });

  it('treats a decimal offset >= 3 as virtual-offset protected', () => {
    const result = auditVaultInflation({
      decimals: 7,
      decimalOffset: 3,
      victimDeposit: 10_000_000n,
    });
    expect(result.classification).toBe('protected-virtual-offset');
    expect(result.simulation.vulnerable).toBe(false);
    expect(result.safe).toBe(true);
  });

  it('treats internal accounting as immune to direct donations', () => {
    const result = auditVaultInflation({
      decimals: 18,
      usesInternalAccounting: true,
      victimDeposit: 10n ** 18n,
    });
    expect(result.classification).toBe('protected-internal-accounting');
    expect(result.simulation.victimShares).toBeGreaterThan(0n);
    expect(result.simulation.attackerProfit).toBe(0n);
    expect(result.safe).toBe(true);
  });

  it('treats burned dead shares as protected', () => {
    const result = auditVaultInflation({ decimals: 7, deadSharesBurned: 1000n });
    expect(result.classification).toBe('protected-dead-shares');
  });

  it('flags unsafe rounding directions', () => {
    const result = auditVaultInflation({
      decimals: 7,
      decimalOffset: 3,
      depositRounding: 'ceil',
      redeemRounding: 'ceil',
      mintRounding: 'floor',
      withdrawRounding: 'floor',
    });
    expect(result.diagnostics.map((d) => d.rule)).toContain(VAULT_ROUNDING_DIRECTION_RULE);
    expect(result.safe).toBe(false);
  });

  it('rejects invalid decimals and non-positive victim deposits', () => {
    expect(() => new VaultInflationAuditor().simulate({ decimals: -1 })).toThrow();
    expect(() =>
      new VaultInflationAuditor().simulate({ decimals: 7, victimDeposit: 0n }),
    ).toThrow();
  });
});

// ---------------------------------------------------------------------------
// Paymaster verifier
// ---------------------------------------------------------------------------

function contractAddressScVal(contract: string): xdr.ScAddress {
  return new Address(contract).toScAddress();
}

function authEntry(options: {
  contract: string;
  fn: string;
  nonce: string;
  expiration: number;
  address: string;
}): xdr.SorobanAuthorizationEntry {
  const args = new xdr.InvokeContractArgs({
    contractAddress: contractAddressScVal(options.contract),
    functionName: options.fn,
    args: [],
  });
  const root = new xdr.SorobanAuthorizedInvocation({
    function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(args),
    subInvocations: [],
  });
  const creds = xdr.SorobanCredentials.sorobanCredentialsAddress(
    new xdr.SorobanAddressCredentials({
      address: contractAddressScVal(options.address),
      nonce: xdr.Int64.fromString(options.nonce),
      signatureExpirationLedger: options.expiration,
      signature: xdr.ScVal.scvVoid(),
    }),
  );
  return new xdr.SorobanAuthorizationEntry({ credentials: creds, rootInvocation: root });
}

function buildEnvelope(options: {
  entries: xdr.SorobanAuthorizationEntry[];
  fee?: string;
  feeBump?: { fee: string };
}): string {
  const source = new Account(RELAYER.publicKey(), '1');
  const builder = new TransactionBuilder(source, {
    fee: options.fee ?? '100',
    networkPassphrase: PUBLIC,
  });
  const hostFunction = xdr.HostFunction.hostFunctionTypeInvokeContract(
    new xdr.InvokeContractArgs({
      contractAddress: contractAddressScVal(CONTRACT),
      functionName: 'deposit',
      args: [],
    }),
  );
  builder.addOperation(
    new xdr.Operation({
      sourceAccount: null,
      body: xdr.OperationBody.invokeHostFunction(
        new xdr.InvokeHostFunctionOp({
          hostFunction,
          auth: options.entries,
        }),
      ),
    }),
  );
  builder.setTimeout(30);
  const tx = builder.build();
  if (options.feeBump !== undefined) {
    const feeBump = TransactionBuilder.buildFeeBumpTransaction(
      RELAYER,
      options.feeBump.fee,
      tx,
      PUBLIC,
    );
    return feeBump.toEnvelope().toXDR('base64');
  }
  return tx.toEnvelope().toXDR('base64');
}

const strictPolicy: PaymasterPolicy = {
  allowedContracts: [CONTRACT],
  allowedFunctions: ['deposit'],
  maxFeePerTx: '1000',
  maxDailyPerUser: '5000',
  maxExpirationLedgerHorizon: 100,
  allowedFeeRecipients: [RELAYER.publicKey()],
};

describe('paymaster relay verifier', () => {
  it('flags wildcard targets and missing caps as an open relay', () => {
    const result = auditPaymaster({
      allowedContracts: ['*'],
      allowedFunctions: ['*'],
      maxFeePerTx: 0,
      maxDailyPerUser: 0,
    });
    expect(result.rating).toBe('open');
    expect(result.diagnostics.map((d) => d.rule)).toContain(PAYMASTER_OPEN_RELAY_RULE);
  });

  it('accepts a strict policy and a matching envelope', () => {
    const envelope = buildEnvelope({
      entries: [
        authEntry({
          contract: CONTRACT,
          fn: 'deposit',
          nonce: '1',
          expiration: 150,
          address: USER,
        }),
      ],
    });
    const result = new PaymasterRelayVerifier().audit(strictPolicy, envelope, 100);
    expect(result.safe).toBe(true);
    expect(result.rating).toBe('strict');
    expect(result.invocations[0]?.contractId).toBe(CONTRACT);
    expect(result.invocations[0]?.functionName).toBe('deposit');
    expect(result.maxDailyAbuseCost).toBe(6000n);
  });

  it('rejects non-whitelisted target and function', () => {
    const envelope = buildEnvelope({
      entries: [
        authEntry({
          contract: OTHER_CONTRACT,
          fn: 'withdraw',
          nonce: '1',
          expiration: 150,
          address: USER,
        }),
      ],
    });
    const result = auditPaymaster(strictPolicy, envelope, 100);
    const rules = result.diagnostics.map((d) => d.rule);
    expect(rules).toContain(PAYMASTER_TARGET_NOT_ALLOWED_RULE);
    expect(rules).toContain(PAYMASTER_FUNCTION_NOT_ALLOWED_RULE);
    expect(result.rating).toBe('moderate');
  });

  it('rejects expired auth entries and fee-cap violations', () => {
    const envelope = buildEnvelope({
      entries: [
        authEntry({ contract: CONTRACT, fn: 'deposit', nonce: '1', expiration: 50, address: USER }),
      ],
      fee: '5000',
    });
    const rules = auditPaymaster(strictPolicy, envelope, 100).diagnostics.map((d) => d.rule);
    expect(rules).toContain(PAYMASTER_AUTH_EXPIRED_RULE);
    expect(rules).toContain(PAYMASTER_FEE_CAP_RULE);
  });

  it('handles fee-bump paymaster envelopes and relayer separation', () => {
    const envelope = buildEnvelope({
      entries: [
        authEntry({
          contract: CONTRACT,
          fn: 'deposit',
          nonce: '7',
          expiration: 150,
          address: RELAYER.publicKey(),
        }),
      ],
      feeBump: { fee: '50000' },
    });
    const rules = auditPaymaster(strictPolicy, envelope, 100).diagnostics.map((d) => d.rule);
    expect(rules).toContain(PAYMASTER_FEE_CAP_RULE);
    expect(rules).toContain(PAYMASTER_RELAYER_SEPARATION_RULE);
  });

  it('detects replayed nonces against the policy usedNonces list', () => {
    const envelope = buildEnvelope({
      entries: [
        authEntry({
          contract: CONTRACT,
          fn: 'deposit',
          nonce: '1',
          expiration: 150,
          address: USER,
        }),
      ],
    });
    const nonceHex = Buffer.from(xdr.Int64.fromString('1').toXDR()).toString('hex');
    const result = auditPaymaster({ ...strictPolicy, usedNonces: [nonceHex] }, envelope, 100);
    expect(result.safe).toBe(false);
  });
});
