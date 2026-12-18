/**
 * Deterministic Soroban contract address pre-computation verifier.
 *
 * A contract ID (`C...`) is derived from a hash preimage that binds the network
 * passphrase, the deployer, and a salt (or, for classic assets, the asset
 * itself). Listing an address in `stellar.toml` that was derived for another
 * network — or from a different salt — makes wallets fail on launch day.
 *
 * This module derives the exact contract ID with `@stellar/stellar-base` XDR
 * serialization, cross-checks it against `[[CURRENCIES]]` and `[CONTRACTS]`
 * declarations, flags weak salts, and validates `CreateContractArgsV2`
 * constructor argument XDR.
 */
import { Address, Asset, StrKey, xdr } from '@stellar/stellar-base';
import { createHash } from 'node:crypto';
import type { Diagnostic, Rule, RuleOverrides } from '../types.js';

export const CONTRACT_ADDRESS_MISMATCH_RULE = 'soroban/contract-address-mismatch';
export const CONTRACT_ADDRESS_NETWORK_RULE = 'soroban/contract-address-network-mismatch';
export const CONTRACT_SALT_WEAK_RULE = 'soroban/contract-salt-weak';
export const CONTRACT_ADDRESS_CONSTRUCTOR_ARGS_RULE = 'soroban/contract-constructor-args-invalid';

/** Well-known Stellar network passphrases. */
export const NETWORK_PASSPHRASES: Record<string, string> = {
  public: 'Public Global Stellar Network ; September 2015',
  mainnet: 'Public Global Stellar Network ; September 2015',
  testnet: 'Test SDF Network ; September 2015',
  futurenet: 'Test SDF Future Network ; October 2022',
};

const NETWORK_NAMES: [string, string][] = [
  ['public', 'Public Global Stellar Network ; September 2015'],
  ['testnet', 'Test SDF Network ; September 2015'],
  ['futurenet', 'Test SDF Future Network ; October 2022'],
];

/** Resolves a short network name (`public`, `testnet`, ...) to its passphrase. */
export function resolveNetworkPassphrase(network: string): string {
  return NETWORK_PASSPHRASES[network.toLowerCase()] ?? network;
}

function networkId(passphrase: string): Buffer {
  return createHash('sha256').update(passphrase, 'utf8').digest();
}

function contractIdFromPreimage(preimage: xdr.HashIdPreimage): string {
  const digest = createHash('sha256').update(preimage.toXDR()).digest();
  return StrKey.encodeContract(digest);
}

/** Derives the deterministic `C...` ID for a salted contract deployment. */
export function deriveContractId(
  deployer: string,
  salt: Buffer,
  networkPassphrase: string,
): string {
  if (salt.length !== 32) throw new Error('Contract salt must be exactly 32 bytes.');
  const address = new Address(deployer).toScAddress() as unknown as xdr.ScAddress;
  const preimage = xdr.HashIdPreimage.envelopeTypeContractId(
    new xdr.HashIdPreimageContractId({
      networkId: networkId(networkPassphrase),
      contractIdPreimage: xdr.ContractIdPreimage.contractIdPreimageFromAddress(
        new xdr.ContractIdPreimageFromAddress({ address, salt: salt as unknown as Buffer }),
      ),
    }),
  );
  return contractIdFromPreimage(preimage);
}

/** Derives the `C...` ID for a deployer that is itself a contract address. */
export function deriveContractIdFromContractDeployer(
  deployerContract: string,
  salt: Buffer,
  networkPassphrase: string,
): string {
  if (salt.length !== 32) throw new Error('Contract salt must be exactly 32 bytes.');
  const address = xdr.ScAddress.scAddressTypeContract(
    StrKey.decodeContract(deployerContract) as unknown as xdr.Hash,
  );
  const preimage = xdr.HashIdPreimage.envelopeTypeContractId(
    new xdr.HashIdPreimageContractId({
      networkId: networkId(networkPassphrase),
      contractIdPreimage: xdr.ContractIdPreimage.contractIdPreimageFromAddress(
        new xdr.ContractIdPreimageFromAddress({ address, salt: salt as unknown as Buffer }),
      ),
    }),
  );
  return contractIdFromPreimage(preimage);
}

/** Derives the Stellar Asset Contract (SAC) wrapper address for a classic asset. */
export function deriveAssetSacId(asset: Asset, networkPassphrase: string): string {
  const preimage = xdr.HashIdPreimage.envelopeTypeContractId(
    new xdr.HashIdPreimageContractId({
      networkId: networkId(networkPassphrase),
      contractIdPreimage: xdr.ContractIdPreimage.contractIdPreimageFromAsset(
        asset.toXDRObject() as unknown as xdr.Asset,
      ),
    }),
  );
  return contractIdFromPreimage(preimage);
}

/** Parses an asset from a `code` / `issuer` pair (or `native`). */
export function assetFromParts(code: string, issuer?: string): Asset | undefined {
  try {
    if (code.toLowerCase() === 'native' || code === 'XLM') return Asset.native();
    if (issuer === undefined) return undefined;
    return new Asset(code, issuer);
  } catch {
    return undefined;
  }
}

export interface SaltValidation {
  valid: boolean;
  errors: string[];
  warnings: string[];
}

/** Validates a salt's shape and entropy (32 bytes, not predictable). */
export function validateSalt(saltHex: string): SaltValidation {
  const errors: string[] = [];
  const warnings: string[] = [];
  const hex = saltHex.startsWith('0x') ? saltHex.slice(2) : saltHex;
  if (!/^[0-9a-fA-F]*$/.test(hex)) errors.push('Salt must be hexadecimal.');
  if (hex.length !== 64) errors.push('Salt must be 32 bytes (64 hex characters).');
  if (errors.length > 0) return { valid: false, errors, warnings };

  const bytes = Buffer.from(hex, 'hex');
  const distinct = new Set(bytes).size;
  if (bytes.every((byte) => byte === 0)) {
    warnings.push('Salt is all zeros; a predictable salt lets a front-runner squat the address.');
  } else if (distinct <= 2) {
    warnings.push(
      'Salt has very low entropy; a predictable salt lets a front-runner squat the address.',
    );
  } else if (bytes.every((byte) => byte === bytes[0])) {
    warnings.push(
      'Salt repeats a single byte; a predictable salt lets a front-runner squat the address.',
    );
  }
  return { valid: true, errors, warnings };
}

/** Encodes `CreateContractArgsV2` constructor arguments as base64 ScVal vec XDR. */
export function encodeConstructorArgsXdr(args: readonly xdr.ScVal[]): string {
  return xdr.ScVal.scvVec([...args]).toXDR('base64');
}

export interface ConstructorArgsValidation {
  valid: boolean;
  count: number;
  error?: string;
}

/** Validates a base64-encoded `ScVal` vector of constructor arguments. */
export function validateConstructorArgsXdr(xdrBase64: string): ConstructorArgsValidation {
  try {
    const value = xdr.ScVal.fromXDR(xdrBase64, 'base64');
    if (value.switch().name !== 'scvVec') {
      return { valid: false, count: 0, error: 'Constructor args XDR must be an ScVal vector.' };
    }
    const items = value.vec() ?? [];
    return { valid: true, count: items.length };
  } catch (error) {
    return {
      valid: false,
      count: 0,
      error: error instanceof Error ? error.message : 'Invalid ScVal XDR.',
    };
  }
}

function severityFor(
  rule: string,
  fallback: 'error' | 'warning',
  rules?: RuleOverrides,
): 'error' | 'warning' | undefined {
  const override = rules?.[rule];
  if (override === 'off') return undefined;
  return override === 'error' || override === 'warning' ? override : fallback;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export interface AddressPrecomputeOptions {
  rules?: RuleOverrides;
  networkPassphrase?: string;
}

/** One contract declaration read out of a `stellar.toml` document. */
interface ContractDeclaration {
  contract: string;
  deployer?: string;
  salt?: string;
  network?: string;
  constructorArgsXdr?: string;
  asset?: Asset;
  path: string;
}

function declarationsOf(doc: Record<string, unknown>): ContractDeclaration[] {
  const result: ContractDeclaration[] = [];

  const currencies = Array.isArray(doc.CURRENCIES) ? doc.CURRENCIES : [];
  currencies.forEach((raw, index) => {
    if (!isRecord(raw)) return;
    const contract = typeof raw.contract === 'string' ? raw.contract : undefined;
    if (contract === undefined) return;
    const code = typeof raw.code === 'string' ? raw.code : undefined;
    const issuer = typeof raw.issuer === 'string' ? raw.issuer : undefined;
    const asset = code === undefined ? undefined : assetFromParts(code, issuer);
    result.push({
      contract,
      ...(typeof raw.deployer === 'string' ? { deployer: raw.deployer } : {}),
      ...(typeof raw.salt === 'string' ? { salt: raw.salt } : {}),
      ...(typeof raw.network === 'string' ? { network: raw.network } : {}),
      ...(asset !== undefined ? { asset } : {}),
      path: `CURRENCIES[${index}].contract`,
    });
  });

  const contractsRaw = doc.CONTRACTS;
  const contracts: [string, Record<string, unknown>, string][] = [];
  if (Array.isArray(contractsRaw)) {
    contractsRaw.forEach((entry, index) => {
      if (isRecord(entry)) contracts.push([String(index), entry, `CONTRACTS[${index}]`]);
    });
  } else if (isRecord(contractsRaw)) {
    for (const [name, entry] of Object.entries(contractsRaw)) {
      if (isRecord(entry)) contracts.push([name, entry, `CONTRACTS.${name}`]);
    }
  }
  for (const [, entry, basePath] of contracts) {
    const contract = typeof entry.contract === 'string' ? entry.contract : undefined;
    if (contract === undefined) continue;
    const code = typeof entry.code === 'string' ? entry.code : undefined;
    const issuer = typeof entry.issuer === 'string' ? entry.issuer : undefined;
    const asset = code === undefined ? undefined : assetFromParts(code, issuer);
    result.push({
      contract,
      ...(typeof entry.deployer === 'string' ? { deployer: entry.deployer } : {}),
      ...(typeof entry.salt === 'string' ? { salt: entry.salt } : {}),
      ...(typeof entry.network === 'string' ? { network: entry.network } : {}),
      ...(typeof entry.constructor_args_xdr === 'string'
        ? { constructorArgsXdr: entry.constructor_args_xdr }
        : {}),
      ...(asset !== undefined ? { asset } : {}),
      path: `${basePath}.contract`,
    });
  }

  return result;
}

export interface AddressPrecomputeResult {
  contractId: string;
  networkPassphrase: string;
  deployer: string;
  saltHex: string;
  saltWarnings: string[];
}

/**
 * Deterministic contract address pre-computation and `stellar.toml` parity
 * verifier.
 */
export class ContractAddressPrecomputeVerifier {
  private readonly options: AddressPrecomputeOptions;

  constructor(options: AddressPrecomputeOptions = {}) {
    this.options = options;
  }

  /** Computes the `C...` address for a deployer and salt on a network. */
  precomputeAddress(input: {
    networkPassphrase: string;
    deployer: string;
    saltHex: string;
    constructorArgsXdr?: string;
  }): AddressPrecomputeResult {
    const passphrase = resolveNetworkPassphrase(input.networkPassphrase);
    const saltCheck = validateSalt(input.saltHex);
    if (!saltCheck.valid) throw new Error(saltCheck.errors.join(' '));
    const hex = input.saltHex.startsWith('0x') ? input.saltHex.slice(2) : input.saltHex;
    const salt = Buffer.from(hex, 'hex');
    const contractId = StrKey.isValidContract(input.deployer)
      ? deriveContractIdFromContractDeployer(input.deployer, salt, passphrase)
      : deriveContractId(input.deployer, salt, passphrase);
    if (input.constructorArgsXdr !== undefined) {
      const argsCheck = validateConstructorArgsXdr(input.constructorArgsXdr);
      if (!argsCheck.valid) {
        throw new Error(argsCheck.error ?? 'Invalid constructor args XDR.');
      }
    }
    return {
      contractId,
      networkPassphrase: passphrase,
      deployer: input.deployer,
      saltHex: input.saltHex,
      saltWarnings: saltCheck.warnings,
    };
  }

  /** Computes the SAC wrapper address for a classic asset. */
  precomputeAsset(asset: Asset, networkPassphrase: string): string {
    return deriveAssetSacId(asset, resolveNetworkPassphrase(networkPassphrase));
  }

  /** Cross-checks every contract declaration in a parsed document. */
  verifyDocument(doc: Record<string, unknown>): Diagnostic[] {
    const rules = this.options.rules;
    const diagnostics: Diagnostic[] = [];
    const docNetwork =
      typeof doc.NETWORK_PASSPHRASE === 'string'
        ? resolveNetworkPassphrase(doc.NETWORK_PASSPHRASE)
        : this.options.networkPassphrase !== undefined
          ? resolveNetworkPassphrase(this.options.networkPassphrase)
          : undefined;

    for (const declaration of declarationsOf(doc)) {
      if (declaration.constructorArgsXdr !== undefined) {
        const severity = severityFor(CONTRACT_ADDRESS_CONSTRUCTOR_ARGS_RULE, 'error', rules);
        const check = validateConstructorArgsXdr(declaration.constructorArgsXdr);
        if (!check.valid && severity !== undefined) {
          diagnostics.push({
            rule: CONTRACT_ADDRESS_CONSTRUCTOR_ARGS_RULE,
            severity,
            category: 'network',
            message: `Contract ${declaration.contract} declares invalid CreateContractArgsV2 constructor argument XDR`,
            path: declaration.path,
            suggestion:
              'Encode the constructor arguments as a base64 ScVal vector with @stellar/stellar-base.',
          });
        }
      }

      const network =
        declaration.network !== undefined
          ? resolveNetworkPassphrase(declaration.network)
          : docNetwork;

      if (declaration.deployer !== undefined && declaration.salt !== undefined) {
        const saltCheck = validateSalt(declaration.salt);
        const saltSeverity = severityFor(CONTRACT_SALT_WEAK_RULE, 'warning', rules);
        if (saltCheck.warnings.length > 0 && saltSeverity !== undefined) {
          diagnostics.push({
            rule: CONTRACT_SALT_WEAK_RULE,
            severity: saltSeverity,
            category: 'security',
            message: `Contract ${declaration.contract} uses a predictable salt: ${saltCheck.warnings[0]}`,
            path: declaration.path,
            suggestion: 'Generate the salt from 32 bytes of cryptographically secure randomness.',
          });
        }
        if (saltCheck.valid && network !== undefined) {
          const deployer = declaration.deployer;
          const hex = declaration.salt.startsWith('0x')
            ? declaration.salt.slice(2)
            : declaration.salt;
          const salt = Buffer.from(hex, 'hex');
          let derived: string | undefined;
          try {
            derived = StrKey.isValidContract(deployer)
              ? deriveContractIdFromContractDeployer(deployer, salt, network)
              : deriveContractId(deployer, salt, network);
          } catch {
            derived = undefined;
          }
          const mismatchSeverity = severityFor(CONTRACT_ADDRESS_MISMATCH_RULE, 'error', rules);
          if (
            derived !== undefined &&
            derived !== declaration.contract &&
            mismatchSeverity !== undefined
          ) {
            diagnostics.push({
              rule: CONTRACT_ADDRESS_MISMATCH_RULE,
              severity: mismatchSeverity,
              category: 'network',
              message: `Contract ${declaration.contract} does not match the deterministic address ${derived} derived from the declared deployer and salt`,
              path: declaration.path,
              suggestion: `Use the derived address ${derived}, or fix the deployer/salt/network used to derive it.`,
            });
          }
          if (derived !== undefined && derived !== declaration.contract) {
            const networkSeverity = severityFor(CONTRACT_ADDRESS_NETWORK_RULE, 'warning', rules);
            const other = NETWORK_NAMES.find(
              ([, passphrase]) =>
                passphrase !== network &&
                (() => {
                  try {
                    const alt = StrKey.isValidContract(deployer)
                      ? deriveContractIdFromContractDeployer(deployer, salt, passphrase)
                      : deriveContractId(deployer, salt, passphrase);
                    return alt === declaration.contract;
                  } catch {
                    return false;
                  }
                })(),
            );
            if (other !== undefined && networkSeverity !== undefined) {
              diagnostics.push({
                rule: CONTRACT_ADDRESS_NETWORK_RULE,
                severity: networkSeverity,
                category: 'network',
                message: `Contract ${declaration.contract} is the ${other[0]} address for this deployer and salt, but the file targets ${network}`,
                path: declaration.path,
                suggestion: `Recompute the address for the ${network} passphrase; do not paste a ${other[0]} contract ID.`,
              });
            }
          }
        }
      } else if (declaration.asset !== undefined && network !== undefined) {
        let derived: string | undefined;
        try {
          derived = deriveAssetSacId(declaration.asset, network);
        } catch {
          derived = undefined;
        }
        const severity = severityFor(CONTRACT_ADDRESS_MISMATCH_RULE, 'error', rules);
        if (derived !== undefined && derived !== declaration.contract && severity !== undefined) {
          diagnostics.push({
            rule: CONTRACT_ADDRESS_MISMATCH_RULE,
            severity,
            category: 'network',
            message: `Contract ${declaration.contract} does not match the Stellar Asset Contract address ${derived} for this asset`,
            path: declaration.path,
            suggestion: `Use the derived SAC address ${derived}, or fix the asset code/issuer and network.`,
          });
        }
        if (derived !== undefined && derived !== declaration.contract) {
          const networkSeverity = severityFor(CONTRACT_ADDRESS_NETWORK_RULE, 'warning', rules);
          const other = NETWORK_NAMES.find(
            ([, passphrase]) =>
              passphrase !== network &&
              (() => {
                try {
                  return (
                    deriveAssetSacId(declaration.asset as Asset, passphrase) ===
                    declaration.contract
                  );
                } catch {
                  return false;
                }
              })(),
          );
          if (other !== undefined && networkSeverity !== undefined) {
            diagnostics.push({
              rule: CONTRACT_ADDRESS_NETWORK_RULE,
              severity: networkSeverity,
              category: 'network',
              message: `Contract ${declaration.contract} is the ${other[0]} SAC address for this asset, but the file targets ${network}`,
              path: declaration.path,
              suggestion: `Recompute the SAC address for the ${network} passphrase.`,
            });
          }
        }
      }
    }

    return diagnostics;
  }
}

export const addressPrecomputeRules: Rule[] = [
  {
    id: CONTRACT_ADDRESS_MISMATCH_RULE,
    category: 'network',
    severity: 'error',
    description:
      'A declared contract ID does not match the deterministic address derived from its deployer, salt, or asset',
    run() {},
  },
  {
    id: CONTRACT_ADDRESS_NETWORK_RULE,
    category: 'network',
    severity: 'warning',
    description:
      'A declared contract ID appears to have been derived for a different Stellar network',
    run() {},
  },
  {
    id: CONTRACT_SALT_WEAK_RULE,
    category: 'security',
    severity: 'warning',
    description: 'A contract deployment salt has low entropy and is predictable to front-runners',
    run() {},
  },
  {
    id: CONTRACT_ADDRESS_CONSTRUCTOR_ARGS_RULE,
    category: 'network',
    severity: 'error',
    description: 'CreateContractArgsV2 constructor arguments are not valid base64 ScVal vector XDR',
    run() {},
  },
];
