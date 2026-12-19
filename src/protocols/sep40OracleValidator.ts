/**
 * SEP-40 Soroban price-oracle contract interface and TWAP conformance validator.
 *
 * SEP-40 defines the `PriceFeedTrait` interface (`base`, `assets`, `decimals`,
 * `resolution`, `price`, `prices`, `lastprice`), the `Asset` union
 * (`Stellar(Address)` / `Other(Symbol)`) and the `PriceData` struct
 * (`price: i128`, `timestamp: u64`). Downstream DeFi contracts trust a
 * `stellar.toml` oracle only when the deployed contract matches that interface
 * exactly, returns fresh positive prices aligned to its `resolution`, and
 * keeps its price history ordered for TWAP consumers.
 *
 * This validator inspects the contract's `contractspecv0` spec section,
 * simulates the read-only calls through Soroban RPC (or accepts deterministic
 * fixtures), and emits structured conformance diagnostics.
 */
import {
  Account,
  Address,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  cereal,
  xdr,
} from '@stellar/stellar-base';
import { fetchContractWasm } from '../soroban.js';

export const SEP40_RULES = {
  specUnreadable: 'sep40/spec-unreadable',
  missingFunction: 'sep40/missing-function',
  typeMismatch: 'sep40/type-mismatch',
  missingStruct: 'sep40/missing-struct',
  structMismatch: 'sep40/struct-layout-mismatch',
  invalidAsset: 'sep40/invalid-asset',
  invalidNumber: 'sep40/invalid-number',
  missingPrice: 'sep40/missing-price',
  nonPositivePrice: 'sep40/non-positive-price',
  stalePrice: 'sep40/stale-price',
  futureTimestamp: 'sep40/future-timestamp',
  misalignedTimestamp: 'sep40/misaligned-timestamp',
  historyOrder: 'sep40/history-order',
  historyGap: 'sep40/history-gap',
  twapOutOfRange: 'sep40/twap-out-of-range',
  rpcError: 'sep40/rpc-error',
} as const;

export type Sep40Severity = 'error' | 'warning' | 'info';

export interface Sep40Diagnostic {
  rule: string;
  severity: Sep40Severity;
  message: string;
}

export type Sep40Type =
  | { kind: 'primitive'; name: string }
  | { kind: 'option'; of: Sep40Type }
  | { kind: 'vec'; of: Sep40Type }
  | { kind: 'udt'; name: string };

export interface Sep40FunctionSpec {
  name: string;
  inputs: { name: string; type: Sep40Type }[];
  outputs: Sep40Type[];
}

export interface Sep40StructSpec {
  name: string;
  fields: { name: string; type: Sep40Type }[];
}

export interface Sep40UnionSpec {
  name: string;
  cases: { name: string; types: Sep40Type[] }[];
}

export interface Sep40ContractSpec {
  functions: Sep40FunctionSpec[];
  structs: Sep40StructSpec[];
  unions: Sep40UnionSpec[];
}

export type Sep40Asset =
  { kind: 'stellar'; contractId: string } | { kind: 'other'; symbol: string };

export interface Sep40PriceData {
  price: string | bigint | number;
  timestamp: number;
}

export interface Sep40FeedSnapshot {
  base: Sep40Asset;
  assets: Sep40Asset[];
  decimals: number;
  resolution: number;
  lastPrices: { asset: Sep40Asset; price: string | bigint | number; timestamp: number }[];
  /** Optional historical records, newest first, for TWAP checks. */
  prices?: { asset: Sep40Asset; records: Sep40PriceData[] }[];
  /** Current Unix time in seconds. */
  now?: number;
}

export interface Sep40TwapResult {
  asset: string;
  twap: string;
  min: string;
  max: string;
  records: number;
}

export interface Sep40ValidationReport {
  spec?: Sep40ContractSpec;
  diagnostics: Sep40Diagnostic[];
  twaps: Sep40TwapResult[];
  ok: boolean;
}

const SEP40_HELP = 'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0040.md';

/** Required SEP-40 functions with their exact parameter and return types. */
export const SEP40_REQUIRED_FUNCTIONS: readonly {
  name: string;
  inputs: { name: string; type: Sep40Type }[];
  outputs: Sep40Type[];
}[] = [
  { name: 'base', inputs: [], outputs: [{ kind: 'udt', name: 'Asset' }] },
  {
    name: 'assets',
    inputs: [],
    outputs: [{ kind: 'vec', of: { kind: 'udt', name: 'Asset' } }],
  },
  { name: 'decimals', inputs: [], outputs: [{ kind: 'primitive', name: 'u32' }] },
  { name: 'resolution', inputs: [], outputs: [{ kind: 'primitive', name: 'u32' }] },
  {
    name: 'price',
    inputs: [
      { name: 'asset', type: { kind: 'udt', name: 'Asset' } },
      { name: 'timestamp', type: { kind: 'primitive', name: 'u64' } },
    ],
    outputs: [
      {
        kind: 'option',
        of: { kind: 'udt', name: 'PriceData' },
      },
    ],
  },
  {
    name: 'prices',
    inputs: [
      { name: 'asset', type: { kind: 'udt', name: 'Asset' } },
      { name: 'records', type: { kind: 'primitive', name: 'u32' } },
    ],
    outputs: [
      {
        kind: 'option',
        of: { kind: 'vec', of: { kind: 'udt', name: 'PriceData' } },
      },
    ],
  },
  {
    name: 'lastprice',
    inputs: [{ name: 'asset', type: { kind: 'udt', name: 'Asset' } }],
    outputs: [
      {
        kind: 'option',
        of: { kind: 'udt', name: 'PriceData' },
      },
    ],
  },
];

/** The `PriceData` struct layout SEP-40 requires. */
export const SEP40_PRICE_DATA_STRUCT: Sep40StructSpec = {
  name: 'PriceData',
  fields: [
    { name: 'price', type: { kind: 'primitive', name: 'i128' } },
    { name: 'timestamp', type: { kind: 'primitive', name: 'u64' } },
  ],
};

/** The `Asset` union variants SEP-40 requires. */
export const SEP40_ASSET_UNION: Sep40UnionSpec = {
  name: 'Asset',
  cases: [
    { name: 'Stellar', types: [{ kind: 'primitive', name: 'address' }] },
    { name: 'Other', types: [{ kind: 'primitive', name: 'symbol' }] },
  ],
};

export function describeType(type: Sep40Type): string {
  switch (type.kind) {
    case 'primitive':
      return type.name;
    case 'udt':
      return type.name;
    case 'option':
      return `Option<${describeType(type.of)}>`;
    case 'vec':
      return `Vec<${describeType(type.of)}>`;
  }
}

export function sameType(a: Sep40Type, b: Sep40Type): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === 'primitive' && b.kind === 'primitive') return a.name === b.name;
  if (a.kind === 'udt' && b.kind === 'udt') return a.name === b.name;
  if (a.kind === 'option' && b.kind === 'option') return sameType(a.of, b.of);
  if (a.kind === 'vec' && b.kind === 'vec') return sameType(a.of, b.of);
  return false;
}

function readWasmCustomSection(wasm: Buffer, name: string): Buffer | undefined {
  if (wasm.length < 8 || wasm.readUInt32BE(0) !== 0x0061736d) return undefined;
  const readLeb = (offset: number): { value: number; next: number } | undefined => {
    let value = 0;
    let shift = 0;
    let pos = offset;
    while (pos < wasm.length) {
      const byte = wasm[pos] as number;
      value |= (byte & 0x7f) << shift;
      pos++;
      if ((byte & 0x80) === 0) return { value: value >>> 0, next: pos };
      shift += 7;
      if (shift > 28) return undefined;
    }
    return undefined;
  };
  let pos = 8;
  while (pos < wasm.length) {
    const id = wasm[pos] as number;
    const size = readLeb(pos + 1);
    if (size === undefined) return undefined;
    const start = size.next;
    const end = start + size.value;
    if (end > wasm.length) return undefined;
    if (id === 0) {
      const nameLength = readLeb(start);
      if (nameLength !== undefined) {
        const nameStart = nameLength.next;
        const nameEnd = nameStart + nameLength.value;
        if (nameEnd <= end && wasm.toString('utf8', nameStart, nameEnd) === name) {
          return wasm.subarray(nameEnd, end);
        }
      }
    }
    pos = end;
  }
  return undefined;
}

function typeFromXdr(type: xdr.ScSpecTypeDef): Sep40Type {
  const name = type.switch().name;
  switch (name) {
    case 'scSpecTypeOption':
      return { kind: 'option', of: typeFromXdr(type.option().valueType()) };
    case 'scSpecTypeVec':
      return { kind: 'vec', of: typeFromXdr(type.vec().elementType()) };
    case 'scSpecTypeUdt':
      return { kind: 'udt', name: type.udt().name().toString() };
    default:
      return { kind: 'primitive', name: name.replace(/^scSpecType/, '').toLowerCase() };
  }
}

/** Decodes the `contractspecv0` custom section of a Soroban contract WASM. */
export function decodeSep40ContractSpec(wasm: Buffer): Sep40ContractSpec | undefined {
  const section = readWasmCustomSection(wasm, 'contractspecv0');
  if (section === undefined) return undefined;
  try {
    return decodeSpecSection(section);
  } catch {
    return undefined;
  }
}

function decodeSpecSection(section: Buffer): Sep40ContractSpec | undefined {
  const spec: Sep40ContractSpec = { functions: [], structs: [], unions: [] };
  try {
    const reader = new cereal.XdrReader(section);
    while (!reader.eof) {
      const entry = xdr.ScSpecEntry.read(reader as unknown as Buffer);
      const kind = entry.switch().name;
      if (kind === 'scSpecEntryFunctionV0') {
        const fn = entry.functionV0();
        spec.functions.push({
          name: fn.name().toString(),
          inputs: fn.inputs().map((input) => ({
            name: input.name().toString(),
            type: typeFromXdr(input.type()),
          })),
          outputs: fn.outputs().map(typeFromXdr),
        });
      } else if (kind === 'scSpecEntryUdtStructV0') {
        const udt = entry.udtStructV0();
        spec.structs.push({
          name: udt.name().toString(),
          fields: udt.fields().map((field) => ({
            name: field.name().toString(),
            type: typeFromXdr(field.type()),
          })),
        });
      } else if (kind === 'scSpecEntryUdtUnionV0') {
        const udt = entry.udtUnionV0();
        spec.unions.push({
          name: udt.name().toString(),
          cases: udt.cases().map((unionCase) => {
            if (unionCase.switch().name === 'scSpecUdtUnionCaseTupleV0') {
              const tuple = unionCase.tupleCase();
              return {
                name: tuple.name().toString(),
                types: tuple.type().map(typeFromXdr),
              };
            }
            return { name: unionCase.voidCase().name().toString(), types: [] };
          }),
        });
      }
    }
    return spec;
  } catch {
    return undefined;
  }
}

function checkSpec(spec: Sep40ContractSpec): Sep40Diagnostic[] {
  const diagnostics: Sep40Diagnostic[] = [];
  const functions = new Map(spec.functions.map((fn) => [fn.name, fn]));
  for (const required of SEP40_REQUIRED_FUNCTIONS) {
    const actual = functions.get(required.name);
    if (actual === undefined) {
      diagnostics.push({
        rule: SEP40_RULES.missingFunction,
        severity: 'error',
        message: `Contract spec is missing the SEP-40 function ${required.name}(${required.inputs
          .map((input) => `${input.name}: ${describeType(input.type)}`)
          .join(', ')}) -> ${required.outputs.map(describeType).join(', ')}`,
      });
      continue;
    }
    if (actual.inputs.length !== required.inputs.length) {
      diagnostics.push({
        rule: SEP40_RULES.typeMismatch,
        severity: 'error',
        message: `${required.name} takes ${actual.inputs.length} parameter(s); SEP-40 requires ${required.inputs.length}`,
      });
      continue;
    }
    required.inputs.forEach((expected, index) => {
      const got = actual.inputs[index]!;
      if (!sameType(got.type, expected.type)) {
        diagnostics.push({
          rule: SEP40_RULES.typeMismatch,
          severity: 'error',
          message: `${required.name} parameter ${index + 1} has type ${describeType(got.type)}; SEP-40 requires ${describeType(expected.type)}`,
        });
      }
    });
    if (actual.outputs.length !== required.outputs.length) {
      diagnostics.push({
        rule: SEP40_RULES.typeMismatch,
        severity: 'error',
        message: `${required.name} returns ${actual.outputs.length} value(s); SEP-40 requires ${required.outputs.length}`,
      });
    } else {
      required.outputs.forEach((expected, index) => {
        const got = actual.outputs[index]!;
        if (!sameType(got, expected)) {
          diagnostics.push({
            rule: SEP40_RULES.typeMismatch,
            severity: 'error',
            message: `${required.name} return type is ${describeType(got)}; SEP-40 requires ${describeType(expected)}`,
          });
        }
      });
    }
  }

  const priceData = spec.structs.find((struct) => struct.name === 'PriceData');
  if (priceData === undefined) {
    diagnostics.push({
      rule: SEP40_RULES.missingStruct,
      severity: 'error',
      message: 'Contract spec is missing the SEP-40 PriceData struct',
    });
  } else if (
    priceData.fields.length !== SEP40_PRICE_DATA_STRUCT.fields.length ||
    SEP40_PRICE_DATA_STRUCT.fields.some((expected, index) => {
      const got = priceData.fields[index];
      return got === undefined || got.name !== expected.name || !sameType(got.type, expected.type);
    })
  ) {
    diagnostics.push({
      rule: SEP40_RULES.structMismatch,
      severity: 'error',
      message: `PriceData must be { price: i128, timestamp: u64 }; got { ${priceData.fields
        .map((field) => `${field.name}: ${describeType(field.type)}`)
        .join(', ')} }`,
    });
  }

  const asset = spec.unions.find((union) => union.name === 'Asset');
  if (asset === undefined) {
    diagnostics.push({
      rule: SEP40_RULES.missingStruct,
      severity: 'error',
      message: 'Contract spec is missing the SEP-40 Asset union (Stellar(Address) | Other(Symbol))',
    });
  } else {
    const names = asset.cases.map((c) => c.name);
    const expectedNames = SEP40_ASSET_UNION.cases.map((c) => c.name);
    const missing = expectedNames.filter((name) => !names.includes(name));
    const extra = names.filter((name) => !expectedNames.includes(name));
    if (missing.length > 0) {
      diagnostics.push({
        rule: SEP40_RULES.invalidAsset,
        severity: 'error',
        message: `Asset union is missing SEP-40 variant(s): ${missing.join(', ')}`,
      });
    }
    if (extra.length > 0) {
      diagnostics.push({
        rule: SEP40_RULES.invalidAsset,
        severity: 'error',
        message: `Asset union has non-standard variant(s): ${extra.join(', ')}`,
      });
    }
    for (const expected of SEP40_ASSET_UNION.cases) {
      const got = asset.cases.find((c) => c.name === expected.name);
      if (
        got !== undefined &&
        (got.types.length !== expected.types.length ||
          expected.types.some((type, index) => !sameType(got.types[index]!, type)))
      ) {
        diagnostics.push({
          rule: SEP40_RULES.structMismatch,
          severity: 'error',
          message: `Asset::${expected.name} must carry ${expected.types
            .map(describeType)
            .join(', ')}; got ${got.types.map(describeType).join(', ') || 'no payload'}`,
        });
      }
    }
  }
  return diagnostics;
}

export function assetKey(asset: Sep40Asset): string {
  return asset.kind === 'stellar' ? `stellar:${asset.contractId}` : `other:${asset.symbol}`;
}

function validateAsset(asset: Sep40Asset, label: string): Sep40Diagnostic | undefined {
  if (asset.kind === 'stellar') {
    if (!/^C[A-Z2-7]{55}$/.test(asset.contractId)) {
      return {
        rule: SEP40_RULES.invalidAsset,
        severity: 'error',
        message: `${label} Stellar asset contract id "${asset.contractId}" is not a valid C... contract id`,
      };
    }
    return undefined;
  }
  if (typeof asset.symbol !== 'string' || asset.symbol.length === 0 || asset.symbol.length > 32) {
    return {
      rule: SEP40_RULES.invalidAsset,
      severity: 'error',
      message: `${label} Other asset symbol must be a non-empty Symbol of at most 32 characters`,
    };
  }
  return undefined;
}

function toBigIntPrice(value: string | bigint | number): bigint | undefined {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || !Number.isInteger(value)) return undefined;
    return BigInt(value);
  }
  if (!/^-?\d+$/.test(value)) return undefined;
  return BigInt(value);
}

/**
 * Computes an exact TWAP from newest-first records spaced by `resolution`.
 * Returns `undefined` when the history is too short or malformed; callers emit
 * the matching diagnostics separately.
 */
export function computeSeparatedTwap(
  records: Sep40PriceData[],
  resolution: number,
): { twap: bigint; min: bigint; max: bigint } | undefined {
  if (records.length < 2 || resolution <= 0) return undefined;
  const parsed: { price: bigint; timestamp: bigint }[] = [];
  for (const record of records) {
    const price = toBigIntPrice(record.price);
    if (price === undefined) return undefined;
    parsed.push({ price, timestamp: BigInt(record.timestamp) });
  }
  let weighted = 0n;
  let totalTime = 0n;
  for (let index = 0; index < parsed.length - 1; index++) {
    const newer = parsed[index]!;
    const older = parsed[index + 1]!;
    if (newer.timestamp <= older.timestamp) return undefined;
    const span = newer.timestamp - older.timestamp;
    weighted += newer.price * span;
    totalTime += span;
  }
  if (totalTime === 0n) return undefined;
  const prices = parsed.map((p) => p.price);
  return {
    twap: weighted / totalTime,
    min: prices.reduce((a, b) => (a < b ? a : b)),
    max: prices.reduce((a, b) => (a > b ? a : b)),
  };
}

export function validateSep40Feed(feed: Sep40FeedSnapshot): Sep40ValidationReport {
  const diagnostics: Sep40Diagnostic[] = [];
  const twaps: Sep40TwapResult[] = [];
  const now = feed.now ?? Math.floor(Date.now() / 1000);

  const baseDiagnostic = validateAsset(feed.base, 'base');
  if (baseDiagnostic !== undefined) diagnostics.push(baseDiagnostic);
  if (!Array.isArray(feed.assets) || feed.assets.length === 0) {
    diagnostics.push({
      rule: SEP40_RULES.invalidAsset,
      severity: 'error',
      message: 'assets() returned no quoted assets',
    });
  }
  const seenAssets = new Set<string>();
  for (const [index, asset] of (feed.assets ?? []).entries()) {
    const problem = validateAsset(asset, `assets[${index}]`);
    if (problem !== undefined) diagnostics.push(problem);
    const key = assetKey(asset);
    if (seenAssets.has(key)) {
      diagnostics.push({
        rule: SEP40_RULES.invalidAsset,
        severity: 'warning',
        message: `assets() lists ${key} more than once`,
      });
    }
    seenAssets.add(key);
  }

  if (!Number.isInteger(feed.decimals) || feed.decimals < 0 || feed.decimals > 38) {
    diagnostics.push({
      rule: SEP40_RULES.invalidNumber,
      severity: 'error',
      message: `decimals() returned ${String(feed.decimals)}; it must be an integer between 0 and 38`,
    });
  }
  if (!Number.isInteger(feed.resolution) || feed.resolution <= 0) {
    diagnostics.push({
      rule: SEP40_RULES.invalidNumber,
      severity: 'error',
      message: `resolution() returned ${String(feed.resolution)}; it must be a positive number of seconds`,
    });
  }
  const resolution = Number.isInteger(feed.resolution) && feed.resolution > 0 ? feed.resolution : 0;

  const lastByAsset = new Map<string, { price: string | bigint | number; timestamp: number }>();
  for (const entry of feed.lastPrices ?? []) {
    const key = assetKey(entry.asset);
    lastByAsset.set(key, entry);
    const problem = validateAsset(entry.asset, 'lastprice');
    if (problem !== undefined) diagnostics.push(problem);
    const price = toBigIntPrice(entry.price);
    if (price === undefined) {
      diagnostics.push({
        rule: SEP40_RULES.invalidNumber,
        severity: 'error',
        message: `lastprice(${key}) price ${String(entry.price)} is not an integer i128`,
      });
    } else if (price <= 0n) {
      diagnostics.push({
        rule: SEP40_RULES.nonPositivePrice,
        severity: 'error',
        message: `lastprice(${key}) is ${price.toString()}; oracle prices must be positive`,
      });
    }
    if (!Number.isInteger(entry.timestamp) || entry.timestamp < 0) {
      diagnostics.push({
        rule: SEP40_RULES.invalidNumber,
        severity: 'error',
        message: `lastprice(${key}) timestamp ${String(entry.timestamp)} is not a Unix timestamp`,
      });
    } else {
      if (entry.timestamp > now) {
        diagnostics.push({
          rule: SEP40_RULES.futureTimestamp,
          severity: 'error',
          message: `lastprice(${key}) timestamp ${entry.timestamp} is in the future (now ${now})`,
        });
      } else if (resolution > 0 && now - entry.timestamp > resolution) {
        diagnostics.push({
          rule: SEP40_RULES.stalePrice,
          severity: 'error',
          message: `lastprice(${key}) timestamp ${entry.timestamp} is ${now - entry.timestamp}s old, beyond resolution ${resolution}s`,
        });
      }
      if (resolution > 0 && entry.timestamp % resolution !== 0) {
        diagnostics.push({
          rule: SEP40_RULES.misalignedTimestamp,
          severity: 'warning',
          message: `lastprice(${key}) timestamp ${entry.timestamp} is not aligned to resolution ${resolution}s`,
        });
      }
    }
  }
  for (const asset of feed.assets ?? []) {
    const key = assetKey(asset);
    if (!lastByAsset.has(key)) {
      diagnostics.push({
        rule: SEP40_RULES.missingPrice,
        severity: 'error',
        message: `lastprice(${key}) returned no price`,
      });
    }
  }

  for (const series of feed.prices ?? []) {
    const key = assetKey(series.asset);
    const records = series.records;
    if (records.length === 0) {
      diagnostics.push({
        rule: SEP40_RULES.missingPrice,
        severity: 'warning',
        message: `prices(${key}) returned no historical records`,
      });
      continue;
    }
    let previousTimestamp: number | undefined;
    for (const record of records) {
      const price = toBigIntPrice(record.price);
      if (price === undefined || price <= 0n) {
        diagnostics.push({
          rule: SEP40_RULES.nonPositivePrice,
          severity: 'error',
          message: `prices(${key}) contains a non-positive or non-integer price ${String(record.price)}`,
        });
      }
      if (!Number.isInteger(record.timestamp) || record.timestamp < 0) {
        diagnostics.push({
          rule: SEP40_RULES.invalidNumber,
          severity: 'error',
          message: `prices(${key}) contains an invalid timestamp ${String(record.timestamp)}`,
        });
        continue;
      }
      if (resolution > 0 && record.timestamp % resolution !== 0) {
        diagnostics.push({
          rule: SEP40_RULES.misalignedTimestamp,
          severity: 'warning',
          message: `prices(${key}) timestamp ${record.timestamp} is not aligned to resolution ${resolution}s`,
        });
      }
      if (previousTimestamp !== undefined) {
        if (record.timestamp >= previousTimestamp) {
          diagnostics.push({
            rule: SEP40_RULES.historyOrder,
            severity: 'error',
            message: `prices(${key}) timestamps are not strictly decreasing: ${previousTimestamp} then ${record.timestamp}`,
          });
        } else if (resolution > 0 && previousTimestamp - record.timestamp !== resolution) {
          diagnostics.push({
            rule: SEP40_RULES.historyGap,
            severity: 'warning',
            message: `prices(${key}) records span ${previousTimestamp - record.timestamp}s, not the ${resolution}s resolution`,
          });
        }
      }
      previousTimestamp = record.timestamp;
    }
    const newest = records[0]?.timestamp;
    if (
      resolution > 0 &&
      newest !== undefined &&
      Number.isInteger(newest) &&
      newest <= now &&
      now - newest > resolution
    ) {
      diagnostics.push({
        rule: SEP40_RULES.stalePrice,
        severity: 'error',
        message: `prices(${key}) newest record ${newest} is ${now - newest}s old, beyond resolution ${resolution}s`,
      });
    }
    const twap = computeSeparatedTwap(records, resolution);
    if (twap === undefined) {
      diagnostics.push({
        rule: SEP40_RULES.historyOrder,
        severity: 'error',
        message: `prices(${key}) cannot form a TWAP: history must be ordered, positive and spaced at resolution ${resolution}s`,
      });
    } else if (twap.twap < twap.min || twap.twap > twap.max) {
      diagnostics.push({
        rule: SEP40_RULES.twapOutOfRange,
        severity: 'error',
        message: `TWAP ${twap.twap} for ${key} falls outside the record range ${twap.min}..${twap.max}`,
      });
    } else {
      twaps.push({
        asset: key,
        twap: twap.twap.toString(),
        min: twap.min.toString(),
        max: twap.max.toString(),
        records: records.length,
      });
    }
  }

  return {
    diagnostics,
    twaps,
    ok: !diagnostics.some((diagnostic) => diagnostic.severity === 'error'),
  };
}

// ---------------------------------------------------------------------------
// Soroban RPC
// ---------------------------------------------------------------------------

const DUMMY_ACCOUNT = new Account(Keypair.fromRawEd25519Seed(Buffer.alloc(32, 1)).publicKey(), '0');

/** Builds the ScVal for an `Asset` argument (`Stellar(Address)` / `Other(Symbol)`). */
export function encodeSep40Asset(asset: Sep40Asset): xdr.ScVal {
  if (asset.kind === 'stellar') {
    return xdr.ScVal.scvVec([
      xdr.ScVal.scvSymbol('Stellar'),
      xdr.ScVal.scvAddress(Address.fromString(asset.contractId).toScAddress()),
    ]);
  }
  return xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Other'), xdr.ScVal.scvSymbol(asset.symbol)]);
}

/** Decodes an `Asset` ScVal back into the typed union. */
export function decodeSep40Asset(value: xdr.ScVal): Sep40Asset {
  if (value.switch().name !== 'scvVec') {
    throw new TypeError('Asset must be a ScVal Vec');
  }
  const parts = value.vec() ?? [];
  const variant = parts[0];
  if (variant === undefined || variant.switch().name !== 'scvSymbol') {
    throw new TypeError('Asset must start with a variant Symbol');
  }
  const name = variant.sym().toString();
  if (name === 'Stellar' && parts[1]?.switch().name === 'scvAddress') {
    return {
      kind: 'stellar',
      contractId: Address.fromScAddress(parts[1].address()).toString(),
    };
  }
  if (name === 'Other' && parts[1]?.switch().name === 'scvSymbol') {
    return { kind: 'other', symbol: parts[1].sym().toString() };
  }
  throw new TypeError(`Unsupported Asset variant ${name}`);
}

/** Decodes a `PriceData` ScVal Map into a typed record. */
export function decodeSep40PriceData(value: xdr.ScVal): Sep40PriceData {
  if (value.switch().name !== 'scvMap') throw new TypeError('PriceData must be a ScVal Map');
  let price: bigint | undefined;
  let timestamp: number | undefined;
  for (const entry of value.map() ?? []) {
    const key = entry.key();
    if (key.switch().name !== 'scvSymbol') continue;
    const name = key.sym().toString();
    const val = entry.val();
    if (name === 'price') {
      if (val.switch().name === 'scvI128') {
        const parts = val.i128();
        const hi = BigInt(parts.hi().toString());
        const lo = BigInt(parts.lo().toString());
        price = (hi << 64n) + lo;
      }
    } else if (name === 'timestamp' && val.switch().name === 'scvU64') {
      timestamp = Number(val.u64().toString());
    }
  }
  if (price === undefined || timestamp === undefined) {
    throw new TypeError('PriceData must contain price: i128 and timestamp: u64');
  }
  return { price, timestamp };
}

function decodeU32(value: xdr.ScVal, label: string): number {
  if (value.switch().name === 'scvU32') return value.u32();
  if (value.switch().name === 'scvI32') return value.i32();
  throw new TypeError(`${label} must be a u32 ScVal`);
}

function decodeVec(value: xdr.ScVal, label: string): xdr.ScVal[] {
  if (value.switch().name !== 'scvVec') throw new TypeError(`${label} must be a ScVal Vec`);
  return value.vec() ?? [];
}

/**
 * Small reader over the Soroban JSON-RPC `simulateTransaction` method. All
 * calls are read-only: no transaction is signed or submitted.
 */
export class SorobanSep40Client {
  constructor(
    private readonly contractId: string,
    private readonly rpcUrl: string,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {}

  private async call(fn: string, args: xdr.ScVal[]): Promise<xdr.ScVal> {
    const tx = new TransactionBuilder(DUMMY_ACCOUNT, {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.invokeContractFunction({
          contract: this.contractId,
          function: fn,
          args,
        }),
      )
      .setTimeout(0)
      .build();
    const response = await this.fetchImpl(this.rpcUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'simulateTransaction',
        params: { transaction: tx.toXDR() },
      }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) throw new Error(`Soroban RPC returned HTTP ${response.status}`);
    const body = (await response.json()) as {
      result?: { results?: { xdr: string }[] };
      error?: { message?: string };
    };
    if (body.error !== undefined) {
      throw new Error(`Soroban RPC error: ${body.error.message ?? JSON.stringify(body.error)}`);
    }
    const resultXdr = body.result?.results?.[0]?.xdr;
    if (resultXdr === undefined) throw new Error(`Soroban RPC returned no result for ${fn}`);
    return xdr.ScVal.fromXDR(resultXdr, 'base64');
  }

  async readBase(): Promise<Sep40Asset> {
    return decodeSep40Asset(await this.call('base', []));
  }

  async readAssets(): Promise<Sep40Asset[]> {
    return decodeVec(await this.call('assets', []), 'assets()').map(decodeSep40Asset);
  }

  async readDecimals(): Promise<number> {
    return decodeU32(await this.call('decimals', []), 'decimals()');
  }

  async readResolution(): Promise<number> {
    return decodeU32(await this.call('resolution', []), 'resolution()');
  }

  async readLastPrice(asset: Sep40Asset): Promise<Sep40PriceData | undefined> {
    const value = await this.call('lastprice', [encodeSep40Asset(asset)]);
    if (value.switch().name === 'scvVoid') return undefined;
    return decodeSep40PriceData(value);
  }

  async readPrices(asset: Sep40Asset, records: number): Promise<Sep40PriceData[] | undefined> {
    const value = await this.call('prices', [encodeSep40Asset(asset), xdr.ScVal.scvU32(records)]);
    if (value.switch().name === 'scvVoid') return undefined;
    return decodeVec(value, 'prices()').map(decodeSep40PriceData);
  }
}

export interface Sep40VerifyOnChainOptions {
  now?: number;
  /** Number of history records per asset for the TWAP checks. Defaults to 10. */
  historyRecords?: number;
  fetchedWasm?: Buffer;
}

export class Sep40OracleValidator {
  constructor(
    private readonly fetchImpl: typeof fetch = fetch,
    private readonly rpcUrl?: string,
  ) {}

  checkSpec(wasm: Buffer): Sep40Diagnostic[] {
    const spec = decodeSep40ContractSpec(wasm);
    if (spec === undefined) {
      return [
        {
          rule: SEP40_RULES.specUnreadable,
          severity: 'error',
          message: 'Contract WASM has no readable contractspecv0 section',
        },
      ];
    }
    return checkSpec(spec);
  }

  checkSpecEntries(spec: Sep40ContractSpec): Sep40Diagnostic[] {
    return checkSpec(spec);
  }

  validateFeed(feed: Sep40FeedSnapshot): Sep40ValidationReport {
    return validateSep40Feed(feed);
  }

  /** Simulates the SEP-40 read-only calls and validates the returned feed. */
  async readFeed(
    contractId: string,
    rpcUrl: string,
    options: { now?: number; historyRecords?: number } = {},
  ): Promise<Sep40FeedSnapshot> {
    const client = new SorobanSep40Client(contractId, rpcUrl, this.fetchImpl);
    const [base, assets, decimals, resolution] = await Promise.all([
      client.readBase(),
      client.readAssets(),
      client.readDecimals(),
      client.readResolution(),
    ]);
    const lastPrices: Sep40FeedSnapshot['lastPrices'] = [];
    const prices: NonNullable<Sep40FeedSnapshot['prices']> = [];
    for (const asset of assets) {
      const last = await client.readLastPrice(asset);
      if (last !== undefined) {
        lastPrices.push({ asset, price: last.price, timestamp: last.timestamp });
      }
      const history = await client
        .readPrices(asset, options.historyRecords ?? 10)
        .catch(() => undefined);
      if (history !== undefined && history.length > 0) prices.push({ asset, records: history });
    }
    return {
      base,
      assets,
      decimals,
      resolution,
      lastPrices,
      prices,
      ...(options.now !== undefined ? { now: options.now } : {}),
    };
  }

  /**
   * Full check for a deployed oracle: fetch the WASM spec through RPC (or use
   * the supplied bytes), simulate the read-only calls, and validate the feed.
   */
  async verifyOnChain(
    contractId: string,
    rpcUrl: string,
    options: Sep40VerifyOnChainOptions = {},
  ): Promise<Sep40ValidationReport & { feed?: Sep40FeedSnapshot }> {
    const diagnostics: Sep40Diagnostic[] = [];
    let wasm = options.fetchedWasm;
    if (wasm === undefined) {
      try {
        wasm = await fetchContractWasm(contractId, rpcUrl, this.fetchImpl);
      } catch (error) {
        diagnostics.push({
          rule: SEP40_RULES.rpcError,
          severity: 'error',
          message: `Could not fetch contract WASM for ${contractId}: ${(error as Error).message}`,
        });
      }
    }
    let spec: Sep40ContractSpec | undefined;
    if (wasm === undefined) {
      if (diagnostics.length === 0) {
        diagnostics.push({
          rule: SEP40_RULES.specUnreadable,
          severity: 'error',
          message: `No contract WASM found on chain for ${contractId}`,
        });
      }
    } else {
      spec = decodeSep40ContractSpec(wasm);
      diagnostics.push(...this.checkSpec(wasm));
    }

    let feed: Sep40FeedSnapshot | undefined;
    try {
      feed = await this.readFeed(contractId, rpcUrl, options);
    } catch (error) {
      diagnostics.push({
        rule: SEP40_RULES.rpcError,
        severity: 'error',
        message: `Soroban simulation failed for ${contractId}: ${(error as Error).message}`,
      });
    }
    const feedReport = feed !== undefined ? validateSep40Feed(feed) : undefined;
    if (feedReport !== undefined) diagnostics.push(...feedReport.diagnostics);

    return {
      ...(spec !== undefined ? { spec } : {}),
      diagnostics,
      twaps: feedReport?.twaps ?? [],
      ...(feed !== undefined ? { feed } : {}),
      ok: !diagnostics.some((diagnostic) => diagnostic.severity === 'error'),
    };
  }
}

export function renderSep40Report(report: Sep40ValidationReport): string {
  const lines: string[] = ['SEP-40 oracle conformance:'];
  lines.push(`  verdict: ${report.ok ? 'compliant' : 'NON-COMPLIANT'}`);
  if (report.spec !== undefined) {
    lines.push(
      `  spec: ${report.spec.functions.length} function(s), ${report.spec.structs.length} struct(s), ${report.spec.unions.length} union(s)`,
    );
  }
  for (const twap of report.twaps) {
    lines.push(
      `  TWAP ${twap.asset}: ${twap.twap} over ${twap.records} records (range ${twap.min}..${twap.max})`,
    );
  }
  if (report.diagnostics.length > 0) {
    lines.push('');
    lines.push('Diagnostics:');
    for (const diagnostic of report.diagnostics) {
      lines.push(`  - [${diagnostic.severity}] ${diagnostic.rule}: ${diagnostic.message}`);
    }
  }
  lines.push('');
  lines.push(`Reference: ${SEP40_HELP}`);
  return `${lines.join('\n')}\n`;
}
