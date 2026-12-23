import { StrKey, encodeMuxedAccountToAddress, xdr } from '@stellar/stellar-base';

export type PathPaymentFindingSeverity = 'error' | 'warning';
export type PathPaymentOperationKind = 'pathPaymentStrictSend' | 'pathPaymentStrictReceive';

export interface PathPaymentFinding {
  code: string;
  severity: PathPaymentFindingSeverity;
  message: string;
  operationIndex?: number;
  asset?: string;
  hopIndex?: number;
}

export interface PathPaymentQuoteSnapshot {
  sourceAsset: string;
  destinationAsset: string;
  rateNumerator: string;
  rateDenominator: string;
  availableInputStroops?: string;
  availableOutputStroops?: string;
}

export interface PathPaymentSimulationInput {
  quotes: PathPaymentQuoteSnapshot[];
}

export interface PathPaymentHopSimulation {
  sourceAsset: string;
  destinationAsset: string;
  inputStroops: string;
  outputStroops: string;
  roundingLossNumerator: string;
}

export interface PathPaymentSimulation {
  feasible: boolean;
  direction: 'forward-floor' | 'reverse-ceiling';
  hops: PathPaymentHopSimulation[];
  requiredSendStroops?: string;
  simulatedDestinationStroops?: string;
}

export interface DecodedPathPaymentOperation {
  operationIndex: number;
  kind: PathPaymentOperationKind;
  sendAsset: string;
  destination: string;
  destinationAsset: string;
  intermediateAssets: string[];
  routeAssets: string[];
  sendAmountStroops?: string;
  destinationMinimumStroops?: string;
  destinationAmountStroops?: string;
  sendMaximumStroops?: string;
  simulation?: PathPaymentSimulation;
}

export interface PathPaymentAuditOptions {
  toml?: Record<string, unknown>;
  trustedAssets?: Array<string | { code: string; issuer: string }>;
  snapshots?: PathPaymentSimulationInput;
}

export interface PathPaymentAuditReport {
  ok: boolean;
  operations: DecodedPathPaymentOperation[];
  findings: PathPaymentFinding[];
  checkedIssuers: string[];
  issuerValidation: 'verified' | 'unavailable';
}

const MAX_PATH_LENGTH = 5;
const MAX_INT64 = 9_223_372_036_854_775_807n;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function integer(value: unknown, name: string, minimum = 0n, maximum = MAX_INT64): bigint {
  const text =
    typeof value === 'bigint'
      ? value.toString()
      : typeof value === 'number'
        ? String(value)
        : value;
  if (typeof text !== 'string' || !/^-?\d+$/.test(text)) {
    throw new Error(`${name} must be an integer string.`);
  }
  const parsed = BigInt(text);
  if (parsed < minimum || parsed > maximum) {
    throw new Error(`${name} is outside ${minimum}..${maximum}.`);
  }
  return parsed;
}

function assetCode(asset: xdr.Asset): string {
  const kind = asset.switch().name;
  if (kind === 'assetTypeNative') return 'native';
  if (kind !== 'assetTypeCreditAlphanum4' && kind !== 'assetTypeCreditAlphanum12') {
    throw new Error(`Unsupported path-payment asset discriminant "${kind}".`);
  }
  const value = asset.value() as xdr.AlphaNum4 | xdr.AlphaNum12;
  const codeBytes = value.assetCode();
  const end = codeBytes.indexOf(0);
  const code = codeBytes.subarray(0, end < 0 ? codeBytes.length : end).toString('ascii');
  const issuer = StrKey.encodeEd25519PublicKey(value.issuer().ed25519());
  return `${code}:${issuer}`;
}

function operationList(envelope: xdr.TransactionEnvelope): xdr.Operation[] {
  const type = envelope.switch().name;
  if (type === 'envelopeTypeTxV0') {
    return (envelope.value() as xdr.TransactionV0Envelope).tx().operations();
  }
  if (type === 'envelopeTypeTx') {
    return (envelope.value() as xdr.TransactionV1Envelope).tx().operations();
  }
  if (type === 'envelopeTypeTxFeeBump') {
    const feeBump = envelope.value() as xdr.FeeBumpTransactionEnvelope;
    const inner = feeBump.tx().innerTx();
    if (inner.switch().name === 'envelopeTypeTx') {
      return (inner.value() as xdr.TransactionV1Envelope).tx().operations();
    }
    throw new Error(`Unsupported fee-bump inner envelope "${inner.switch().name}".`);
  }
  throw new Error(`Unsupported transaction envelope "${type}".`);
}

function canonicalAsset(value: string): string {
  if (value === 'XLM' || value === 'TestXLM') return 'native';
  return value;
}

function registeredAssets(options: PathPaymentAuditOptions): Set<string> {
  const assets = new Set<string>();
  const addPair = (code: unknown, issuer: unknown): void => {
    if (typeof code === 'string' && typeof issuer === 'string') {
      assets.add(`${code}:${issuer}`);
    }
  };
  const addItem = (item: unknown): void => {
    if (typeof item === 'string') {
      assets.add(canonicalAsset(item));
      return;
    }
    if (isRecord(item)) {
      addPair(item.code ?? item.asset_code, item.issuer ?? item.ISSUER);
      if (typeof item.asset === 'string') assets.add(canonicalAsset(item.asset));
    }
  };
  for (const item of options.trustedAssets ?? []) addItem(item);
  const currencies = options.toml?.CURRENCIES;
  if (Array.isArray(currencies)) currencies.forEach(addItem);
  const tomlAssets = options.toml?.ASSETS;
  if (Array.isArray(tomlAssets)) tomlAssets.forEach(addItem);
  return assets;
}

function ceilDiv(numerator: bigint, denominator: bigint): bigint {
  return (numerator + denominator - 1n) / denominator;
}

function findQuote(
  quotes: PathPaymentQuoteSnapshot[],
  sourceAsset: string,
  destinationAsset: string,
): PathPaymentQuoteSnapshot | undefined {
  return quotes.find(
    (quote) =>
      canonicalAsset(quote.sourceAsset) === sourceAsset &&
      canonicalAsset(quote.destinationAsset) === destinationAsset,
  );
}

function simulate(
  operation: DecodedPathPaymentOperation,
  snapshots: PathPaymentSimulationInput,
): { simulation: PathPaymentSimulation; findings: PathPaymentFinding[] } {
  const findings: PathPaymentFinding[] = [];
  const route = operation.routeAssets;
  const quotes: PathPaymentQuoteSnapshot[] = [];
  for (let index = 0; index < route.length - 1; index++) {
    const quote = findQuote(snapshots.quotes, route[index] as string, route[index + 1] as string);
    if (!quote) {
      findings.push({
        code: 'path-payment/snapshot-missing',
        severity: 'error',
        operationIndex: operation.operationIndex,
        hopIndex: index,
        message: `No quote snapshot for hop ${route[index]} -> ${route[index + 1]}.`,
      });
      return {
        simulation: {
          feasible: false,
          direction:
            operation.kind === 'pathPaymentStrictSend' ? 'forward-floor' : 'reverse-ceiling',
          hops: [],
        },
        findings,
      };
    }
    quotes.push(quote);
  }

  const hops: PathPaymentHopSimulation[] = [];
  if (operation.kind === 'pathPaymentStrictSend') {
    let amount = BigInt(operation.sendAmountStroops as string);
    for (let index = 0; index < quotes.length; index++) {
      const quote = quotes[index] as PathPaymentQuoteSnapshot;
      const numerator = integer(quote.rateNumerator, 'quote rateNumerator', 1n);
      const denominator = integer(quote.rateDenominator, 'quote rateDenominator', 1n);
      const maxInput =
        quote.availableInputStroops === undefined
          ? undefined
          : integer(quote.availableInputStroops, 'availableInputStroops');
      const maxOutput =
        quote.availableOutputStroops === undefined
          ? undefined
          : integer(quote.availableOutputStroops, 'availableOutputStroops');
      const output = (amount * numerator) / denominator;
      if (
        (maxInput !== undefined && amount > maxInput) ||
        (maxOutput !== undefined && output > maxOutput)
      ) {
        findings.push({
          code: 'path-payment/liquidity-insufficient',
          severity: 'error',
          operationIndex: operation.operationIndex,
          hopIndex: index,
          message: `Snapshot liquidity is insufficient for hop ${route[index]} -> ${route[index + 1]}.`,
        });
      }
      if (output === 0n) {
        findings.push({
          code: 'path-payment/rounds-to-zero',
          severity: 'error',
          operationIndex: operation.operationIndex,
          hopIndex: index,
          message: `Hop ${route[index]} -> ${route[index + 1]} rounds the output down to zero stroops.`,
        });
      }
      hops.push({
        sourceAsset: route[index] as string,
        destinationAsset: route[index + 1] as string,
        inputStroops: amount.toString(),
        outputStroops: output.toString(),
        roundingLossNumerator: ((amount * numerator) % denominator).toString(),
      });
      amount = output;
    }
    const minimum = BigInt(operation.destinationMinimumStroops as string);
    if (amount < minimum) {
      findings.push({
        code: 'path-payment/dest-min-unreachable',
        severity: 'error',
        operationIndex: operation.operationIndex,
        message: `Simulated destination amount ${amount} stroops is below destMin ${minimum} stroops.`,
      });
    }
    return {
      simulation: {
        feasible: findings.length === 0,
        direction: 'forward-floor',
        hops,
        simulatedDestinationStroops: amount.toString(),
      },
      findings,
    };
  }

  let required = BigInt(operation.destinationAmountStroops as string);
  for (let index = quotes.length - 1; index >= 0; index--) {
    const quote = quotes[index] as PathPaymentQuoteSnapshot;
    const numerator = integer(quote.rateNumerator, 'quote rateNumerator', 1n);
    const denominator = integer(quote.rateDenominator, 'quote rateDenominator', 1n);
    const input = ceilDiv(required * denominator, numerator);
    const maxInput =
      quote.availableInputStroops === undefined
        ? undefined
        : integer(quote.availableInputStroops, 'availableInputStroops');
    const maxOutput =
      quote.availableOutputStroops === undefined
        ? undefined
        : integer(quote.availableOutputStroops, 'availableOutputStroops');
    if (
      (maxInput !== undefined && input > maxInput) ||
      (maxOutput !== undefined && required > maxOutput)
    ) {
      findings.push({
        code: 'path-payment/liquidity-insufficient',
        severity: 'error',
        operationIndex: operation.operationIndex,
        hopIndex: index,
        message: `Snapshot liquidity is insufficient for hop ${route[index]} -> ${route[index + 1]}.`,
      });
    }
    hops[index] = {
      sourceAsset: route[index] as string,
      destinationAsset: route[index + 1] as string,
      inputStroops: input.toString(),
      outputStroops: required.toString(),
      roundingLossNumerator: (input * numerator - required * denominator).toString(),
    };
    required = input;
  }
  const maximum = BigInt(operation.sendMaximumStroops as string);
  if (required > maximum) {
    findings.push({
      code: 'path-payment/send-max-exceeded',
      severity: 'error',
      operationIndex: operation.operationIndex,
      message: `Simulation requires ${required} stroops, exceeding sendMax ${maximum} stroops.`,
    });
  }
  return {
    simulation: {
      feasible: findings.length === 0,
      direction: 'reverse-ceiling',
      hops,
      requiredSendStroops: required.toString(),
    },
    findings,
  };
}

export class PathPaymentOpVerifier {
  audit(envelopeXdr: string, options: PathPaymentAuditOptions = {}): PathPaymentAuditReport {
    let envelope: xdr.TransactionEnvelope;
    try {
      envelope = xdr.TransactionEnvelope.fromXDR(envelopeXdr, 'base64');
    } catch (error) {
      throw new Error(
        `Invalid transaction envelope XDR: ${error instanceof Error ? error.message : String(error)}`,
        { cause: error },
      );
    }

    const operations: DecodedPathPaymentOperation[] = [];
    const findings: PathPaymentFinding[] = [];
    const transactionOperations = operationList(envelope);
    transactionOperations.forEach((operation, operationIndex) => {
      const body = operation.body();
      const kind = body.switch().name;
      if (kind !== 'pathPaymentStrictSend' && kind !== 'pathPaymentStrictReceive') return;
      const value = body.value() as xdr.PathPaymentStrictSendOp | xdr.PathPaymentStrictReceiveOp;
      const sendAsset = assetCode(value.sendAsset());
      const destinationAsset = assetCode(value.destAsset());
      const path = value.path().map((asset) => assetCode(asset));
      const routeAssets = [sendAsset, ...path, destinationAsset];
      const decoded: DecodedPathPaymentOperation = {
        operationIndex,
        kind,
        sendAsset,
        destination: encodeMuxedAccountToAddress(value.destination(), true),
        destinationAsset,
        intermediateAssets: path,
        routeAssets,
        ...(kind === 'pathPaymentStrictSend'
          ? {
              sendAmountStroops: (value as xdr.PathPaymentStrictSendOp).sendAmount().toString(),
              destinationMinimumStroops: (value as xdr.PathPaymentStrictSendOp)
                .destMin()
                .toString(),
            }
          : {
              sendMaximumStroops: (value as xdr.PathPaymentStrictReceiveOp).sendMax().toString(),
              destinationAmountStroops: (value as xdr.PathPaymentStrictReceiveOp)
                .destAmount()
                .toString(),
            }),
      };
      operations.push(decoded);

      if (path.length > MAX_PATH_LENGTH) {
        findings.push({
          code: 'path-payment/path-too-long',
          severity: 'error',
          operationIndex,
          message: `Path has ${path.length} intermediate assets; Stellar permits at most ${MAX_PATH_LENGTH}.`,
        });
      }
      const firstIndex = new Map<string, number>();
      if (path.length > 0 || sendAsset !== destinationAsset) {
        routeAssets.forEach((asset, index) => {
          const first = firstIndex.get(asset);
          if (first !== undefined) {
            findings.push({
              code: 'path-payment/circular-hop',
              severity: 'error',
              operationIndex,
              asset,
              hopIndex: index - 1,
              message: `Route revisits ${asset} at position ${index} (first seen at position ${first}).`,
            });
          } else {
            firstIndex.set(asset, index);
          }
        });
      }
      const seenHops = new Set<string>();
      for (let index = 0; index < routeAssets.length - 1; index++) {
        const pair = `${routeAssets[index]}->${routeAssets[index + 1]}`;
        if (seenHops.has(pair)) {
          findings.push({
            code: 'path-payment/duplicate-hop',
            severity: 'error',
            operationIndex,
            hopIndex: index,
            message: `Route repeats hop ${pair}.`,
          });
        }
        seenHops.add(pair);
      }
      if (
        kind === 'pathPaymentStrictSend' &&
        BigInt(decoded.destinationMinimumStroops as string) === 0n
      ) {
        findings.push({
          code: 'path-payment/zero-dest-min',
          severity: 'warning',
          operationIndex,
          message: 'Strict-send operation has destMin 0 and no destination slippage protection.',
        });
      }
      if (kind === 'pathPaymentStrictSend') {
        const sendAmount = BigInt(decoded.sendAmountStroops as string);
        const destMin = BigInt(decoded.destinationMinimumStroops as string);
        if (sendAmount <= 0n || destMin < 0n) {
          findings.push({
            code: 'path-payment/invalid-amount',
            severity: 'error',
            operationIndex,
            message: 'Strict-send sendAmount must be positive and destMin must not be negative.',
          });
        }
      }
      if (
        kind === 'pathPaymentStrictReceive' &&
        BigInt(decoded.sendMaximumStroops as string) === MAX_INT64
      ) {
        findings.push({
          code: 'path-payment/unbounded-send-max',
          severity: 'warning',
          operationIndex,
          message:
            'Strict-receive operation uses the maximum signed int64 sendMax, effectively removing its input bound.',
        });
      }
      if (kind === 'pathPaymentStrictReceive') {
        const sendMax = BigInt(decoded.sendMaximumStroops as string);
        const destAmount = BigInt(decoded.destinationAmountStroops as string);
        if (sendMax <= 0n || destAmount <= 0n) {
          findings.push({
            code: 'path-payment/invalid-amount',
            severity: 'error',
            operationIndex,
            message: 'Strict-receive sendMax and destAmount must both be positive.',
          });
        }
      }
      if (options.snapshots) {
        const result = simulate(decoded, options.snapshots);
        decoded.simulation = result.simulation;
        findings.push(...result.findings);
      }
    });

    const assets = new Set<string>();
    operations.forEach((operation) => operation.routeAssets.forEach((asset) => assets.add(asset)));
    const creditAssets = [...assets].filter((asset) => asset !== 'native');
    const registry = registeredAssets(options);
    const issuerValidation = options.toml || options.trustedAssets ? 'verified' : 'unavailable';
    if (creditAssets.length > 0 && issuerValidation === 'unavailable') {
      findings.push({
        code: 'path-payment/issuer-registry-missing',
        severity: 'warning',
        message:
          'No stellar.toml or trusted asset registry was provided; credit asset issuers could not be verified.',
      });
    } else {
      for (const asset of creditAssets) {
        if (!registry.has(asset)) {
          findings.push({
            code: 'path-payment/unknown-issuer',
            severity: 'error',
            asset,
            message: `Credit asset ${asset} is not present in stellar.toml or the trusted asset registry.`,
          });
        }
      }
    }

    return {
      ok: !findings.some((finding) => finding.severity === 'error'),
      operations,
      findings,
      checkedIssuers: creditAssets,
      issuerValidation,
    };
  }
}
