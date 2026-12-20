/**
 * Soroban ScVal XDR nesting-depth and serialization-bomb DoS guard.
 *
 * Untrusted contract arguments and event payloads can carry deeply nested
 * `ScvVec`/`ScvMap` structures or huge map allocations. This module scans the
 * raw XDR bytes iteratively (explicit heap stack, no JS recursion) before
 * hydration, enforcing depth, node-count, and byte ceilings, canonical map-key
 * ordering, UTF-8 validity, symbol length, and canonical bool encoding.
 */
import type { Diagnostic } from '../types.js';

export const SCVAL_DEPTH_EXCEEDED_RULE = 'soroban/scval-depth-exceeded';
export const SCVAL_NODES_EXCEEDED_RULE = 'soroban/scval-nodes-exceeded';
export const SCVAL_BYTES_EXCEEDED_RULE = 'soroban/scval-bytes-exceeded';
export const SCVAL_MAP_ORDER_RULE = 'soroban/scval-map-key-order';
export const SCVAL_UTF8_RULE = 'soroban/scval-invalid-utf8';
export const SCVAL_SYMBOL_RULE = 'soroban/scval-symbol-too-long';
export const SCVAL_BOOL_RULE = 'soroban/scval-non-canonical-bool';
export const SCVAL_TRUNCATED_RULE = 'soroban/scval-truncated';

export type ScValFindingKind =
  | 'depth-exceeded'
  | 'nodes-exceeded'
  | 'bytes-exceeded'
  | 'map-key-order'
  | 'map-duplicate-key'
  | 'invalid-utf8'
  | 'symbol-too-long'
  | 'non-canonical-bool'
  | 'truncated';

export interface ScValFinding {
  kind: ScValFindingKind;
  offset: number;
  message: string;
}

export interface ScValScanOptions {
  maxDepth?: number;
  maxNodes?: number;
  maxBytes?: number;
  maxSymbolLength?: number;
}

export interface ScValScanResult {
  safe: boolean;
  findings: ScValFinding[];
  maxDepthSeen: number;
  nodeCount: number;
  bytes: number;
}

export class ScValDosError extends Error {
  readonly findings: ScValFinding[];

  constructor(findings: ScValFinding[]) {
    super(findings.map((finding) => finding.message).join('; '));
    this.name = 'ScValDosError';
    this.findings = findings;
  }
}

const DEFAULT_MAX_DEPTH = 32;
const DEFAULT_MAX_NODES = 10_000;
const DEFAULT_MAX_BYTES = 1_048_576;
const DEFAULT_MAX_SYMBOL_LENGTH = 32;

interface MapContext {
  previousKey?: Buffer;
  pendingKeyStart?: number;
}

type Task =
  | { kind: 'value'; depth: number; role?: 'map-key' | 'map-value'; map?: MapContext }
  | { kind: 'map-key-done'; map: MapContext; depth: number };

function readI32(bytes: Buffer, offset: number): { value: number; next: number } | undefined {
  if (offset + 4 > bytes.length) return undefined;
  return { value: bytes.readInt32BE(offset), next: offset + 4 };
}

function readLength(bytes: Buffer, offset: number): { value: number; next: number } | undefined {
  const value = readI32(bytes, offset);
  if (value === undefined) return undefined;
  if (value.value < 0) return undefined;
  return { value: value.value, next: value.next };
}

function pad4(length: number): number {
  return (4 - (length % 4)) % 4;
}

/**
 * Iterative scanner over raw `ScVal` XDR bytes. Never recurses, so hostile
 * 500-level nested vectors cannot overflow the Node.js call stack.
 */
export function scanScValXdr(
  input: string | Buffer,
  options: ScValScanOptions = {},
): ScValScanResult {
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxNodes = options.maxNodes ?? DEFAULT_MAX_NODES;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxSymbolLength = options.maxSymbolLength ?? DEFAULT_MAX_SYMBOL_LENGTH;

  let bytes: Buffer;
  try {
    bytes = typeof input === 'string' ? Buffer.from(input, 'base64') : input;
  } catch {
    return {
      safe: false,
      findings: [{ kind: 'truncated', offset: 0, message: 'Input is not valid base64 XDR.' }],
      maxDepthSeen: 0,
      nodeCount: 0,
      bytes: 0,
    };
  }

  const findings: ScValFinding[] = [];
  if (bytes.length > maxBytes) {
    findings.push({
      kind: 'bytes-exceeded',
      offset: 0,
      message: `ScVal payload is ${bytes.length} bytes, above the ${maxBytes}-byte ceiling`,
    });
    return { safe: false, findings, maxDepthSeen: 0, nodeCount: 0, bytes: bytes.length };
  }

  let offset = 0;
  let nodeCount = 0;
  let maxDepthSeen = 0;
  let aborted = false;
  const tasks: Task[] = [{ kind: 'value', depth: 0 }];

  const fail = (kind: ScValFindingKind, at: number, message: string): void => {
    findings.push({ kind, offset: at, message });
  };
  const truncated = (): void => {
    fail('truncated', offset, `ScVal XDR truncated at byte ${offset}`);
    aborted = true;
  };

  while (tasks.length > 0 && !aborted) {
    const task = tasks.pop() as Task;
    if (task.kind === 'map-key-done') {
      if (task.map.pendingKeyStart === undefined) continue;
      const keyBytes = bytes.subarray(task.map.pendingKeyStart, offset);
      const previous = task.map.previousKey;
      if (previous !== undefined) {
        const cmp = Buffer.compare(previous, keyBytes);
        if (cmp === 0) {
          fail(
            'map-duplicate-key',
            offset,
            'ScvMap contains duplicate keys; keys must be strictly ascending',
          );
        } else if (cmp > 0) {
          fail(
            'map-key-order',
            offset,
            'ScvMap keys are not in canonical strictly-ascending XDR order',
          );
        }
      }
      task.map.previousKey = Buffer.from(keyBytes);
      task.map.pendingKeyStart = undefined;
      continue;
    }

    const depth = task.depth;
    if (depth > maxDepthSeen) maxDepthSeen = depth;
    if (depth > maxDepth) {
      fail(
        'depth-exceeded',
        offset,
        `ScVal nesting depth ${depth} exceeds the configured limit ${maxDepth}`,
      );
      break;
    }
    nodeCount += 1;
    if (nodeCount > maxNodes) {
      fail('nodes-exceeded', offset, `ScVal node count exceeds the configured limit ${maxNodes}`);
      break;
    }

    if (task.role === 'map-key' && task.map !== undefined) {
      task.map.pendingKeyStart = offset;
    }

    const discrim = readI32(bytes, offset);
    if (discrim === undefined) {
      truncated();
      break;
    }
    offset = discrim.next;
    const startBody = offset;

    switch (discrim.value) {
      case 0: {
        // scvBool: canonical encodings are exactly 0 or 1.
        const value = readI32(bytes, offset);
        if (value === undefined) {
          truncated();
          break;
        }
        offset = value.next;
        if (value.value !== 0 && value.value !== 1) {
          fail(
            'non-canonical-bool',
            startBody,
            `ScvBool has non-canonical value ${value.value} (expected 0 or 1)`,
          );
        }
        break;
      }
      case 1: // scvVoid
        break;
      case 2: {
        // scvError: ScErrorType (4 bytes) + code/contractCode (4 bytes)
        if (offset + 8 > bytes.length) {
          truncated();
          break;
        }
        offset += 8;
        break;
      }
      case 3:
      case 4: {
        if (offset + 4 > bytes.length) {
          truncated();
          break;
        }
        offset += 4;
        break;
      }
      case 5:
      case 6:
      case 7:
      case 8: {
        if (offset + 8 > bytes.length) {
          truncated();
          break;
        }
        offset += 8;
        break;
      }
      case 9:
      case 10: {
        if (offset + 16 > bytes.length) {
          truncated();
          break;
        }
        offset += 16;
        break;
      }
      case 11:
      case 12: {
        if (offset + 32 > bytes.length) {
          truncated();
          break;
        }
        offset += 32;
        break;
      }
      case 13:
      case 14: {
        const len = readLength(bytes, offset);
        if (len === undefined) {
          truncated();
          break;
        }
        const dataStart = len.next;
        const dataEnd = dataStart + len.value;
        const next = dataEnd + pad4(len.value);
        if (next > bytes.length) {
          truncated();
          break;
        }
        if (discrim.value === 14) {
          const decoded = bytes.subarray(dataStart, dataEnd).toString('utf8');
          if (Buffer.from(decoded, 'utf8').length !== len.value || decoded.includes('\uFFFD')) {
            fail('invalid-utf8', dataStart, 'ScvString contains invalid UTF-8');
          }
        }
        offset = next;
        break;
      }
      case 15: {
        const len = readLength(bytes, offset);
        if (len === undefined) {
          truncated();
          break;
        }
        const dataStart = len.next;
        const dataEnd = dataStart + len.value;
        const next = dataEnd + pad4(len.value);
        if (next > bytes.length) {
          truncated();
          break;
        }
        if (len.value > maxSymbolLength) {
          fail(
            'symbol-too-long',
            startBody,
            `ScvSymbol length ${len.value} exceeds the ${maxSymbolLength}-character limit`,
          );
        }
        offset = next;
        break;
      }
      case 16: {
        // scvVec: length + elements.
        const len = readLength(bytes, offset);
        if (len === undefined) {
          truncated();
          break;
        }
        offset = len.next;
        for (let i = len.value - 1; i >= 0; i--) {
          tasks.push({ kind: 'value', depth: depth + 1 });
        }
        break;
      }
      case 17: {
        // scvMap: length + [key, value] pairs.
        const len = readLength(bytes, offset);
        if (len === undefined) {
          truncated();
          break;
        }
        offset = len.next;
        const map: MapContext = {};
        for (let i = len.value - 1; i >= 0; i--) {
          tasks.push({ kind: 'value', depth: depth + 1, role: 'map-value', map });
          tasks.push({ kind: 'map-key-done', map, depth });
          tasks.push({ kind: 'value', depth: depth + 1, role: 'map-key', map });
        }
        break;
      }
      case 18: {
        // scvAddress: ScAddress union.
        const tag = readI32(bytes, offset);
        if (tag === undefined) {
          truncated();
          break;
        }
        offset = tag.next;
        if (tag.value === 0) {
          // account: PublicKey union (4-byte type + 32 bytes).
          if (offset + 4 + 32 > bytes.length) {
            truncated();
            break;
          }
          offset += 36;
        } else if (tag.value === 1) {
          if (offset + 32 > bytes.length) {
            truncated();
            break;
          }
          offset += 32;
        } else {
          fail('truncated', offset, `Unknown ScAddress tag ${tag.value}`);
          aborted = true;
        }
        break;
      }
      case 20: // scvLedgerKeyContractInstance: no body
        break;
      case 21: {
        if (offset + 8 > bytes.length) {
          truncated();
          break;
        }
        offset += 8;
        break;
      }
      default: {
        // Struct-like variants (contract instance) are not hydrated by this
        // guard; stop scanning rather than risk misreading the layout.
        offset = bytes.length;
        break;
      }
    }
  }

  return {
    safe: findings.length === 0,
    findings,
    maxDepthSeen,
    nodeCount,
    bytes: bytes.length,
  };
}

/** Throws when the ScVal payload violates any guard ceiling. */
export function assertSafeScValXdr(
  input: string | Buffer,
  options: ScValScanOptions = {},
): ScValScanResult {
  const result = scanScValXdr(input, options);
  if (!result.safe) throw new ScValDosError(result.findings);
  return result;
}

export function isSafeScValXdr(input: string | Buffer, options: ScValScanOptions = {}): boolean {
  return scanScValXdr(input, options).safe;
}

export function scanResultDiagnostics(result: ScValScanResult): Diagnostic[] {
  return result.findings.map((finding) => ({
    rule:
      finding.kind === 'depth-exceeded'
        ? SCVAL_DEPTH_EXCEEDED_RULE
        : finding.kind === 'nodes-exceeded'
          ? SCVAL_NODES_EXCEEDED_RULE
          : finding.kind === 'bytes-exceeded'
            ? SCVAL_BYTES_EXCEEDED_RULE
            : finding.kind === 'invalid-utf8'
              ? SCVAL_UTF8_RULE
              : finding.kind === 'symbol-too-long'
                ? SCVAL_SYMBOL_RULE
                : finding.kind === 'non-canonical-bool'
                  ? SCVAL_BOOL_RULE
                  : finding.kind === 'truncated'
                    ? SCVAL_TRUNCATED_RULE
                    : SCVAL_MAP_ORDER_RULE,
    severity: 'error',
    category: 'security',
    message: finding.message,
    suggestion: 'Reject the payload or raise the guard ceiling only for trusted input.',
  }));
}

/** Factory producing a reusable guard function for untrusted XDR inputs. */
export function createScValGuard(
  options: ScValScanOptions = {},
): (input: string | Buffer) => ScValScanResult {
  return (input) => scanScValXdr(input, options);
}

export class ScValDosGuard {
  private readonly options: ScValScanOptions;

  constructor(options: ScValScanOptions = {}) {
    this.options = options;
  }

  scan(input: string | Buffer): ScValScanResult {
    return scanScValXdr(input, this.options);
  }

  assertSafe(input: string | Buffer): ScValScanResult {
    return assertSafeScValXdr(input, this.options);
  }
}
