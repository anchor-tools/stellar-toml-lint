/**
 * Soroban contract storage key-prefix collision and namespace isolation
 * analyzer.
 *
 * Soroban keeps a flat key-value space per durability (`Instance`, `Persistent`,
 * `Temporary`). Two modules that write the same key bytes silently overwrite
 * each other, and an upgraded contract that reuses a `DataKey` enum
 * discriminant for a different variant corrupts live state. This analyzer
 * serializes keys with exact XDR bytes, detects collisions per storage kind,
 * flags raw primitive keys and oversized keys, and compares contract key
 * schemas between versions.
 */
import { cereal, xdr } from '@stellar/stellar-base';
import type { Diagnostic } from '../types.js';

export type StorageNamespace = 'instance' | 'persistent' | 'temporary';

export interface StorageKeyEntry {
  /** The `ScVal` key, or its base64 XDR encoding. */
  key: xdr.ScVal | string;
  storage?: StorageNamespace;
  /** Logical name of the key (e.g. enum variant or module prefix). */
  label?: string;
  module?: string;
}

export interface StorageLayoutEntry {
  keyXdr: string;
  keyType: string;
  bytes: number;
  labels: string[];
  modules: string[];
}

export interface StorageKeyFinding {
  kind: 'collision' | 'duplicate' | 'raw-primitive' | 'oversized';
  storage: StorageNamespace;
  keyXdr: string;
  bytes: number;
  labels: string[];
  message: string;
}

export interface StorageAnalysis {
  layout: Record<StorageNamespace, StorageLayoutEntry[]>;
  findings: StorageKeyFinding[];
  clean: boolean;
}

export interface StorageNamespaceAnalyzerOptions {
  /** Keys larger than this many XDR bytes are flagged as oversized. */
  maxKeyBytes?: number;
}

const DEFAULT_MAX_KEY_BYTES = 200;

export function toScVal(key: xdr.ScVal | string): xdr.ScVal {
  return typeof key === 'string' ? xdr.ScVal.fromXDR(key, 'base64') : key;
}

/** Serializes an `ScVal` key to its canonical base64 XDR bytes. */
export function scValKeyXdr(key: xdr.ScVal | string): string {
  return toScVal(key).toXDR('base64');
}

function keyTypeName(key: xdr.ScVal): string {
  return key.switch().name;
}

function isRawPrimitive(key: xdr.ScVal): boolean {
  switch (key.switch().name) {
    case 'scvU32':
    case 'scvI32':
    case 'scvU64':
    case 'scvI64':
    case 'scvU128':
    case 'scvI128':
    case 'scvSymbol':
    case 'scvString':
    case 'scvBytes':
      return true;
    default:
      return false;
  }
}

function isRawSymbolOrPrimitive(key: xdr.ScVal): boolean {
  // A namespaced enum key is an ScVal::Vec with a tag first. Raw symbols and
  // bare integers are not namespaced.
  return isRawPrimitive(key);
}

/** Scans a parseable set of keys; recognizes key-layout descriptors. */
export class StorageNamespaceAnalyzer {
  private readonly maxKeyBytes: number;

  constructor(options: StorageNamespaceAnalyzerOptions = {}) {
    this.maxKeyBytes = options.maxKeyBytes ?? DEFAULT_MAX_KEY_BYTES;
  }

  /** Analyzes a list of storage keys for collisions, raw keys and bloat. */
  analyze(entries: readonly StorageKeyEntry[]): StorageAnalysis {
    const layout: Record<StorageNamespace, StorageLayoutEntry[]> = {
      instance: [],
      persistent: [],
      temporary: [],
    };
    const findings: StorageKeyFinding[] = [];
    const seen = new Map<string, StorageLayoutEntry>();

    for (const entry of entries) {
      let value: xdr.ScVal;
      try {
        value = toScVal(entry.key);
      } catch {
        continue;
      }
      const storage = entry.storage ?? 'persistent';
      const keyXdr = value.toXDR('base64');
      const bytes = Buffer.from(keyXdr, 'base64').length;
      const label = entry.label ?? entry.module ?? keyXdr;
      const groupKey = `${storage}:${keyXdr}`;
      let layoutEntry = seen.get(groupKey);
      if (layoutEntry === undefined) {
        layoutEntry = {
          keyXdr,
          keyType: keyTypeName(value),
          bytes,
          labels: [label],
          modules: entry.module !== undefined ? [entry.module] : [],
        };
        seen.set(groupKey, layoutEntry);
        layout[storage].push(layoutEntry);

        if (isRawSymbolOrPrimitive(value)) {
          findings.push({
            kind: 'raw-primitive',
            storage,
            keyXdr,
            bytes,
            labels: [label],
            message: `Storage key ${label} is a bare ${keyTypeName(value)} without a namespaced enum wrapper`,
          });
        }
        if (bytes > this.maxKeyBytes) {
          findings.push({
            kind: 'oversized',
            storage,
            keyXdr,
            bytes,
            labels: [label],
            message: `Storage key ${label} is ${bytes} bytes, above the ${this.maxKeyBytes}-byte budget`,
          });
        }
      } else {
        const hasDifferentLabel = layoutEntry.labels.some((existing) => existing !== label);
        if (hasDifferentLabel) {
          if (!layoutEntry.labels.includes(label)) layoutEntry.labels.push(label);
          findings.push({
            kind: 'collision',
            storage,
            keyXdr,
            bytes,
            labels: [...layoutEntry.labels],
            message: `Storage keys ${layoutEntry.labels.join(' and ')} collide on ${storage} with identical XDR bytes`,
          });
        } else {
          findings.push({
            kind: 'duplicate',
            storage,
            keyXdr,
            bytes,
            labels: [label],
            message: `Storage key ${label} is duplicated on ${storage}`,
          });
        }
        if (entry.module !== undefined && !layoutEntry.modules.includes(entry.module)) {
          layoutEntry.modules.push(entry.module);
        }
      }
    }

    return { layout, findings, clean: findings.length === 0 };
  }

  /**
   * Analyzes contract spec enum variants as if each variant were a storage key.
   * Variants are serialized by their discriminant to find duplicate tags.
   */
  analyzeSpec(specs: readonly EnumSpec[]): StorageAnalysis {
    const entries: StorageKeyEntry[] = [];
    for (const spec of specs) {
      for (const variant of spec.variants) {
        entries.push({
          key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(spec.name), xdr.ScVal.scvU32(variant.value)]),
          storage: 'persistent',
          label: `${spec.name}::${variant.name}`,
          module: spec.name,
        });
      }
    }
    const analysis = this.analyze(entries);
    // Discriminant collisions within one enum also count even if variant names
    // differ; the XDR-tag key above already makes the tag itself visible.
    for (const spec of specs) {
      const byValue = new Map<number, string[]>();
      for (const variant of spec.variants) {
        const list = byValue.get(variant.value) ?? [];
        list.push(variant.name);
        byValue.set(variant.value, list);
      }
      for (const [value, names] of byValue) {
        if (names.length > 1) {
          analysis.findings.push({
            kind: 'collision',
            storage: 'persistent',
            keyXdr: xdr.ScVal.scvVec([
              xdr.ScVal.scvSymbol(spec.name),
              xdr.ScVal.scvU32(value),
            ]).toXDR('base64'),
            bytes: 0,
            labels: names,
            message: `Enum ${spec.name} assigns discriminant ${value} to multiple variants: ${names.join(', ')}`,
          });
        }
      }
    }
    analysis.clean = analysis.findings.length === 0;
    return analysis;
  }
}

export interface EnumSpec {
  name: string;
  variants: { name: string; value: number }[];
}

export interface SchemaDiff {
  added: string[];
  removed: string[];
  renamed: string[];
  collisions: { discriminant: number; name: string; variant: string }[];
}

export interface StorageLayoutDiff {
  contractId?: string;
  collisions: { discriminant: number; v1Name?: string; v2Name?: string }[];
  added: string[];
  removed: string[];
  renamed: { from: string; to: string; discriminant: number }[];
  compatible: boolean;
}

export function parseKeyEnumSpecs(wasm: Buffer): EnumSpec[] {
  const section = wasmCustomSection(wasm, 'contractspecv0');
  if (section === undefined) return [];
  try {
    const reader = new cereal.XdrReader(section);
    const specs: EnumSpec[] = [];
    while (!reader.eof) {
      const entry = xdr.ScSpecEntry.read(reader as unknown as Buffer);
      const kind = entry.switch().name;
      if (kind === 'scSpecEntryUdtEnumV0') {
        const udt = entry.udtEnumV0();
        specs.push({
          name: udt.name().toString(),
          variants: udt.cases().map((item) => ({
            name: item.name().toString(),
            value: item.value(),
          })),
        });
      }
    }
    return specs;
  } catch {
    return [];
  }
}

function wasmCustomSection(wasm: Buffer, name: string): Buffer | undefined {
  const readLeb128 = (offset: number): { value: number; next: number } | undefined => {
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
  if (wasm.length < 8 || wasm.readUInt32BE(0) !== 0x0061736d) return undefined;
  let pos = 8;
  while (pos < wasm.length) {
    const id = wasm[pos] as number;
    const size = readLeb128(pos + 1);
    if (size === undefined) return undefined;
    const start = size.next;
    const end = start + size.value;
    if (end > wasm.length) return undefined;
    if (id === 0) {
      const nameLength = readLeb128(start);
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

/**
 * Compares key enum schemas across contract versions. A variant that keeps a
 * discriminant but changes its name is a collision: v1 state would be read as
 * a different variant after the upgrade.
 */
export function compareEnumSpecs(
  v1: readonly EnumSpec[],
  v2: readonly EnumSpec[],
): StorageLayoutDiff {
  const collisions: { discriminant: number; v1Name?: string; v2Name?: string }[] = [];
  const renamed: { from: string; to: string; discriminant: number }[] = [];
  const added: string[] = [];
  const removed: string[] = [];
  const byName = new Map(v1.map((spec) => [spec.name, spec]));
  const v2Names = new Map(v2.map((spec) => [spec.name, spec]));

  for (const spec2 of v2) {
    const spec1 = byName.get(spec2.name);
    if (spec1 === undefined) {
      added.push(spec2.name);
      continue;
    }
    const v1ByValue = new Map(spec1.variants.map((v) => [v.value, v]));
    const v2ByValue = new Map(spec2.variants.map((v) => [v.value, v]));
    for (const [value, variant2] of v2ByValue) {
      const variant1 = v1ByValue.get(value);
      if (variant1 === undefined) {
        added.push(`${spec2.name}::${variant2.name}`);
      } else if (variant1.name !== variant2.name) {
        collisions.push({ discriminant: value, v1Name: variant1.name, v2Name: variant2.name });
        renamed.push({ from: variant1.name, to: variant2.name, discriminant: value });
      }
    }
    for (const [value, variant1] of v1ByValue) {
      if (!v2ByValue.has(value)) removed.push(`${spec1.name}::${variant1.name}`);
    }
  }
  for (const spec1 of v1) {
    if (!v2Names.has(spec1.name)) removed.push(spec1.name);
  }

  return {
    collisions,
    added,
    removed,
    renamed,
    compatible: collisions.length === 0 && removed.length === 0,
  };
}

export function analyzeEntryKeys(
  entries: readonly StorageKeyEntry[],
  options: StorageNamespaceAnalyzerOptions = {},
): { analysis: StorageAnalysis; diagnostics: Diagnostic[] } {
  const analysis = new StorageNamespaceAnalyzer(options).analyze(entries);
  const diagnostics: Diagnostic[] = analysis.findings.map((finding) => ({
    rule: `soroban/storage-key-${finding.kind}`,
    severity:
      finding.kind === 'raw-primitive' || finding.kind === 'oversized' ? 'warning' : 'error',
    category: 'network',
    message: finding.message,
    suggestion:
      finding.kind === 'collision'
        ? 'Namespace each module key under a distinct enum variant or prefix and run an upgrade layout check.'
        : finding.kind === 'raw-primitive'
          ? 'Wrap the key in a namespaced DataKey enum instead of a bare primitive or symbol.'
          : finding.kind === 'oversized'
            ? 'Shorten the key or split the value to keep storage rent bounded.'
            : 'Remove the duplicate key entry.',
  }));
  return { analysis, diagnostics };
}

export function analyzeWasmStorageKeys(wasm: Buffer): StorageAnalysis {
  return new StorageNamespaceAnalyzer().analyzeSpec(parseKeyEnumSpecs(wasm));
}

export function compareWasmStorageLayouts(v1: Buffer, v2: Buffer): StorageLayoutDiff {
  return compareEnumSpecs(parseKeyEnumSpecs(v1), parseKeyEnumSpecs(v2));
}
