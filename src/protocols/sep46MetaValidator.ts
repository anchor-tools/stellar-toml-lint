/**
 * SEP-46 contract meta validator (`verify-sep46 --wasm <file.wasm>`).
 *
 * SEP-46 stores key/value metadata in one or more `contractmetav0` custom
 * sections of a Soroban contract's WASM, as a bare stream of `SCMetaEntry`
 * XDR values. Sections with that name are read as one, in file order. SEP-46
 * itself defines no keys. `home_domain` and `source_repo` come from SEP-55,
 * which is what lets a wallet trace a deployed contract back to an
 * organisation's `stellar.toml` and its source. `rsver` and `rssdkver` are
 * written by the Rust SDK.
 *
 * Everything here is offline except the ownership check: given a contract id,
 * it fetches the `stellar.toml` of the claimed domain and looks for that id
 * there, which proves the link from both directions.
 *
 * Only sections named exactly `contractmetav0` are read. `contractenvmetav0`
 * (host compatibility) and `contractspecv0` (the interface) are different
 * formats and are never decoded as metadata.
 */

import type { Diagnostic, Rule, RuleOverrides, Severity } from '../types.js';
import { contractIdsOf } from '../rules/currencies.js';
import { errorMessage, fetchStellarToml, severityFor } from './verifierSupport.js';

const INVALID_WASM_RULE = 'sep46/invalid-wasm';
const MISSING_SECTION_RULE = 'sep46/missing-contractmeta';
const MALFORMED_RULE = 'sep46/malformed-entry';
const DUPLICATE_RULE = 'sep46/duplicate-key';
const HOME_DOMAIN_RULE = 'sep46/invalid-home-domain';
const SOURCE_REPO_RULE = 'sep46/invalid-source-repo';
const VERSION_RULE = 'sep46/invalid-version';
const MISSING_KEY_RULE = 'sep46/missing-recommended-key';
const MISMATCH_RULE = 'sep46/home-domain-mismatch';
const NOT_LISTED_RULE = 'sep46/contract-not-listed';
const TOML_RULE = 'sep46/toml-unavailable';

const SEP46 = 'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0046.md';
const SEP55 = 'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0055.md';

/** The custom section SEP-46 metadata lives in. */
export const CONTRACT_META_SECTION = 'contractmetav0';

/** Keys whose absence leaves the contract untraceable (SEP-55). */
export const RECOMMENDED_META_KEYS: readonly string[] = ['home_domain', 'source_repo'];

/** Keys where two different values make the contract's origin ambiguous. */
const IDENTITY_KEYS = new Set(RECOMMENDED_META_KEYS);

const SEMVER =
  '(?:0|[1-9]\\d*)\\.(?:0|[1-9]\\d*)\\.(?:0|[1-9]\\d*)' +
  '(?:-[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?';
/** `rsver` is the rustc version, `rssdkver` the SDK version plus `#<git revision>`. */
const VERSION_FORMATS: Record<string, RegExp> = {
  rsver: new RegExp(`^${SEMVER}$`),
  rssdkver: new RegExp(`^${SEMVER}(?:#\\S+)?$`),
};

/** A bare host name: labels of letters, digits and hyphens, no scheme, port or path. */
const DOMAIN =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/i;
/** SEP-55's own form, `github:<user>/<repo>`. */
const GITHUB_REPO = /^github:[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]+$/;

/** The module is not well-formed WASM, so no section can be trusted. */
export class WasmSectionError extends Error {
  constructor(
    message: string,
    readonly offset: number,
  ) {
    super(message);
    this.name = 'WasmSectionError';
  }
}

/** One decoded `SCMetaV0` entry, with where it was found. */
export interface ContractMetaEntry {
  key: string;
  val: string;
  /** 0-based index among the `contractmetav0` sections. */
  section: number;
  /** Byte offset of the entry inside its section. */
  offset: number;
}

export interface DecodedMetaSection {
  entries: Omit<ContractMetaEntry, 'section'>[];
  /** Set when the stream stops being valid XDR; entries before it are kept. */
  error?: { offset: number; reason: string };
}

export type Sep46Ownership = 'proven' | 'contradicted' | 'unproven';

export interface Sep46Options {
  rules?: RuleOverrides;
  /** The domain the contract should belong to. Default: its own `home_domain`. */
  domain?: string;
  /** The deployed contract id, to look up in that domain's `stellar.toml`. */
  contractId?: string;
  timeoutMs?: number;
}

export interface Sep46Result {
  diagnostics: Diagnostic[];
  /** Number of `contractmetav0` sections found. */
  sections: number;
  entries: ContractMetaEntry[];
  ownership: Sep46Ownership;
  /** No error-severity diagnostic. */
  ok: boolean;
}

/** Reads an unsigned 32-bit LEB128, the integer encoding WASM uses for sizes. */
function readU32(bytes: Uint8Array, offset: number): { value: number; next: number } {
  let value = 0;
  for (let i = 0; ; i++) {
    const pos = offset + i;
    if (pos >= bytes.length) {
      throw new WasmSectionError('an integer runs past the end of the module', offset);
    }
    const byte = bytes[pos] as number;
    // The fifth byte holds the top 4 bits only; more would overflow 32 bits.
    if (i === 4 && byte > 0x0f) {
      throw new WasmSectionError('an integer is too large for 32 bits', offset);
    }
    value += (byte & 0x7f) * 2 ** (7 * i);
    if ((byte & 0x80) === 0) return { value, next: pos + 1 };
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/**
 * The payloads of every custom section called exactly `name`, in file order.
 * Throws {@link WasmSectionError} when the module itself is malformed.
 */
export function customSections(wasm: Uint8Array, name: string): Uint8Array[] {
  const header = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  if (wasm.length < 8 || header.slice(0, 4).some((byte, i) => wasm[i] !== byte)) {
    throw new WasmSectionError('not a WebAssembly module (no \\0asm header)', 0);
  }
  if (header.slice(4).some((byte, i) => wasm[4 + i] !== byte)) {
    throw new WasmSectionError('unsupported WebAssembly version', 4);
  }
  const wanted = new TextEncoder().encode(name);
  const found: Uint8Array[] = [];
  let pos = 8;
  while (pos < wasm.length) {
    const id = wasm[pos] as number;
    const size = readU32(wasm, pos + 1);
    const end = size.next + size.value;
    if (end > wasm.length) {
      throw new WasmSectionError(`section ${id} at offset ${pos} runs past the end`, pos);
    }
    if (id === 0) {
      const nameLength = readU32(wasm, size.next);
      const nameEnd = nameLength.next + nameLength.value;
      if (nameEnd > end) {
        throw new WasmSectionError(`custom section name at offset ${pos} runs past it`, pos);
      }
      if (sameBytes(wasm.subarray(nameLength.next, nameEnd), wanted)) {
        found.push(wasm.subarray(nameEnd, end));
      }
    }
    pos = end;
  }
  return found;
}

const utf8 = new TextDecoder('utf-8', { fatal: true });

/** Reads an XDR `string<>`: a big-endian length, the bytes, zero padding to 4. */
function readXdrString(
  section: Uint8Array,
  view: DataView,
  pos: number,
  field: string,
): { value: string; next: number } | { reason: string } {
  if (pos + 4 > section.length) return { reason: `the ${field} length is cut off` };
  const length = view.getUint32(pos);
  const start = pos + 4;
  const padded = start + length + ((4 - (length % 4)) % 4);
  if (padded > section.length) {
    return { reason: `the ${field} of ${length} bytes runs past the end of the section` };
  }
  for (let i = start + length; i < padded; i++) {
    if (section[i] !== 0) return { reason: `the ${field} has non-zero XDR padding` };
  }
  try {
    return { value: utf8.decode(section.subarray(start, start + length)), next: padded };
  } catch {
    return { reason: `the ${field} is not valid UTF-8` };
  }
}

/**
 * Decodes one section's `SCMetaEntry` stream. The stream has no framing, so
 * the first malformed entry ends it: nothing after it can be located. SEP-46
 * says an entry should not span sections, so each section is decoded alone.
 */
export function decodeMetaSection(section: Uint8Array): DecodedMetaSection {
  const view = new DataView(section.buffer, section.byteOffset, section.byteLength);
  const entries: DecodedMetaSection['entries'] = [];
  let pos = 0;
  while (pos < section.length) {
    const offset = pos;
    if (pos + 4 > section.length) {
      return { entries, error: { offset, reason: 'the entry is cut off before its kind' } };
    }
    const kind = view.getInt32(pos);
    if (kind !== 0) {
      return {
        entries,
        error: { offset, reason: `unknown SCMetaKind ${kind}; only SC_META_V0 (0) exists` },
      };
    }
    const key = readXdrString(section, view, pos + 4, 'key');
    if ('reason' in key) return { entries, error: { offset, reason: key.reason } };
    const val = readXdrString(section, view, key.next, 'value');
    if ('reason' in val) return { entries, error: { offset, reason: val.reason } };
    entries.push({ key: key.value, val: val.value, offset });
    pos = val.next;
  }
  return { entries };
}

/** A `source_repo` SEP-55 can resolve: `github:<user>/<repo>` or an https repository URL. */
export function isValidSourceRepo(value: string): boolean {
  if (GITHUB_REPO.test(value)) return true;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  const segments = url.pathname.split('/').filter((s) => s !== '');
  return (
    url.protocol === 'https:' && url.username === '' && url.password === '' && segments.length >= 2
  );
}

/** A `home_domain` value as SEP-55 requires it: a bare domain, no scheme or path. */
export function isBareDomain(value: string): boolean {
  return DOMAIN.test(value);
}

/** The host a user-supplied domain names, lowercased, scheme and path dropped. */
function hostOf(domain: string): string {
  return new URL(domain.includes('://') ? domain : `https://${domain}`).hostname.toLowerCase();
}

export class Sep46ContractMetaValidator {
  constructor(
    private readonly fetchImpl: typeof fetch = fetch,
    private readonly options: Sep46Options = {},
  ) {}

  async validate(wasm: Uint8Array): Promise<Sep46Result> {
    const diagnostics: Diagnostic[] = [];
    const push = (
      rule: string,
      fallback: Severity,
      message: string,
      path: string,
      suggestion: string,
      helpUri = SEP46,
    ): void => {
      const severity = severityFor(rule, fallback, this.options.rules);
      if (severity === undefined) return;
      diagnostics.push({
        rule,
        severity,
        category: 'security',
        message,
        path,
        helpUri,
        suggestion,
      });
    };
    const entries: ContractMetaEntry[] = [];
    const finish = (sections: number, ownership: Sep46Ownership): Sep46Result => ({
      diagnostics,
      sections,
      entries,
      ownership,
      ok: diagnostics.every((d) => d.severity !== 'error'),
    });

    let sections: Uint8Array[];
    try {
      sections = customSections(wasm, CONTRACT_META_SECTION);
    } catch (error) {
      const e = error as WasmSectionError;
      push(
        INVALID_WASM_RULE,
        'error',
        `The file is not a readable WebAssembly module: ${e.message} (offset ${e.offset})`,
        'wasm',
        'Pass the .wasm file that stellar contract build produced.',
      );
      return finish(0, 'unproven');
    }
    if (sections.length === 0) {
      push(
        MISSING_SECTION_RULE,
        'warning',
        `The contract has no ${CONTRACT_META_SECTION} section, so nothing links it to a domain or its source`,
        CONTRACT_META_SECTION,
        'Build with --meta home_domain=<domain> --meta source_repo=github:<user>/<repo>.',
        SEP55,
      );
      return finish(0, 'unproven');
    }

    sections.forEach((bytes, section) => {
      const decoded = decodeMetaSection(bytes);
      entries.push(...decoded.entries.map((e) => ({ ...e, section })));
      if (decoded.error) {
        push(
          MALFORMED_RULE,
          'error',
          `${CONTRACT_META_SECTION} section ${section} is not valid SCMetaEntry XDR at byte ${decoded.error.offset}: ${decoded.error.reason}`,
          `${CONTRACT_META_SECTION}[${section}]`,
          'Rebuild the contract; metadata written by the SDK or stellar-cli is always well-formed.',
        );
      }
    });

    const byKey = new Map<string, string[]>();
    for (const { key, val } of entries) byKey.set(key, [...(byKey.get(key) ?? []), val]);
    const path = (key: string): string => `${CONTRACT_META_SECTION}.${key}`;

    for (const [key, values] of byKey) {
      if (values.length < 2) continue;
      const distinct = [...new Set(values)];
      const conflicting = distinct.length > 1;
      push(
        DUPLICATE_RULE,
        conflicting && IDENTITY_KEYS.has(key) ? 'error' : 'warning',
        conflicting
          ? `Key "${key}" appears ${values.length} times with different values: ${distinct.map((v) => JSON.stringify(v)).join(', ')}`
          : `Key "${key}" appears ${values.length} times`,
        path(key),
        `Set "${key}" once; readers disagree on which copy wins.`,
      );
    }

    const homeDomains = [...new Set(byKey.get('home_domain') ?? [])];
    for (const value of homeDomains) {
      if (isBareDomain(value)) continue;
      push(
        HOME_DOMAIN_RULE,
        'error',
        `home_domain ${JSON.stringify(value)} is not a bare domain name`,
        path('home_domain'),
        'Use only the domain that serves stellar.toml, e.g. example.com, with no scheme or path.',
        SEP55,
      );
    }
    for (const value of new Set(byKey.get('source_repo') ?? [])) {
      if (isValidSourceRepo(value)) continue;
      push(
        SOURCE_REPO_RULE,
        'error',
        `source_repo ${JSON.stringify(value)} is not github:<user>/<repo> or an https repository URL`,
        path('source_repo'),
        'Use github:<user>/<repo> as SEP-55 defines, or https://<host>/<owner>/<repo>.',
        SEP55,
      );
    }
    for (const [key, format] of Object.entries(VERSION_FORMATS)) {
      for (const value of new Set(byKey.get(key) ?? [])) {
        if (format.test(value)) continue;
        push(
          VERSION_RULE,
          'warning',
          `${key} ${JSON.stringify(value)} is not a semantic version`,
          path(key),
          `Let the Soroban SDK write ${key}; it records the exact toolchain version.`,
        );
      }
    }
    for (const key of RECOMMENDED_META_KEYS) {
      if (byKey.has(key)) continue;
      push(
        MISSING_KEY_RULE,
        'warning',
        `The contract metadata has no ${key}`,
        path(key),
        `Build with --meta ${key}=${key === 'home_domain' ? '<domain>' : 'github:<user>/<repo>'}.`,
        SEP55,
      );
    }

    return finish(sections.length, await this.ownership(homeDomains, push));
  }

  /** Checks the domain claim and, with a contract id, the domain's own stellar.toml. */
  private async ownership(
    homeDomains: string[],
    push: (
      rule: string,
      fallback: Severity,
      message: string,
      path: string,
      suggestion: string,
      helpUri?: string,
    ) => void,
  ): Promise<Sep46Ownership> {
    const claimed = homeDomains.filter(isBareDomain).map((d) => d.toLowerCase());
    const expected = this.options.domain === undefined ? undefined : hostOf(this.options.domain);
    if (expected !== undefined && claimed.length > 0 && !claimed.includes(expected)) {
      push(
        MISMATCH_RULE,
        'error',
        `home_domain ${claimed.join(', ')} does not match ${expected}`,
        `${CONTRACT_META_SECTION}.home_domain`,
        `Rebuild with --meta home_domain=${expected}, or check that this is the right contract.`,
        SEP55,
      );
      return 'contradicted';
    }

    // Proof needs both halves: the contract names a domain, and that
    // domain's stellar.toml names the contract.
    const { contractId } = this.options;
    if (contractId === undefined || claimed.length === 0) return 'unproven';
    const tomlDomain = expected ?? (claimed[0] as string);
    let doc: Record<string, unknown>;
    try {
      doc = await fetchStellarToml(tomlDomain, this.fetchImpl, this.options.timeoutMs);
    } catch (error) {
      push(
        TOML_RULE,
        'warning',
        `Could not read the stellar.toml of ${tomlDomain} (${errorMessage(error)}), so ownership is unproven`,
        `${CONTRACT_META_SECTION}.home_domain`,
        `Make sure https://${tomlDomain}/.well-known/stellar.toml is published.`,
        SEP55,
      );
      return 'unproven';
    }
    const listed =
      contractIdsOf(doc).some((c) => c.id === contractId) ||
      doc.WEB_AUTH_CONTRACT_ID === contractId;
    if (listed) return 'proven';
    push(
      NOT_LISTED_RULE,
      'error',
      `${contractId} claims home_domain ${tomlDomain}, but that domain's stellar.toml does not list it`,
      `${CONTRACT_META_SECTION}.home_domain`,
      `Add the contract to ${tomlDomain}'s stellar.toml ([[CURRENCIES]] contract), or fix home_domain.`,
      SEP55,
    );
    return 'contradicted';
  }
}

/** Validates the `contractmetav0` metadata of a WASM binary. */
export async function validateSep46ContractMeta(
  wasm: Uint8Array,
  fetchImpl: typeof fetch = fetch,
  options: Sep46Options = {},
): Promise<Sep46Result> {
  return new Sep46ContractMetaValidator(fetchImpl, options).validate(wasm);
}

/** Plain-text report for the CLI. */
export function renderSep46Report(result: Sep46Result): string {
  const lines = [`SEP-46 ${CONTRACT_META_SECTION} check`, ''];
  lines.push(`  ${result.sections} section(s), ${result.entries.length} entr(ies)`);
  for (const e of result.entries) lines.push(`  ${e.key} = ${JSON.stringify(e.val)}`);
  lines.push(`  ownership: ${result.ownership}`);
  for (const d of result.diagnostics) {
    lines.push('', `${d.severity}  ${d.message}  [${d.rule}]`, `  ${d.suggestion ?? ''}`);
  }
  lines.push('', result.ok ? 'OK' : 'FAILED');
  return `${lines.join('\n')}\n`;
}

const def = (id: string, description: string): Rule => ({
  id,
  category: 'security',
  severity: 'warning',
  description,
  run() {},
});

export const sep46Rules: Rule[] = [
  def(INVALID_WASM_RULE, 'The contract file must be a well-formed WebAssembly module'),
  def(MISSING_SECTION_RULE, 'Contracts should carry a contractmetav0 section (SEP-46)'),
  def(MALFORMED_RULE, 'contractmetav0 must be a stream of valid SCMetaEntry XDR'),
  def(DUPLICATE_RULE, 'Each contract meta key should appear once'),
  def(HOME_DOMAIN_RULE, 'home_domain must be a bare domain name (SEP-55)'),
  def(SOURCE_REPO_RULE, 'source_repo must be github:<user>/<repo> or an https repository URL'),
  def(VERSION_RULE, 'rsver and rssdkver must be semantic versions'),
  def(MISSING_KEY_RULE, 'Contracts should declare home_domain and source_repo (SEP-55)'),
  def(MISMATCH_RULE, 'home_domain must match the domain the contract is checked against'),
  def(NOT_LISTED_RULE, "The home_domain's stellar.toml must list the contract"),
  def(TOML_RULE, "The home_domain's stellar.toml must be readable to prove ownership"),
];

export const sep46RuleIds: readonly string[] = sep46Rules.map((r) => r.id);
