/**
 * SEP-50 Soroban non-fungible token interface conformance and metadata URI
 * auditor.
 *
 * SEP-50 defines the `NonFungibleToken` interface (`balance`, `owner_of`,
 * `approve`, `approve_for_all`, `get_approved`, `is_approved_for_all`,
 * `transfer`, `transfer_from`, `name`, `symbol`, `token_uri`) plus the
 * standard event topic layouts. Wallets and marketplaces rely on `u32` token
 * IDs and on indexed address topics, so a conforming contract must use those
 * exact widths and topic schemas.
 *
 * Core SEP-50 gaps are reported as errors. Optional extensions (Enumerable,
 * Consecutive, Burnable, Royalties) are only audited when the contract starts
 * to implement them, and any gap there is a warning.
 *
 * Metadata is audited only when a URL is supplied (`--metadata-url`). The
 * auditor accepts `https://` and `ipfs://` URIs (resolved through a gateway),
 * checks reachability, parses the JSON, and verifies the required `name`,
 * `description`, `image` and `attributes` fields.
 *
 * CLI: stellar-toml-lint verify-sep50 --wasm <file.wasm> [--metadata-url <url>]
 */
import type { Diagnostic, Rule, RuleOverrides, Severity } from '../types.js';
import {
  decodeContractSpec,
  describeSpecType,
  emptyContractSpec,
  findFunction,
  sameSpecType,
  type ContractSpec,
  type SpecType,
} from './contractSpec.js';
import { errorMessage, fetchWithTimeout, isRecord, severityFor } from './verifierSupport.js';

export const SEP50_HELP =
  'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0050.md';

export const SEP50_RULES = {
  invalidWasm: 'sep50/invalid-wasm',
  specUnreadable: 'sep50/spec-unreadable',
  missingFunction: 'sep50/missing-function',
  typeMismatch: 'sep50/type-mismatch',
  tokenIdWidth: 'sep50/non-standard-token-id-width',
  missingEvent: 'sep50/missing-event',
  eventSchema: 'sep50/event-schema',
  extensionIncomplete: 'sep50/extension-incomplete',
  metadataUrlInvalid: 'sep50/metadata-url-invalid',
  metadataUnreachable: 'sep50/metadata-unreachable',
  metadataInvalidJson: 'sep50/metadata-invalid-json',
  metadataMissingField: 'sep50/metadata-missing-field',
  metadataInvalidField: 'sep50/metadata-invalid-field',
} as const;

const prim = (name: string): SpecType => ({ kind: 'primitive', name });
const addr = (): SpecType => prim('address');
const u32 = (): SpecType => prim('u32');
const opt = (of: SpecType): SpecType => ({ kind: 'option', of });

/** A required SEP-50 function and its expected signature. */
export interface Sep50FunctionSpec {
  name: string;
  inputs: { name: string; type: SpecType }[];
  outputs: SpecType[];
}

/** The eleven functions every SEP-50 NFT contract must export. */
export const SEP50_CORE_FUNCTIONS: readonly Sep50FunctionSpec[] = [
  { name: 'balance', inputs: [{ name: 'owner', type: addr() }], outputs: [u32()] },
  { name: 'owner_of', inputs: [{ name: 'token_id', type: u32() }], outputs: [addr()] },
  {
    name: 'transfer',
    inputs: [
      { name: 'from', type: addr() },
      { name: 'to', type: addr() },
      { name: 'token_id', type: u32() },
    ],
    outputs: [],
  },
  {
    name: 'transfer_from',
    inputs: [
      { name: 'spender', type: addr() },
      { name: 'from', type: addr() },
      { name: 'to', type: addr() },
      { name: 'token_id', type: u32() },
    ],
    outputs: [],
  },
  {
    name: 'approve',
    inputs: [
      { name: 'approver', type: addr() },
      { name: 'approved', type: addr() },
      { name: 'token_id', type: u32() },
      { name: 'live_until_ledger', type: u32() },
    ],
    outputs: [],
  },
  {
    name: 'approve_for_all',
    inputs: [
      { name: 'owner', type: addr() },
      { name: 'operator', type: addr() },
      { name: 'live_until_ledger', type: u32() },
    ],
    outputs: [],
  },
  {
    name: 'get_approved',
    inputs: [{ name: 'token_id', type: u32() }],
    outputs: [opt(addr())],
  },
  {
    name: 'is_approved_for_all',
    inputs: [
      { name: 'owner', type: addr() },
      { name: 'operator', type: addr() },
    ],
    outputs: [prim('bool')],
  },
  { name: 'name', inputs: [], outputs: [prim('string')] },
  { name: 'symbol', inputs: [], outputs: [prim('string')] },
  { name: 'token_uri', inputs: [{ name: 'token_id', type: u32() }], outputs: [prim('string')] },
];

/** Standard SEP-50 events and the parameters that must be indexed as topics. */
export const SEP50_CORE_EVENTS: readonly { name: string; topicParams: readonly string[] }[] = [
  { name: 'transfer', topicParams: ['from', 'to'] },
  { name: 'mint', topicParams: ['to'] },
  { name: 'approve', topicParams: ['owner', 'token_id'] },
  { name: 'burn', topicParams: ['from'] },
];

export interface Sep50ExtensionSpec {
  name: 'Enumerable' | 'Consecutive' | 'Burnable' | 'Royalties';
  /** Function-name groups; each group is satisfied when any alternative exists. */
  required: readonly (readonly string[])[];
  /** Function names that mark the extension as used. */
  triggers: readonly string[];
}

export const SEP50_EXTENSIONS: readonly Sep50ExtensionSpec[] = [
  {
    name: 'Enumerable',
    required: [['total_supply'], ['token_by_index'], ['token_by_owner', 'tokens_by_owner']],
    triggers: ['total_supply', 'token_by_index', 'token_by_owner', 'tokens_by_owner'],
  },
  {
    name: 'Consecutive',
    required: [['next_token_id'], ['mint_consecutive']],
    triggers: ['next_token_id', 'mint_consecutive'],
  },
  {
    name: 'Burnable',
    required: [['burn'], ['burn_from']],
    triggers: ['burn', 'burn_from'],
  },
  {
    name: 'Royalties',
    required: [['royalty_info', 'get_royalty']],
    triggers: ['royalty_info', 'get_royalty', 'royalty', 'set_default_royalty'],
  },
];

export const REQUIRED_METADATA_FIELDS = ['name', 'description', 'image', 'attributes'] as const;

export interface Sep50Options {
  rules?: RuleOverrides;
  timeoutMs?: number;
  /** Gateway used to resolve ipfs:// URIs. Default https://ipfs.io/ipfs/. */
  ipfsGateway?: string;
  metadataUrl?: string;
}

export interface Sep50FunctionCheck {
  name: string;
  present: boolean;
  valid: boolean;
}

export interface Sep50ExtensionCheck {
  name: Sep50ExtensionSpec['name'];
  present: boolean;
  missing: string[];
}

export interface Sep50MetadataError {
  rule: string;
  severity: 'error' | 'warning';
  message: string;
  field?: string;
}

export interface Sep50MetadataReport {
  /** The URI as supplied. */
  url: string;
  /** The https URL actually fetched, after ipfs:// resolution. */
  resolvedUrl?: string;
  reachable: boolean;
  fields: Record<string, unknown>;
  errors: Sep50MetadataError[];
  ok: boolean;
}

export interface Sep50AuditResult {
  diagnostics: Diagnostic[];
  functions: Sep50FunctionCheck[];
  extensions: Sep50ExtensionCheck[];
  metadata?: Sep50MetadataReport;
  /** No error-severity diagnostic. */
  ok: boolean;
}

type Push = (
  rule: string,
  fallback: Severity,
  message: string,
  path: string,
  suggestion: string,
) => void;

function isIntegerPrimitive(type: SpecType): boolean {
  return type.kind === 'primitive' && /^[iu](?:8|16|32|64|128|256)$/.test(type.name);
}

function outputsMatch(expected: readonly SpecType[], actual: readonly SpecType[]): boolean {
  if (expected.length === 0) {
    return (
      actual.length === 0 ||
      (actual.length === 1 && actual[0]?.kind === 'primitive' && actual[0].name === 'void')
    );
  }
  return (
    expected.length === actual.length &&
    expected.every((type, index) => sameSpecType(type, actual[index] as SpecType))
  );
}

function describeOutputs(outputs: readonly SpecType[]): string {
  return outputs.map(describeSpecType).join(', ') || '()';
}

function checkFunction(
  spec: ContractSpec,
  expected: Sep50FunctionSpec,
  push: Push,
): Sep50FunctionCheck {
  const fn = findFunction(spec, expected.name);
  if (fn === undefined) {
    push(
      SEP50_RULES.missingFunction,
      'error',
      `Contract spec is missing the SEP-50 function ${expected.name}`,
      'contractspecv0',
      `Export ${expected.name} with the SEP-50 signature.`,
    );
    return { name: expected.name, present: false, valid: false };
  }
  let valid = true;
  if (fn.inputs.length !== expected.inputs.length) {
    valid = false;
    push(
      SEP50_RULES.typeMismatch,
      'error',
      `${expected.name} takes ${fn.inputs.length} argument(s); SEP-50 requires ${expected.inputs.length}`,
      `contractspecv0.${expected.name}`,
      `Use the SEP-50 ${expected.name} signature.`,
    );
  } else {
    expected.inputs.forEach((expectedInput, index) => {
      const actualInput = fn.inputs[index];
      const actualType = actualInput?.type as SpecType;
      if (!sameSpecType(actualType, expectedInput.type)) {
        valid = false;
        if (
          expectedInput.type.kind === 'primitive' &&
          expectedInput.type.name === 'u32' &&
          isIntegerPrimitive(actualType)
        ) {
          push(
            SEP50_RULES.tokenIdWidth,
            'error',
            `${expected.name} argument ${expectedInput.name} uses ${describeSpecType(actualType)}; SEP-50 requires u32 token IDs`,
            `contractspecv0.${expected.name}`,
            'Use u32 for token_id and balance values so wallets can decode them.',
          );
        } else {
          push(
            SEP50_RULES.typeMismatch,
            'error',
            `${expected.name} argument ${actualInput?.name ?? index + 1} is ${describeSpecType(actualType)}; SEP-50 requires ${describeSpecType(expectedInput.type)}`,
            `contractspecv0.${expected.name}`,
            `Change the argument type to ${describeSpecType(expectedInput.type)}.`,
          );
        }
      }
    });
  }
  if (!outputsMatch(expected.outputs, fn.outputs)) {
    valid = false;
    push(
      SEP50_RULES.typeMismatch,
      'error',
      `${expected.name} returns ${describeOutputs(fn.outputs)}; SEP-50 requires ${describeOutputs(expected.outputs)}`,
      `contractspecv0.${expected.name}`,
      `Return ${describeOutputs(expected.outputs)} from ${expected.name}.`,
    );
  }
  return { name: expected.name, present: true, valid };
}

function checkEvents(spec: ContractSpec, push: Push): void {
  for (const required of SEP50_CORE_EVENTS) {
    const event = spec.events.find((candidate) => candidate.name.toLowerCase() === required.name);
    if (event === undefined) {
      push(
        SEP50_RULES.missingEvent,
        'error',
        `Contract spec does not declare the standard SEP-50 "${required.name}" event`,
        'contractspecv0',
        `Add a #[contractevent] for ${required.name} with topics [${required.name}, ${required.topicParams.join(', ')}].`,
      );
      continue;
    }
    const hasTopic =
      event.prefixTopics.length > 0 || event.params.some((param) => param.location === 'topic');
    if (!hasTopic) {
      push(
        SEP50_RULES.eventSchema,
        'error',
        `The ${required.name} event has no topic parameters, so indexers cannot filter on it`,
        'contractspecv0',
        `Mark ${required.topicParams.join(' and ')} as #[topic].`,
      );
      continue;
    }
    for (const topicParam of required.topicParams) {
      const param = event.params.find((candidate) => candidate.name === topicParam);
      if (param !== undefined && param.location !== 'topic') {
        push(
          SEP50_RULES.eventSchema,
          'error',
          `The ${required.name} event carries ${topicParam} in data instead of a topic`,
          'contractspecv0',
          `Mark ${topicParam} as #[topic] so the standard topic layout is preserved.`,
        );
      }
    }
  }
}

function checkExtensions(spec: ContractSpec): Sep50ExtensionCheck[] {
  const names = new Set(spec.functions.map((fn) => fn.name));
  const checks: Sep50ExtensionCheck[] = [];
  for (const extension of SEP50_EXTENSIONS) {
    const present = extension.triggers.some((name) => names.has(name));
    if (!present) {
      checks.push({ name: extension.name, present: false, missing: [] });
      continue;
    }
    const missing: string[] = [];
    for (const group of extension.required) {
      if (!group.some((name) => names.has(name))) {
        missing.push(group[0] as string);
      }
    }
    checks.push({ name: extension.name, present: true, missing });
  }
  return checks;
}

function resolveMetadataUri(
  uri: string,
  ipfsGateway: string,
): { resolved?: string; error?: string } {
  const trimmed = uri.trim();
  if (trimmed.length === 0) return { error: 'metadata URL is empty' };
  if (trimmed.startsWith('ipfs://')) {
    const path = trimmed.slice('ipfs://'.length).replace(/^ipfs\//, '');
    if (path.length === 0) return { error: 'ipfs URI has no content identifier' };
    const gateway = ipfsGateway.endsWith('/') ? ipfsGateway : `${ipfsGateway}/`;
    return { resolved: `${gateway}${path}` };
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return { error: 'metadata URL is not a valid URI' };
  }
  if (url.protocol !== 'https:') {
    return { error: `metadata URL uses ${url.protocol}; only https:// and ipfs:// are accepted` };
  }
  return { resolved: url.toString() };
}

export class Sep50NftAuditor {
  constructor(
    private readonly fetchImpl: typeof fetch = fetch,
    private readonly options: Sep50Options = {},
  ) {}

  /** Audits the SEP-50 interface and standard events of a WASM binary. */
  auditSpec(wasm: Uint8Array): Sep50AuditResult {
    const diagnostics: Diagnostic[] = [];
    const push = this.reporter(diagnostics);
    const { functions, extensions } = this.checkSpec(wasm, push);
    return {
      diagnostics,
      functions,
      extensions,
      ok: diagnostics.every((diagnostic) => diagnostic.severity !== 'error'),
    };
  }

  /** Audits the interface and, when given, the resolved metadata JSON. */
  async audit(wasm: Uint8Array, metadataUrl?: string): Promise<Sep50AuditResult> {
    const diagnostics: Diagnostic[] = [];
    const push = this.reporter(diagnostics);
    const { functions, extensions } = this.checkSpec(wasm, push);
    const target = metadataUrl ?? this.options.metadataUrl;
    let metadata: Sep50MetadataReport | undefined;
    if (target !== undefined) {
      metadata = await this.auditMetadata(target);
      for (const problem of metadata.errors) {
        push(
          problem.rule,
          problem.severity,
          problem.message,
          problem.field !== undefined ? `metadata.${problem.field}` : 'metadata',
          'Fix the token_uri metadata payload or the URL that serves it.',
        );
      }
    }
    return {
      diagnostics,
      functions,
      extensions,
      ...(metadata === undefined ? {} : { metadata }),
      ok: diagnostics.every((diagnostic) => diagnostic.severity !== 'error'),
    };
  }

  /** Fetches and validates one `token_uri` JSON payload. */
  async auditMetadata(url: string): Promise<Sep50MetadataReport> {
    const errors: Sep50MetadataError[] = [];
    const fields: Record<string, unknown> = {};
    const gateway = this.options.ipfsGateway ?? 'https://ipfs.io/ipfs/';
    const resolved = resolveMetadataUri(url, gateway);
    if (resolved.error !== undefined || resolved.resolved === undefined) {
      errors.push({
        rule: SEP50_RULES.metadataUrlInvalid,
        severity: 'error',
        message: resolved.error ?? 'metadata URL is invalid',
      });
      return { url, reachable: false, fields, errors, ok: false };
    }
    const resolvedUrl = resolved.resolved;
    let response: Response;
    try {
      response = await fetchWithTimeout(
        this.fetchImpl,
        resolvedUrl,
        {},
        this.options.timeoutMs ?? 5000,
      );
    } catch (error) {
      errors.push({
        rule: SEP50_RULES.metadataUnreachable,
        severity: 'error',
        message: `Could not fetch metadata ${resolvedUrl}: ${errorMessage(error)}`,
      });
      return { url, resolvedUrl, reachable: false, fields, errors, ok: false };
    }
    if (!response.ok) {
      errors.push({
        rule: SEP50_RULES.metadataUnreachable,
        severity: 'error',
        message: `Metadata ${resolvedUrl} returned HTTP ${response.status}`,
      });
      return { url, resolvedUrl, reachable: false, fields, errors, ok: false };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(await response.text()) as unknown;
    } catch (error) {
      errors.push({
        rule: SEP50_RULES.metadataInvalidJson,
        severity: 'error',
        message: `Metadata ${resolvedUrl} is not valid JSON: ${errorMessage(error)}`,
      });
      return { url, resolvedUrl, reachable: true, fields, errors, ok: false };
    }
    if (!isRecord(parsed)) {
      errors.push({
        rule: SEP50_RULES.metadataInvalidJson,
        severity: 'error',
        message: 'Metadata JSON must be an object',
      });
      return { url, resolvedUrl, reachable: true, fields, errors, ok: false };
    }
    for (const field of REQUIRED_METADATA_FIELDS) fields[field] = parsed[field];
    for (const field of REQUIRED_METADATA_FIELDS) {
      const value = parsed[field];
      if (value === undefined) {
        errors.push({
          rule: SEP50_RULES.metadataMissingField,
          severity: 'error',
          message: `Metadata is missing required field "${field}"`,
          field,
        });
        continue;
      }
      if (field === 'attributes') {
        if (!Array.isArray(value)) {
          errors.push({
            rule: SEP50_RULES.metadataInvalidField,
            severity: 'error',
            message: 'Metadata field "attributes" must be an array',
            field,
          });
        } else if (value.some((item) => !isRecord(item))) {
          errors.push({
            rule: SEP50_RULES.metadataInvalidField,
            severity: 'error',
            message: 'Every metadata attribute must be an object',
            field,
          });
        }
      } else {
        if (typeof value !== 'string' || value.trim().length === 0) {
          errors.push({
            rule: SEP50_RULES.metadataInvalidField,
            severity: 'error',
            message: `Metadata field "${field}" must be a non-empty string`,
            field,
          });
        } else if (
          field === 'image' &&
          !/^(?:https?:\/\/|ipfs:\/\/|ar:\/\/|data:)/i.test(value.trim())
        ) {
          errors.push({
            rule: SEP50_RULES.metadataInvalidField,
            severity: 'warning',
            message: 'Metadata field "image" is not an https, ipfs, ar or data URI',
            field,
          });
        }
      }
    }
    return {
      url,
      resolvedUrl,
      reachable: true,
      fields,
      errors,
      ok: errors.every((problem) => problem.severity !== 'error'),
    };
  }

  private reporter(diagnostics: Diagnostic[]): Push {
    return (rule, fallback, message, path, suggestion) => {
      const severity = severityFor(rule, fallback, this.options.rules);
      if (severity === undefined) return;
      diagnostics.push({
        rule,
        severity,
        category: 'security',
        message,
        path,
        helpUri: SEP50_HELP,
        suggestion,
      });
    };
  }

  private checkSpec(
    wasm: Uint8Array,
    push: Push,
  ): { functions: Sep50FunctionCheck[]; extensions: Sep50ExtensionCheck[] } {
    const decoded = decodeContractSpec(wasm);
    if (decoded.error !== undefined) {
      push(
        decoded.error.startsWith('not a readable WebAssembly module')
          ? SEP50_RULES.invalidWasm
          : SEP50_RULES.specUnreadable,
        'error',
        `Cannot audit the SEP-50 interface: ${decoded.error}`,
        'contractspecv0',
        'Pass a readable Soroban contract .wasm that carries a contractspecv0 section.',
      );
      return { functions: [], extensions: [] };
    }
    const spec: ContractSpec = decoded.spec ?? emptyContractSpec();
    const functions = SEP50_CORE_FUNCTIONS.map((expected) => checkFunction(spec, expected, push));
    checkEvents(spec, push);
    const extensions = checkExtensions(spec);
    for (const extension of extensions) {
      if (!extension.present || extension.missing.length === 0) continue;
      push(
        SEP50_RULES.extensionIncomplete,
        'warning',
        `The ${extension.name} extension appears to be used but is missing ${extension.missing.join(', ')}`,
        'contractspecv0',
        `Complete the ${extension.name} extension or remove its partial functions.`,
      );
    }
    return { functions, extensions };
  }
}

/** Convenience wrapper used by the CLI. */
export async function auditSep50Nft(
  wasm: Uint8Array,
  fetchImpl: typeof fetch = fetch,
  options: Sep50Options = {},
): Promise<Sep50AuditResult> {
  return new Sep50NftAuditor(fetchImpl, options).audit(wasm, options.metadataUrl);
}

/** Plain-text report for the CLI. */
export function renderSep50Report(result: Sep50AuditResult): string {
  const lines = ['SEP-50 NFT conformance check', ''];
  const present = result.functions.filter((fn) => fn.present && fn.valid).length;
  lines.push(`  core functions: ${present}/${result.functions.length} conforming`);
  const missing = result.functions.filter((fn) => !fn.present).map((fn) => fn.name);
  if (missing.length > 0) lines.push(`  missing: ${missing.join(', ')}`);
  for (const extension of result.extensions) {
    if (!extension.present) continue;
    lines.push(
      `  extension ${extension.name}: ${extension.missing.length === 0 ? 'complete' : `missing ${extension.missing.join(', ')}`}`,
    );
  }
  if (result.metadata !== undefined) {
    lines.push(
      `  metadata: ${result.metadata.resolvedUrl ?? result.metadata.url} (${result.metadata.reachable ? 'reachable' : 'unreachable'})`,
    );
  }
  for (const diagnostic of result.diagnostics) {
    lines.push(
      '',
      `${diagnostic.severity}  ${diagnostic.message}  [${diagnostic.rule}]`,
      `  ${diagnostic.suggestion ?? ''}`,
    );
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

export const sep50Rules: Rule[] = [
  def(SEP50_RULES.invalidWasm, 'The contract file must be a well-formed WebAssembly module'),
  def(SEP50_RULES.specUnreadable, 'The contract must carry a readable contractspecv0 section'),
  def(SEP50_RULES.missingFunction, 'A SEP-50 NFT contract must export every core function'),
  def(SEP50_RULES.typeMismatch, 'SEP-50 function signatures must match the standard'),
  def(SEP50_RULES.tokenIdWidth, 'SEP-50 token IDs and balances must use u32'),
  def(SEP50_RULES.missingEvent, 'A SEP-50 NFT contract must declare its standard events'),
  def(SEP50_RULES.eventSchema, 'SEP-50 events must index their standard topic parameters'),
  def(SEP50_RULES.extensionIncomplete, 'Optional SEP-50 extensions must be complete when used'),
  def(SEP50_RULES.metadataUrlInvalid, 'token_uri must resolve from an https:// or ipfs:// URI'),
  def(SEP50_RULES.metadataUnreachable, 'token_uri metadata must be reachable'),
  def(SEP50_RULES.metadataInvalidJson, 'token_uri metadata must be a JSON object'),
  def(
    SEP50_RULES.metadataMissingField,
    'token_uri metadata must include name, description, image and attributes',
  ),
  def(
    SEP50_RULES.metadataInvalidField,
    'token_uri metadata fields must have the standard types and URI schemes',
  ),
];

export const sep50RuleIds: readonly string[] = sep50Rules.map((rule) => rule.id);
