/**
 * The JSON ABI every language binding speaks, derived from `src/types.ts`.
 *
 * The Python, Go and Rust bindings never see TypeScript: they send a JSON
 * request into the WASI linter module and decode the JSON {@link LintResult}
 * it writes back. That makes the JSON shape — field names, which fields may be
 * absent, and the string values of each enum — the whole contract. This module
 * extracts that contract from the TypeScript source text and diffs a binding's
 * own type declarations against it, so a field added to `Diagnostic` fails the
 * parity suite until every binding learns about it.
 *
 * Everything here works on source text. Nothing imports Python, Go or Rust
 * tooling, so the parity checks run in the ordinary Vitest suite.
 *
 * @see ../../bindings/ABI.md
 */

/** A string-literal union from `src/types.ts`, e.g. `Severity`. */
export interface AbiEnum {
  name: string;
  values: string[];
}

/** One JSON key of an ABI struct. */
export interface AbiField {
  /** The JSON key, exactly as it appears on the wire. */
  name: string;
  /** `true` when the key may be absent from the JSON object. */
  optional: boolean;
  /** Declared type, as written in the source language. Informational. */
  type: string;
}

export interface AbiStruct {
  name: string;
  fields: AbiField[];
}

export interface AbiContract {
  enums: AbiEnum[];
  structs: AbiStruct[];
}

/** Interface fields that cannot cross the WASI boundary, with the reason. */
export interface AbiStructSpec {
  exclude?: Record<string, string>;
}

/** The enums that cross the ABI, in dependency order. */
export const ABI_ENUMS: readonly string[] = ['Severity', 'RuleCategory'];

/**
 * The interfaces that cross the ABI, in dependency order.
 *
 * `LintOptions` carries host-side machinery that a sandboxed WASI module has
 * no use for: plugin rule objects are functions, and the network flags need a
 * socket the sandbox deliberately does not have.
 */
export const ABI_STRUCTS: Readonly<Record<string, AbiStructSpec>> = {
  Position: {},
  Fix: {},
  Diagnostic: {},
  LintOptions: {
    exclude: {
      checkNetwork: 'network checks need sockets; the WASI module has none',
      followLinks: 'following CURRENCIES toml pointers needs a network transport',
      tls: 'observed by lintDomain on a live connection, never supplied by a caller',
      semanticRules: 'plugin rules are JavaScript functions and cannot be serialized',
    },
  },
  LintResult: {},
};

export type ParityFindingKind =
  | 'missing-type'
  | 'missing-field'
  | 'extra-field'
  | 'optionality'
  | 'missing-enum-value'
  | 'extra-enum-value'
  | 'binding-hygiene';

export interface ParityFinding {
  kind: ParityFindingKind;
  /** The TypeScript type name the finding is about. */
  type: string;
  /** The JSON key or enum value, when the finding is about one member. */
  member?: string;
  message: string;
}

export interface ParityReport {
  /** Which binding was checked, e.g. `python`. */
  binding: string;
  /** The binding source file that was parsed. */
  file: string;
  ok: boolean;
  findings: ParityFinding[];
}

export class BindingContractError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BindingContractError';
  }
}

/**
 * Blanks out `//` and `/* *\/` comments, keeping offsets and line breaks.
 *
 * TypeScript, Go and Rust share C-style comments. String contents are kept so
 * a `json:"..."` tag or an `https://` literal survives. In TypeScript `'`
 * opens a string; in Go and Rust it opens a one-character literal (`'x'`,
 * `'\n'`) or, in Rust, a lifetime (`'a`), neither of which can hide a comment.
 */
export function stripCComments(
  source: string,
  options: { singleQuote?: 'string' | 'char' } = {},
): string {
  const singleQuoteIsChar = options.singleQuote === 'char';
  let out = '';
  let quote: string | null = null;

  for (let i = 0; i < source.length; i++) {
    const char = source[i] as string;

    if (quote !== null) {
      out += char;
      if (char === '\\' && quote !== '`') {
        out += source[i + 1] ?? '';
        i++;
      } else if (char === quote) {
        quote = null;
      }
      continue;
    }

    if (char === "'" && singleQuoteIsChar) {
      const literal = /^'(?:\\[^']*|[^'\\])'/.exec(source.slice(i))?.[0] ?? char;
      out += literal;
      i += literal.length - 1;
      continue;
    }

    if (char === '"' || char === "'" || char === '`') {
      quote = char;
      out += char;
      continue;
    }

    if (char === '/' && source[i + 1] === '/') {
      while (i < source.length && source[i] !== '\n') {
        out += ' ';
        i++;
      }
      if (i < source.length) out += '\n';
      continue;
    }

    if (char === '/' && source[i + 1] === '*') {
      out += '  ';
      i += 2;
      while (i < source.length && !(source[i] === '*' && source[i + 1] === '/')) {
        out += source[i] === '\n' ? '\n' : ' ';
        i++;
      }
      out += '  ';
      i++;
      continue;
    }

    out += char;
  }

  return out;
}

/**
 * Returns the text between the brace at `open` and its partner.
 *
 * Assumes comments are already stripped. Returns `undefined` when the braces
 * never balance, which only happens on a truncated file.
 */
export function braceBody(source: string, open: number): string | undefined {
  let depth = 0;
  for (let i = open; i < source.length; i++) {
    const char = source[i];
    if (char === '{') depth++;
    else if (char === '}') {
      depth--;
      if (depth === 0) return source.slice(open + 1, i);
    }
  }
  return undefined;
}

/**
 * Splits on `separator` only where no bracket of any kind is open.
 *
 * `=>` and `->` are arrows, not closing angle brackets, so they never change
 * the depth.
 */
export function splitTopLevel(text: string, separator: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = '';
  let quote: string | null = null;

  for (let i = 0; i < text.length; i++) {
    const char = text[i] as string;

    if (quote !== null) {
      current += char;
      if (char === '\\') {
        current += text[i + 1] ?? '';
        i++;
      } else if (char === quote) quote = null;
      continue;
    }
    if (char === '"' || char === '`') {
      quote = char;
      current += char;
      continue;
    }

    const arrow = char === '>' && (text[i - 1] === '=' || text[i - 1] === '-');
    if ('{([<'.includes(char)) depth++;
    else if ('})]'.includes(char) || (char === '>' && !arrow)) depth--;

    if (char === separator && depth === 0) {
      parts.push(current);
      current = '';
      continue;
    }
    current += char;
  }
  parts.push(current);
  return parts.map((part) => part.trim()).filter((part) => part !== '');
}

/** `help_uri` → `helpUri`. */
export function snakeToCamel(name: string): string {
  return name.replace(/_([a-z0-9])/g, (_, letter: string) => letter.toUpperCase());
}

/** `helpUri` → `help_uri`. */
export function camelToSnake(name: string): string {
  return name.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`);
}

/** Every `export type X = 'a' | 'b'` whose members are all string literals. */
function parseTsEnums(code: string): Map<string, string[]> {
  const enums = new Map<string, string[]>();
  for (const match of code.matchAll(/export\s+type\s+(\w+)\s*=\s*([^;]+);/g)) {
    const [, name, body] = match as unknown as [string, string, string];
    const members = body
      .split('|')
      .map((member) => member.trim())
      .filter((member) => member !== '');
    const values = members.map((member) => /^'([^']*)'$/.exec(member)?.[1]);
    if (values.length > 0 && values.every((value) => value !== undefined)) {
      enums.set(name, values as string[]);
    }
  }
  return enums;
}

/** Every `export interface X { ... }`, reduced to its data members. */
function parseTsInterfaces(code: string): Map<string, AbiField[]> {
  const interfaces = new Map<string, AbiField[]>();
  for (const match of code.matchAll(/export\s+interface\s+(\w+)[^{]*\{/g)) {
    const name = match[1] as string;
    const open = (match.index as number) + match[0].length - 1;
    const body = braceBody(code, open) ?? '';
    const fields: AbiField[] = [];

    for (const member of splitTopLevel(body.replace(/\n/g, ' '), ';')) {
      // Methods and index signatures are not JSON keys.
      const field = /^(?:readonly\s+)?(\w+)(\?)?\s*:\s*([\s\S]+)$/.exec(member);
      if (field === null) continue;
      const [, key, question, type] = field as unknown as [string, string, string, string];
      fields.push({ name: key, optional: question === '?', type: type.trim() });
    }
    interfaces.set(name, fields);
  }
  return interfaces;
}

/**
 * Reads the JSON ABI out of the text of `src/types.ts`.
 *
 * Throws {@link BindingContractError} when a type the ABI depends on is gone,
 * because a parity report against half a contract would pass vacuously.
 */
export function buildAbiContract(typesSource: string): AbiContract {
  const code = stripCComments(typesSource);
  const enums = parseTsEnums(code);
  const interfaces = parseTsInterfaces(code);

  const contract: AbiContract = { enums: [], structs: [] };

  for (const name of ABI_ENUMS) {
    const values = enums.get(name);
    if (values === undefined) {
      throw new BindingContractError(`src/types.ts no longer declares the ${name} union.`);
    }
    contract.enums.push({ name, values });
  }

  for (const [name, spec] of Object.entries(ABI_STRUCTS)) {
    const fields = interfaces.get(name);
    if (fields === undefined) {
      throw new BindingContractError(`src/types.ts no longer declares the ${name} interface.`);
    }
    const exclude = spec.exclude ?? {};
    contract.structs.push({
      name,
      fields: fields.filter((field) => !(field.name in exclude)),
    });
  }

  return contract;
}

export interface CompareOptions {
  binding: string;
  file: string;
  /** TypeScript name → binding name, for types a binding names differently. */
  aliases?: Record<string, string>;
}

/** Diffs a binding's parsed types against the contract. */
export function compareContract(
  expected: AbiContract,
  actual: AbiContract,
  options: CompareOptions,
): ParityReport {
  const findings: ParityFinding[] = [];
  const aliases = options.aliases ?? {};
  const label = (name: string): string =>
    aliases[name] === undefined ? name : `${name} (${aliases[name]})`;

  for (const tsEnum of expected.enums) {
    const bindingName = aliases[tsEnum.name] ?? tsEnum.name;
    const found = actual.enums.find((candidate) => candidate.name === bindingName);
    if (found === undefined) {
      findings.push({
        kind: 'missing-type',
        type: tsEnum.name,
        message: `${options.binding} binding does not declare the ${label(tsEnum.name)} enum.`,
      });
      continue;
    }
    for (const value of tsEnum.values) {
      if (!found.values.includes(value)) {
        findings.push({
          kind: 'missing-enum-value',
          type: tsEnum.name,
          member: value,
          message: `${label(tsEnum.name)} is missing the "${value}" value.`,
        });
      }
    }
    for (const value of found.values) {
      if (!tsEnum.values.includes(value)) {
        findings.push({
          kind: 'extra-enum-value',
          type: tsEnum.name,
          member: value,
          message: `${label(tsEnum.name)} declares "${value}", which src/types.ts does not.`,
        });
      }
    }
  }

  for (const tsStruct of expected.structs) {
    const bindingName = aliases[tsStruct.name] ?? tsStruct.name;
    const found = actual.structs.find((candidate) => candidate.name === bindingName);
    if (found === undefined) {
      findings.push({
        kind: 'missing-type',
        type: tsStruct.name,
        message: `${options.binding} binding does not declare the ${label(tsStruct.name)} type.`,
      });
      continue;
    }

    for (const field of tsStruct.fields) {
      const match = found.fields.find((candidate) => candidate.name === field.name);
      if (match === undefined) {
        findings.push({
          kind: 'missing-field',
          type: tsStruct.name,
          member: field.name,
          message: `${label(tsStruct.name)} has no field serialized as "${field.name}".`,
        });
      } else if (match.optional !== field.optional) {
        findings.push({
          kind: 'optionality',
          type: tsStruct.name,
          member: field.name,
          message: `${label(tsStruct.name)}.${field.name} is ${
            match.optional ? 'optional' : 'required'
          } in the binding but ${field.optional ? 'optional' : 'required'} in src/types.ts.`,
        });
      }
    }
    for (const field of found.fields) {
      if (!tsStruct.fields.some((candidate) => candidate.name === field.name)) {
        findings.push({
          kind: 'extra-field',
          type: tsStruct.name,
          member: field.name,
          message: `${label(tsStruct.name)} serializes "${field.name}", which src/types.ts does not declare.`,
        });
      }
    }
  }

  return { binding: options.binding, file: options.file, ok: findings.length === 0, findings };
}

/** Merges extra hygiene findings into a report and recomputes `ok`. */
export function withFindings(report: ParityReport, extra: ParityFinding[]): ParityReport {
  const findings = [...report.findings, ...extra];
  return { ...report, findings, ok: findings.length === 0 };
}

function describe(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  return typeof value;
}

/**
 * Checks a decoded JSON value against one contract type.
 *
 * Returns human-readable problems; an empty array means the value is a valid
 * instance. Used by the round-trip tests to prove that what `lint()` emits and
 * what the golden fixture holds are both inside the ABI.
 */
export function validateAbiValue(
  contract: AbiContract,
  type: string,
  value: unknown,
  path = type,
): string[] {
  const text = type.replace(/^readonly\s+/, '').trim();

  if (text.endsWith('[]')) {
    if (!Array.isArray(value)) return [`${path}: expected array, got ${describe(value)}`];
    return value.flatMap((item, index) =>
      validateAbiValue(contract, text.slice(0, -2), item, `${path}[${index}]`),
    );
  }

  const record = /^Record<\s*(\w+)\s*,\s*([\s\S]+)>$/.exec(text);
  if (record !== null) {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      return [`${path}: expected object, got ${describe(value)}`];
    }
    const [, keyType, valueType] = record as unknown as [string, string, string];
    const keyEnum = contract.enums.find((candidate) => candidate.name === keyType);
    return Object.entries(value).flatMap(([key, item]) => {
      const problems =
        keyEnum !== undefined && !keyEnum.values.includes(key)
          ? [`${path}: "${key}" is not a ${keyType}`]
          : [];
      return [...problems, ...validateAbiValue(contract, valueType, item, `${path}.${key}`)];
    });
  }

  if (text === 'string' || text === 'number' || text === 'boolean') {
    return typeof value === text ? [] : [`${path}: expected ${text}, got ${describe(value)}`];
  }

  const abiEnum = contract.enums.find((candidate) => candidate.name === text);
  if (abiEnum !== undefined) {
    return typeof value === 'string' && abiEnum.values.includes(value)
      ? []
      : [`${path}: ${JSON.stringify(value)} is not a ${text}`];
  }

  const abiStruct = contract.structs.find((candidate) => candidate.name === text);
  if (abiStruct !== undefined) {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      return [`${path}: expected ${text} object, got ${describe(value)}`];
    }
    const object = value as Record<string, unknown>;
    const problems: string[] = [];
    for (const field of abiStruct.fields) {
      if (!(field.name in object)) {
        if (!field.optional) problems.push(`${path}: missing required "${field.name}"`);
        continue;
      }
      problems.push(
        ...validateAbiValue(contract, field.type, object[field.name], `${path}.${field.name}`),
      );
    }
    for (const key of Object.keys(object)) {
      if (!abiStruct.fields.some((field) => field.name === key)) {
        problems.push(`${path}: "${key}" is not part of the ${text} ABI`);
      }
    }
    return problems;
  }

  // Aliases outside the ABI (`RuleOverrides`, `StellarToml`) are opaque JSON.
  return [];
}
