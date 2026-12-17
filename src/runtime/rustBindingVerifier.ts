/**
 * Rust binding parity: checks that `bindings/rust/src/types.rs` serializes to
 * the same JSON ABI as `src/types.ts`.
 *
 * Wire names follow serde: a field- or variant-level `#[serde(rename = "...")]`
 * wins, otherwise the container's `rename_all` is applied to the Rust
 * identifier. A field may be absent from the JSON when it is an `Option<_>` or
 * carries `#[serde(default)]`. The TypeScript `LintResult` is called
 * `LintReport` on the Rust side.
 *
 * The verifier reads source text only; the suite needs no `rustc` or `cargo`.
 */
import { parse as parseToml } from 'smol-toml';
import {
  braceBody,
  buildAbiContract,
  compareContract,
  splitTopLevel,
  stripCComments,
  withFindings,
  type AbiContract,
  type ParityFinding,
  type ParityReport,
} from './bindingContract.js';

export const RUST_TYPES_PATH = 'bindings/rust/src/types.rs';

/** TypeScript name → Rust name, where they differ. */
export const RUST_ALIASES: Readonly<Record<string, string>> = { LintResult: 'LintReport' };

/** Derives every ABI type must carry. */
export const REQUIRED_DERIVES: readonly string[] = [
  'Debug',
  'Clone',
  'Serialize',
  'Deserialize',
  'PartialEq',
  'Eq',
];

export interface RustItem {
  kind: 'struct' | 'enum';
  name: string;
  derives: string[];
  renameAll?: string;
  members: { ident: string; json: string; optional: boolean; type: string }[];
}

/** Splits `foo_bar` or `FooBar` into lower-case words. */
function words(ident: string): string[] {
  return ident
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .split('_')
    .filter((word) => word !== '')
    .map((word) => word.toLowerCase());
}

/** Applies a serde `rename_all` rule to a Rust identifier. */
export function applyRenameAll(ident: string, rule: string | undefined): string {
  const parts = words(ident);
  const capital = (word: string): string => word.charAt(0).toUpperCase() + word.slice(1);
  switch (rule) {
    case 'lowercase':
      return ident.toLowerCase();
    case 'UPPERCASE':
      return ident.toUpperCase();
    case 'camelCase':
      return parts.map((word, index) => (index === 0 ? word : capital(word))).join('');
    case 'PascalCase':
      return parts.map(capital).join('');
    case 'snake_case':
      return parts.join('_');
    case 'SCREAMING_SNAKE_CASE':
      return parts.join('_').toUpperCase();
    case 'kebab-case':
      return parts.join('-');
    case 'SCREAMING-KEBAB-CASE':
      return parts.join('-').toUpperCase();
    default:
      return ident;
  }
}

/**
 * The inside of a `#[...]` attribute, allowing one level of nested brackets
 * (`#[doc = "[link]"]`).
 *
 * Every character class excludes both brackets, so each character can match
 * in exactly one place: the pattern runs in linear time even on hostile input
 * such as long runs of `[[]]`.
 */
const ATTRIBUTE_BODY = String.raw`[^[\]]*(?:\[[^[\]]*\][^[\]]*)*`;
const ATTRIBUTE = new RegExp(String.raw`#\[(${ATTRIBUTE_BODY})\]`, 'g');
const ITEM = new RegExp(
  String.raw`((?:#\[${ATTRIBUTE_BODY}\]\s*)*)pub\s+(struct|enum)\s+(\w+)[^{;]*\{`,
  'g',
);

/** All `#[...]` attributes in a run of text, without the `#[` `]`. */
function attributes(text: string): string[] {
  return [...text.matchAll(ATTRIBUTE)].map((m) => m[1] as string);
}

function serdeValue(attrs: string[], key: string): string | undefined {
  for (const attr of attrs) {
    if (!attr.startsWith('serde')) continue;
    const value = new RegExp(`\\b${key}\\s*=\\s*"([^"]*)"`).exec(attr)?.[1];
    if (value !== undefined) return value;
  }
  return undefined;
}

function hasSerdeFlag(attrs: string[], flag: string): boolean {
  return attrs.some(
    (attr) => attr.startsWith('serde') && new RegExp(`[(,]\\s*${flag}\\s*(?:[,)=])`).test(attr),
  );
}

/** Parses the public structs and enums of a Rust module. */
export function parseRustTypes(source: string): RustItem[] {
  const code = stripCComments(source, { singleQuote: 'char' });
  const items: RustItem[] = [];
  for (const match of code.matchAll(ITEM)) {
    const [header, attrText, kind, name] = match as unknown as [string, string, string, string];
    const attrs = attributes(attrText);
    const derives = attrs
      .filter((attr) => attr.startsWith('derive'))
      .flatMap((attr) => (/\(([^)]*)\)/.exec(attr)?.[1] ?? '').split(','))
      .map((derive) => derive.trim().split('::').pop() as string)
      .filter((derive) => derive !== '');
    const renameAll = serdeValue(attrs, 'rename_all');
    const body = braceBody(code, (match.index as number) + header.length - 1) ?? '';

    const members: RustItem['members'] = [];
    for (const part of splitTopLevel(body, ',')) {
      const memberAttrs = attributes(part);
      const declaration = part.replace(ATTRIBUTE, '').trim();
      if (hasSerdeFlag(memberAttrs, 'skip')) continue;

      if (kind === 'struct') {
        const field = /^(?:pub(?:\([^)]*\))?\s+)?(\w+)\s*:\s*([\s\S]+)$/.exec(declaration);
        if (field === null) continue;
        const [, ident, type] = field as unknown as [string, string, string];
        members.push({
          ident,
          json: serdeValue(memberAttrs, 'rename') ?? applyRenameAll(ident, renameAll),
          optional:
            /^(?:std::option::)?Option\s*</.test(type) || hasSerdeFlag(memberAttrs, 'default'),
          type: type.trim(),
        });
      } else {
        const variant = /^(\w+)/.exec(declaration)?.[1];
        if (variant === undefined) continue;
        members.push({
          ident: variant,
          json: serdeValue(memberAttrs, 'rename') ?? applyRenameAll(variant, renameAll),
          optional: false,
          type: '',
        });
      }
    }

    items.push({ kind: kind as RustItem['kind'], name, derives, renameAll, members });
  }

  return items;
}

/** Reduces parsed Rust items to the language-neutral contract shape. */
export function rustContract(items: RustItem[]): AbiContract {
  return {
    enums: items
      .filter((item) => item.kind === 'enum')
      .map((item) => ({ name: item.name, values: item.members.map((member) => member.json) })),
    structs: items
      .filter((item) => item.kind === 'struct')
      .map((item) => ({
        name: item.name,
        fields: item.members.map((member) => ({
          name: member.json,
          optional: member.optional,
          type: member.type,
        })),
      })),
  };
}

function missingDerives(items: RustItem[], contract: AbiContract): ParityFinding[] {
  const names = new Map<string, string>();
  for (const type of [...contract.enums, ...contract.structs]) {
    names.set(RUST_ALIASES[type.name] ?? type.name, type.name);
  }
  return items
    .filter((item) => names.has(item.name))
    .flatMap((item) =>
      REQUIRED_DERIVES.filter((derive) => !item.derives.includes(derive)).map(
        (derive): ParityFinding => ({
          kind: 'binding-hygiene',
          type: names.get(item.name) as string,
          member: derive,
          message: `${item.name} must derive ${derive}.`,
        }),
      ),
    );
}

/** Checks the Rust types module against the TypeScript contract. */
export class RustBindingParityVerifier {
  constructor(private readonly typesSource: string) {}

  verify(rustSource: string, file = RUST_TYPES_PATH): ParityReport {
    const contract = buildAbiContract(this.typesSource);
    const items = parseRustTypes(rustSource);
    const report = compareContract(contract, rustContract(items), {
      binding: 'rust',
      file,
      aliases: { ...RUST_ALIASES },
    });
    return withFindings(report, missingDerives(items, contract));
  }

  /**
   * Checks `Cargo.toml`: package metadata crates.io requires, the
   * repository's Apache-2.0 licence, serde with `derive`, and Wasmtime as the
   * WASI host.
   */
  checkManifest(cargoToml: string): ParityFinding[] {
    const finding = (member: string, message: string): ParityFinding => ({
      kind: 'binding-hygiene',
      type: 'Cargo.toml',
      member,
      message,
    });

    let doc: Record<string, unknown>;
    try {
      doc = parseToml(cargoToml) as Record<string, unknown>;
    } catch (error) {
      return [finding('toml', `Cargo.toml is not valid TOML: ${(error as Error).message}`)];
    }

    const pkg = doc.package as Record<string, unknown> | undefined;
    if (pkg === undefined) return [finding('package', 'Cargo.toml has no [package] table.')];

    const findings: ParityFinding[] = [];
    for (const key of ['name', 'version', 'edition', 'description', 'repository']) {
      if (typeof pkg[key] !== 'string') {
        findings.push(finding(key, `[package].${key} is required to publish the crate.`));
      }
    }
    if (pkg.license !== 'Apache-2.0') {
      findings.push(
        finding('license', '[package].license must be "Apache-2.0", matching the repository.'),
      );
    }

    const deps = (doc.dependencies ?? {}) as Record<string, unknown>;
    const serde = deps.serde as { features?: unknown } | string | undefined;
    const serdeFeatures =
      typeof serde === 'object' && Array.isArray(serde.features) ? serde.features : [];
    if (!serdeFeatures.includes('derive')) {
      findings.push(finding('serde', 'serde must be a dependency with the "derive" feature.'));
    }
    if (deps.serde_json === undefined) {
      findings.push(finding('serde_json', 'serde_json is required to speak the JSON ABI.'));
    }
    for (const host of ['wasmtime', 'wasmtime-wasi']) {
      if (deps[host] === undefined) {
        findings.push(finding(host, `${host} is required for the WASI host runner.`));
      }
    }

    return findings;
  }
}
