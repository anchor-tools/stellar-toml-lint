/**
 * Go binding parity: checks that `bindings/go/types.go` speaks the same JSON
 * ABI as `src/types.ts`, and that the module stays pure Go.
 *
 * A Go struct field's wire name is its `json:"..."` tag, and it may be absent
 * from the JSON exactly when the tag carries `omitempty`. A TypeScript string
 * union becomes `type Severity string` plus typed constants. Fields without a
 * tag would serialize under their Go name (`HelpURI`), which never matches the
 * ABI, so they are findings too.
 *
 * The verifier reads source text only; the suite needs no Go toolchain.
 */
import {
  braceBody,
  buildAbiContract,
  compareContract,
  splitTopLevel,
  stripCComments,
  withFindings,
  type AbiContract,
  type AbiField,
  type ParityFinding,
  type ParityReport,
} from './bindingContract.js';

export const GO_TYPES_PATH = 'bindings/go/types.go';

/** The only module the binding may require: a pure-Go WebAssembly runtime. */
export const GO_ALLOWED_REQUIRES: readonly string[] = [
  'github.com/tetratelabs/wazero',
  // wazero's own platform dependency; also pure Go.
  'golang.org/x/sys',
];

export interface GoStructField {
  goName: string;
  goType: string;
  /** `undefined` when the field has no json tag. */
  json?: string;
  omitempty: boolean;
}

export interface GoTypes {
  /** `type X string` declarations with their typed constants. */
  enums: { name: string; values: string[] }[];
  structs: { name: string; fields: GoStructField[] }[];
}

/** Parses string-typed enums and struct declarations from Go source. */
export function parseGoTypes(source: string): GoTypes {
  const code = stripCComments(source, { singleQuote: 'char' });
  const enumNames = [...code.matchAll(/\btype\s+(\w+)\s+string\b/g)].map((m) => m[1] as string);
  const enums = enumNames.map((name) => ({
    name,
    values: [...code.matchAll(new RegExp(`\\b\\w+\\s+${name}\\s*=\\s*"([^"]*)"`, 'g'))].map(
      (match) => match[1] as string,
    ),
  }));

  const structs: GoTypes['structs'] = [];
  for (const match of code.matchAll(/\btype\s+(\w+)\s+struct\s*\{/g)) {
    const open = (match.index as number) + match[0].length - 1;
    const body = braceBody(code, open) ?? '';
    const fields: GoStructField[] = [];

    for (const line of body.split('\n')) {
      const field = /^\s*([A-Z]\w*)\s+([^`]+?)\s*(?:`([^`]*)`)?\s*$/.exec(line);
      if (field === null) continue;
      const [, goName, goType, tag] = field as unknown as [string, string, string, string?];
      const json = tag === undefined ? undefined : /\bjson:"([^"]*)"/.exec(tag)?.[1];
      if (json === undefined) {
        fields.push({ goName, goType, omitempty: false });
        continue;
      }
      const [name, ...flags] = json.split(',');
      // `json:"-"` opts the field out of the wire format entirely.
      if (name === '-' && flags.length === 0) continue;
      fields.push({
        goName,
        goType,
        json: name === '' ? goName : name,
        omitempty: flags.includes('omitempty') || flags.includes('omitzero'),
      });
    }
    structs.push({ name: match[1] as string, fields });
  }

  return { enums, structs };
}

/** Reduces parsed Go types to the language-neutral contract shape. */
export function goContract(types: GoTypes): AbiContract {
  return {
    enums: types.enums,
    structs: types.structs.map((struct) => ({
      name: struct.name,
      fields: struct.fields
        .filter((field) => field.json !== undefined)
        .map((field): AbiField => ({
          name: field.json as string,
          optional: field.omitempty,
          type: field.goType,
        })),
    })),
  };
}

function untaggedFields(types: GoTypes, contract: AbiContract): ParityFinding[] {
  const abiNames = new Set(contract.structs.map((struct) => struct.name));
  return types.structs
    .filter((struct) => abiNames.has(struct.name))
    .flatMap((struct) =>
      struct.fields
        .filter((field) => field.json === undefined)
        .map((field): ParityFinding => ({
          kind: 'binding-hygiene',
          type: struct.name,
          member: field.goName,
          message: `${struct.name}.${field.goName} has no json tag, so it would serialize as "${field.goName}".`,
        })),
    );
}

/** Checks the Go types file against the TypeScript contract. */
export function verifyGoBinding(
  typesSource: string,
  goSource: string,
  file = GO_TYPES_PATH,
): ParityReport {
  const contract = buildAbiContract(typesSource);
  const types = parseGoTypes(goSource);
  const report = compareContract(contract, goContract(types), { binding: 'go', file });
  return withFindings(report, untaggedFields(types, contract));
}

function hygiene(type: string, member: string, message: string): ParityFinding {
  return { kind: 'binding-hygiene', type, member, message };
}

/** Every module path required by a `go.mod`, in single-line and block form. */
export function goRequires(goMod: string): string[] {
  const code = stripCComments(goMod);
  const modules: string[] = [];
  for (const block of code.matchAll(/^require\s*\(([^)]*)\)/gm)) {
    for (const line of (block[1] as string).split('\n')) {
      const module = /^\s*(\S+)\s+v\S+/.exec(line)?.[1];
      if (module !== undefined) modules.push(module);
    }
  }
  for (const single of code.matchAll(/^require\s+([^\s(]+)\s+v\S+/gm)) {
    modules.push(single[1] as string);
  }
  return modules;
}

/**
 * Module hygiene: a `module` path and `go` directive, a wazero requirement,
 * no dependency outside {@link GO_ALLOWED_REQUIRES}, and no cgo anywhere.
 */
export function verifyGoModule(
  goMod: string,
  sources: { path: string; source: string }[],
): ParityFinding[] {
  const findings: ParityFinding[] = [];
  const code = stripCComments(goMod);

  if (!/^module\s+\S+/m.test(code)) {
    findings.push(hygiene('go.mod', 'module', 'go.mod has no module directive.'));
  }
  if (!/^go\s+\d+\.\d+/m.test(code)) {
    findings.push(hygiene('go.mod', 'go', 'go.mod has no go version directive.'));
  }

  const requires = goRequires(goMod);
  if (!requires.includes('github.com/tetratelabs/wazero')) {
    findings.push(
      hygiene('go.mod', 'github.com/tetratelabs/wazero', 'go.mod does not require wazero.'),
    );
  }
  for (const module of requires) {
    if (!GO_ALLOWED_REQUIRES.includes(module)) {
      findings.push(
        hygiene(
          'go.mod',
          module,
          `${module} is not an allowed dependency; the binding must stay pure Go + wazero.`,
        ),
      );
    }
  }

  for (const { path, source } of sources) {
    const stripped = stripCComments(source, { singleQuote: 'char' });
    // `import "C"` may also appear inside an import block.
    const imports = [
      ...stripped.matchAll(/\bimport\s+"C"/g),
      ...[...stripped.matchAll(/\bimport\s*\(([^)]*)\)/g)].filter((block) =>
        splitTopLevel((block[1] as string).replace(/\n/g, ';'), ';').some((line) => line === '"C"'),
      ),
    ];
    if (imports.length > 0) {
      findings.push(
        hygiene(path, 'cgo', `${path} imports "C"; the binding must build with CGO_ENABLED=0.`),
      );
    }
  }

  return findings;
}
