/**
 * Python binding parity: generates the expected Python schema from
 * `src/types.ts` and checks `bindings/python/stellar_toml_lint/types.py`
 * against it.
 *
 * The Python package declares one `str`-valued `Enum` per TypeScript union and
 * one `@dataclass` per ABI interface. Attribute names are the snake_case form
 * of the JSON key (`help_uri` ↔ `helpUri`), unless a field overrides it with
 * `field(metadata={"json": "..."})`. A field is optional on the wire exactly
 * when it has a default.
 *
 * Nothing here runs Python: the file is read as text, so the parity suite
 * needs no interpreter on the test machine.
 */
import { parse as parseToml } from 'smol-toml';
import {
  buildAbiContract,
  camelToSnake,
  compareContract,
  snakeToCamel,
  type AbiContract,
  type AbiEnum,
  type AbiField,
  type AbiStruct,
  type ParityFinding,
  type ParityReport,
} from './bindingContract.js';

export const PYTHON_TYPES_PATH = 'bindings/python/stellar_toml_lint/types.py';

/** One attribute of a generated or parsed dataclass. */
export interface PythonField {
  /** Python attribute name. */
  attribute: string;
  /** JSON key it serializes as. */
  json: string;
  optional: boolean;
  annotation: string;
}

export interface PythonClass {
  name: string;
  kind: 'enum' | 'dataclass';
  /** Enum members: `ERROR` → `error`. */
  members: { name: string; value: string }[];
  fields: PythonField[];
}

/** Maps a TypeScript field type to the annotation the Python package uses. */
export function pythonAnnotation(tsType: string, optional: boolean): string {
  const text = tsType.replace(/^readonly\s+/, '').trim();
  let annotation: string;
  if (text === 'string') annotation = 'str';
  else if (text === 'number') annotation = 'int';
  else if (text === 'boolean') annotation = 'bool';
  else if (text.endsWith('[]')) annotation = `List[${pythonAnnotation(text.slice(0, -2), false)}]`;
  else {
    const record = /^Record<\s*(\w+)\s*,\s*(\w+)\s*>$/.exec(text);
    if (record !== null) {
      const [, key, value] = record as unknown as [string, string, string];
      annotation = `Dict[${pythonAnnotation(key, false)}, ${pythonAnnotation(value, false)}]`;
    } else if (text === 'RuleOverrides') annotation = 'Dict[str, str]';
    else if (text === 'StellarToml') annotation = 'Dict[str, Any]';
    else annotation = text;
  }
  return optional ? `Optional[${annotation}]` : annotation;
}

/** The Python classes the contract requires, in declaration order. */
export function generatePythonSchema(contract: AbiContract): PythonClass[] {
  const enums = contract.enums.map((abiEnum: AbiEnum): PythonClass => ({
    name: abiEnum.name,
    kind: 'enum',
    members: abiEnum.values.map((value) => ({ name: value.toUpperCase(), value })),
    fields: [],
  }));
  const structs = contract.structs.map((struct: AbiStruct): PythonClass => ({
    name: struct.name,
    kind: 'dataclass',
    members: [],
    fields: struct.fields.map((field) => ({
      attribute: camelToSnake(field.name),
      json: field.name,
      optional: field.optional,
      annotation: pythonAnnotation(field.type, field.optional),
    })),
  }));
  return [...enums, ...structs];
}

/**
 * Renders the schema as Python declarations: the starting point when a new
 * type joins the ABI. Serialization helpers are hand-written in the package.
 */
export function renderPythonTypes(schema: PythonClass[]): string {
  const blocks = schema.map((cls) => {
    if (cls.kind === 'enum') {
      const members = cls.members.map((member) => `    ${member.name} = "${member.value}"`);
      return [`class ${cls.name}(str, Enum):`, ...members].join('\n');
    }
    // Python requires defaulted fields after required ones.
    const ordered = [
      ...cls.fields.filter((field) => !field.optional),
      ...cls.fields.filter((field) => field.optional),
    ];
    const fields = ordered.map(
      (field) => `    ${field.attribute}: ${field.annotation}${field.optional ? ' = None' : ''}`,
    );
    return ['@dataclass(frozen=True)', `class ${cls.name}:`, ...fields].join('\n');
  });
  return [
    'from dataclasses import dataclass',
    'from enum import Enum',
    'from typing import Any, Dict, List, Optional',
    '',
    '',
    blocks.join('\n\n\n'),
    '',
  ].join('\n');
}

/** Drops `#` comments and the bodies of triple-quoted strings, keeping line count. */
function stripPythonNoise(source: string): string[] {
  const lines = source.split(/\r?\n/);
  const out: string[] = [];
  let inDocstring: string | null = null;

  for (const line of lines) {
    if (inDocstring !== null) {
      if (line.includes(inDocstring)) inDocstring = null;
      out.push('');
      continue;
    }
    const opener = /^\s*[rRbBuU]?("""|''')/.exec(line);
    if (opener !== null) {
      const quote = opener[1] as string;
      const rest = line.slice(line.indexOf(quote) + 3);
      if (!rest.includes(quote)) inDocstring = quote;
      out.push('');
      continue;
    }
    out.push(line.replace(/\s+#.*$/, '').replace(/^#.*$/, ''));
  }
  return out;
}

/** Parses the enums and dataclasses declared at the top level of a module. */
export function parsePythonTypes(source: string): PythonClass[] {
  const lines = stripPythonNoise(source);
  const classes: PythonClass[] = [];
  let current: PythonClass | null = null;
  let decorated = false;

  for (const line of lines) {
    if (line.trim() === '') continue;

    if (/^\S/.test(line)) {
      current = null;
      if (/^@(?:dataclasses\.)?dataclass\b/.test(line)) {
        decorated = true;
        continue;
      }
      const header = /^class\s+(\w+)\s*(?:\(([^)]*)\))?\s*:/.exec(line);
      if (header !== null) {
        const [, name, bases = ''] = header as unknown as [string, string, string | undefined];
        const isEnum = /\bEnum\b/.test(bases);
        if (isEnum || decorated) {
          current = { name, kind: isEnum ? 'enum' : 'dataclass', members: [], fields: [] };
          classes.push(current);
        }
      }
      decorated = false;
      continue;
    }

    // Only direct members (one indent level) belong to the class.
    if (current === null || !/^ {4}\S/.test(line) || /^ {4}(?:def|@|class)\b/.test(line)) {
      continue;
    }

    if (current.kind === 'enum') {
      const member = /^ {4}(\w+)\s*=\s*['"]([^'"]*)['"]\s*$/.exec(line);
      if (member !== null) {
        current.members.push({ name: member[1] as string, value: member[2] as string });
      }
      continue;
    }

    const field = /^ {4}(\w+)\s*:\s*([^=]+?)\s*(?:=\s*(.+))?$/.exec(line);
    if (field === null) continue;
    const [, attribute, annotation, defaultValue] = field as unknown as [
      string,
      string,
      string,
      string | undefined,
    ];
    if (annotation.startsWith('ClassVar')) continue;
    const override =
      defaultValue === undefined ? null : /["']json["']\s*:\s*["'](\w+)["']/.exec(defaultValue);
    const hasDefault =
      defaultValue !== undefined &&
      (!/^(?:dataclasses\.)?field\(/.test(defaultValue) ||
        /\bdefault(?:_factory)?\s*=/.test(defaultValue));
    current.fields.push({
      attribute,
      json: override?.[1] ?? snakeToCamel(attribute),
      optional: hasDefault,
      annotation,
    });
  }

  return classes;
}

/** Reduces parsed Python classes to the language-neutral contract shape. */
export function pythonContract(classes: PythonClass[]): AbiContract {
  return {
    enums: classes
      .filter((cls) => cls.kind === 'enum')
      .map((cls) => ({ name: cls.name, values: cls.members.map((member) => member.value) })),
    structs: classes
      .filter((cls) => cls.kind === 'dataclass')
      .map((cls) => ({
        name: cls.name,
        fields: cls.fields.map((field): AbiField => ({
          name: field.json,
          optional: field.optional,
          type: field.annotation,
        })),
      })),
  };
}

/** Checks the Python types module against the TypeScript contract. */
export function verifyPythonBinding(
  typesSource: string,
  pythonSource: string,
  file = PYTHON_TYPES_PATH,
): ParityReport {
  return compareContract(
    buildAbiContract(typesSource),
    pythonContract(parsePythonTypes(pythonSource)),
    {
      binding: 'python',
      file,
    },
  );
}

/** PEP 508 / PEP 503 project name: letters, digits, `.`, `_`, `-`, alphanumeric at both ends. */
const PEP_508_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;

function hygiene(member: string, message: string): ParityFinding {
  return { kind: 'binding-hygiene', type: 'pyproject.toml', member, message };
}

/**
 * Checks `bindings/python/pyproject.toml` against PEP 621 (and PEP 517/518
 * for the build system), plus the two things this package depends on: the
 * Apache-2.0 licence of the repository and a `wasmtime` runtime dependency.
 */
export function checkPyproject(text: string): ParityFinding[] {
  let doc: Record<string, unknown>;
  try {
    doc = parseToml(text) as Record<string, unknown>;
  } catch (error) {
    return [hygiene('toml', `pyproject.toml is not valid TOML: ${(error as Error).message}`)];
  }

  const findings: ParityFinding[] = [];
  const build = doc['build-system'] as Record<string, unknown> | undefined;
  if (
    build === undefined ||
    !Array.isArray(build.requires) ||
    typeof build['build-backend'] !== 'string'
  ) {
    findings.push(
      hygiene('build-system', '[build-system] needs `requires` and `build-backend` (PEP 517/518).'),
    );
  }

  const project = doc.project as Record<string, unknown> | undefined;
  if (project === undefined) {
    return [...findings, hygiene('project', 'No [project] table (PEP 621).')];
  }

  const dynamic = Array.isArray(project.dynamic) ? (project.dynamic as unknown[]) : [];
  if (typeof project.name !== 'string' || !PEP_508_NAME.test(project.name)) {
    findings.push(hygiene('name', '[project].name must be a valid PEP 508 distribution name.'));
  }
  if (typeof project.version !== 'string' && !dynamic.includes('version')) {
    findings.push(hygiene('version', '[project].version is required unless listed in `dynamic`.'));
  }
  if (typeof project['requires-python'] !== 'string') {
    findings.push(
      hygiene('requires-python', '[project].requires-python should state the supported range.'),
    );
  }

  const license = project.license;
  // PEP 639 uses an SPDX string; the older PEP 621 form is a `{ text }` table.
  const licenseText =
    typeof license === 'string' ? license : (license as { text?: unknown } | undefined)?.text;
  if (licenseText !== 'Apache-2.0') {
    findings.push(
      hygiene('license', '[project].license must be "Apache-2.0", matching the repository.'),
    );
  }

  const dependencies = Array.isArray(project.dependencies)
    ? (project.dependencies as unknown[])
    : [];
  if (
    !dependencies.some(
      (dependency) => typeof dependency === 'string' && /^wasmtime\b/.test(dependency),
    )
  ) {
    findings.push(
      hygiene('dependencies', '[project].dependencies must include wasmtime, the WASI host.'),
    );
  }

  return findings;
}
