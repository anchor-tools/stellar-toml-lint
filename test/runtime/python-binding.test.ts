import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { buildAbiContract } from '../../src/runtime/bindingContract.js';
import {
  PYTHON_TYPES_PATH,
  checkPyproject,
  generatePythonSchema,
  parsePythonTypes,
  pythonAnnotation,
  pythonContract,
  renderPythonTypes,
  verifyPythonBinding,
} from '../../src/runtime/pythonBindingGenerator.js';

/**
 * Reads a checked-in file with LF line endings. Windows checkouts use CRLF,
 * and the drift tests edit the text with `\n`-terminated patterns.
 */
const source = (path: string): string => readFileSync(path, 'utf8').replace(/\r\n/g, '\n');

const TYPES = source('src/types.ts');
const PYTHON = source(PYTHON_TYPES_PATH);
const PYPROJECT = source('bindings/python/pyproject.toml');
const contract = buildAbiContract(TYPES);

describe('Python binding parity', () => {
  it('the committed types.py matches src/types.ts exactly', () => {
    const report = verifyPythonBinding(TYPES, PYTHON);
    expect(report.findings).toEqual([]);
    expect(report).toMatchObject({ ok: true, binding: 'python', file: PYTHON_TYPES_PATH });
    // A Windows checkout has CRLF line endings on both sides.
    expect(
      verifyPythonBinding(TYPES.replace(/\n/g, '\r\n'), PYTHON.replace(/\n/g, '\r\n')).findings,
    ).toEqual([]);
  });

  it('maps snake_case attributes to camelCase JSON keys', () => {
    const diagnostic = parsePythonTypes(PYTHON).find((cls) => cls.name === 'Diagnostic');
    expect(diagnostic?.fields.find((f) => f.attribute === 'help_uri')).toMatchObject({
      json: 'helpUri',
      optional: true,
    });
  });

  it('fails when a field, an optionality or an enum value drifts', () => {
    const drifted = PYTHON.replace('    help_uri: Optional[str] = None\n', '')
      .replace('    message: str\n', '    message: str = ""\n')
      .replace('    SEP12 = "sep12"\n', '    SEP_12 = "sep-12"\n');
    const report = verifyPythonBinding(TYPES, drifted);
    expect(report.ok).toBe(false);
    expect(report.findings.map((f) => [f.kind, f.member])).toEqual([
      ['missing-enum-value', 'sep12'],
      ['extra-enum-value', 'sep-12'],
      ['optionality', 'message'],
      ['missing-field', 'helpUri'],
    ]);
  });

  it('fails when a TypeScript field is added and Python is not updated', () => {
    const newTypes = TYPES.replace(
      '  suggestion?: string;',
      '  suggestion?: string;\n  docsUrl?: string;',
    );
    const report = verifyPythonBinding(newTypes, PYTHON, 'types.py');
    expect(report.findings).toEqual([
      expect.objectContaining({ kind: 'missing-field', type: 'Diagnostic', member: 'docsUrl' }),
    ]);
  });
});

describe('parsePythonTypes', () => {
  it('handles docstrings, comments, ClassVars, methods, metadata overrides and plain classes', () => {
    const source = [
      'from enum import Enum',
      '# top-level comment',
      'class Plain:',
      '    ignored: int',
      '',
      'class Kind(str, Enum):',
      '    """Docstring with key: value that is not a member."""',
      "    ALPHA = 'alpha'  # comment",
      '    BETA = auto()',
      '    def label(self) -> str:',
      '        return self.value',
      '',
      '@dataclasses.dataclass(frozen=True)',
      'class Thing:',
      '    """',
      '    note: not a field',
      '    """',
      '    VERSION: ClassVar[int] = 1',
      '    counter = 0',
      '    kind: Kind',
      '    help_uri: Optional[str] = field(default=None, metadata={"json": "helpURL"})',
      '    tags: List[str] = field(default_factory=list)',
      '    secret: str = field(repr=False)',
      '    r"""raw docstring on one line"""',
      '    @property',
      '    def x(self): ...',
      'stray: int = 1',
      '    orphan: int',
    ].join('\n');
    expect(parsePythonTypes(source)).toEqual([
      { name: 'Kind', kind: 'enum', members: [{ name: 'ALPHA', value: 'alpha' }], fields: [] },
      {
        name: 'Thing',
        kind: 'dataclass',
        members: [],
        fields: [
          { attribute: 'kind', json: 'kind', optional: false, annotation: 'Kind' },
          {
            attribute: 'help_uri',
            json: 'helpURL',
            optional: true,
            annotation: 'Optional[str]',
          },
          { attribute: 'tags', json: 'tags', optional: true, annotation: 'List[str]' },
          { attribute: 'secret', json: 'secret', optional: false, annotation: 'str' },
        ],
      },
    ]);
  });
});

describe('generatePythonSchema / renderPythonTypes', () => {
  it('generates the schema the package must implement', () => {
    const schema = generatePythonSchema(contract);
    expect(schema.find((cls) => cls.name === 'Severity')?.members).toEqual([
      { name: 'ERROR', value: 'error' },
      { name: 'WARNING', value: 'warning' },
      { name: 'INFO', value: 'info' },
    ]);
    expect(schema.find((cls) => cls.name === 'LintResult')?.fields).toEqual([
      {
        attribute: 'diagnostics',
        json: 'diagnostics',
        optional: false,
        annotation: 'List[Diagnostic]',
      },
      { attribute: 'ok', json: 'ok', optional: false, annotation: 'bool' },
      { attribute: 'counts', json: 'counts', optional: false, annotation: 'Dict[Severity, int]' },
      {
        attribute: 'parsed',
        json: 'parsed',
        optional: true,
        annotation: 'Optional[Dict[str, Any]]',
      },
    ]);
  });

  it('renders declarations that themselves pass the parity check', () => {
    const rendered = renderPythonTypes(generatePythonSchema(contract));
    expect(rendered).toContain('class RuleCategory(str, Enum):\n    FILE = "file"');
    expect(rendered).toContain('    help_uri: Optional[str] = None');
    expect(rendered).toContain('    rules: Optional[Dict[str, str]] = None');
    expect(verifyPythonBinding(TYPES, rendered).findings).toEqual([]);
    expect(pythonContract(parsePythonTypes(rendered))).toEqual({
      enums: contract.enums,
      structs: contract.structs.map((s) => ({
        name: s.name,
        fields: s.fields.map((f) => ({
          name: f.name,
          optional: f.optional,
          type: expect.any(String),
        })),
      })),
    });
  });

  it('maps TypeScript annotations', () => {
    expect(pythonAnnotation('readonly string[]', false)).toBe('List[str]');
    expect(pythonAnnotation('number', true)).toBe('Optional[int]');
    expect(pythonAnnotation('Position', false)).toBe('Position');
  });
});

describe('checkPyproject', () => {
  it('accepts the committed PEP 621 pyproject.toml', () => {
    expect(checkPyproject(PYPROJECT)).toEqual([]);
  });

  it('accepts a dynamic version and a table licence', () => {
    const text = PYPROJECT.replace('version = "0.1.0"', 'dynamic = ["version"]').replace(
      'license = "Apache-2.0"',
      'license = { text = "Apache-2.0" }',
    );
    expect(checkPyproject(text)).toEqual([]);
  });

  it('reports each PEP 621 problem', () => {
    const broken = [
      '[project]',
      'name = "-bad name"',
      'license = { file = "LICENSE" }',
      'dependencies = ["requests"]',
    ].join('\n');
    expect(checkPyproject(broken).map((f) => f.member)).toEqual([
      'build-system',
      'name',
      'version',
      'requires-python',
      'license',
      'dependencies',
    ]);
    expect(checkPyproject('[project]\nlicense = "MIT"').map((f) => f.member)).toContain('license');
    expect(checkPyproject('[project]\nname = "x"').map((f) => f.member)).toContain('license');
    expect(
      checkPyproject('[build-system]\nrequires = []\nbuild-backend = "x"').map((f) => f.member),
    ).toEqual(['project']);
    expect(checkPyproject('not = = toml')[0]?.member).toBe('toml');
  });
});
