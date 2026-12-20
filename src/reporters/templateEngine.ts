/**
 * A small, safe, logic-less Mustache-compatible template engine for custom reports.
 *
 * Consulting firms and compliance teams need findings in their own format (Confluence wiki
 * markup, AsciiDoc, LaTeX, a branded email body) without forking the linter. This engine lets
 * them write that format as a template while the linter stays in control of what a template
 * can do, because the template is input from a person who may not be the one running the tool.
 *
 * Supported syntax (the logic-less Mustache core):
 *
 * - `{{name}}` interpolates a value with escaping (HTML/XML by default); `{{{name}}}` and
 *   `{{&name}}` interpolate it unescaped.
 * - `{{a.b.c}}` looks up a dotted path; `{{.}}` is the current item of a loop.
 * - `{{#name}}...{{/name}}` is a section: it repeats for each item of a list, renders once with
 *   the value as context for any other truthy value, and is skipped for `false`, `null`,
 *   `undefined`, `0`, `""` and the empty list.
 * - `{{^name}}...{{/name}}` is an inverted section, rendered when `name` would skip a section.
 * - `{{! comment }}` is dropped. A section, inverted section, close or comment tag alone on a
 *   line leaves no blank line behind.
 *
 * Not supported, and rejected with a located error rather than ignored: partials (`{{> x}}`),
 * delimiter changes (`{{=<% %>=}}`) and lambdas.
 *
 * Sandbox, enforced here rather than by convention:
 *
 * - No `eval`, no `new Function`, no dynamic `import`, no template-controlled code of any kind.
 *   The template is parsed into a tree of text, variables and sections, and the evaluator only
 *   walks that tree.
 * - Lookups read **own** properties only, so nothing is reached through the prototype chain.
 *   A path that names `__proto__`, `constructor` or `prototype` is rejected when the template
 *   is compiled, and is refused again when evaluated, so a template cannot reach `Object`,
 *   `Function` or the global scope, and cannot write to anything (there is no assignment).
 * - Functions found in the data are never called.
 * - Section nesting, the number of loop iterations, the template size and the size of the
 *   output are all capped, so a template cannot hang the process or fill memory (a loop in a
 *   loop in a loop multiplies output quickly).
 *
 * Syntax errors carry the 1-based line and column of the offending tag.
 */
import type { Diagnostic, LintResult } from '../types.js';

export interface TemplateLimits {
  /** Longest template accepted, in characters. */
  maxTemplateLength: number;
  /** Deepest nesting of sections, at compile time and at render time. */
  maxDepth: number;
  /** Total loop iterations allowed in one render. */
  maxIterations: number;
  /** Longest output allowed, in characters. */
  maxOutputLength: number;
}

export const DEFAULT_TEMPLATE_LIMITS: TemplateLimits = {
  maxTemplateLength: 1_000_000,
  maxDepth: 32,
  maxIterations: 100_000,
  maxOutputLength: 5_000_000,
};

/** Keys that are never looked up, in a template or at evaluation time. */
export const FORBIDDEN_KEYS: ReadonlySet<string> = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

export class TemplateError extends Error {
  constructor(
    message: string,
    readonly line?: number,
    readonly column?: number,
  ) {
    super(line !== undefined ? `${message} (line ${line}, column ${column})` : message);
    this.name = new.target.name;
  }
}

/** The template is malformed: an unclosed or mismatched tag, an empty or invalid name. */
export class TemplateSyntaxError extends TemplateError {}

/** The template tried something the sandbox forbids, such as `{{__proto__.x}}`. */
export class TemplateSecurityError extends TemplateError {}

/** A configured limit (size, depth, iterations, output) was exceeded. */
export class TemplateLimitError extends TemplateError {}

// --------------------------------------------------------------------------------------
// Tokens
// --------------------------------------------------------------------------------------

type TagKind = 'variable' | 'raw' | 'section' | 'inverted' | 'close' | 'comment';
type TokenKind = TagKind | 'text' | 'newline';

interface Token {
  kind: TokenKind;
  /** Text content, or the tag's name. */
  value: string;
  line: number;
  column: number;
}

const NAME = /^(?:\.|[A-Za-z0-9_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_][A-Za-z0-9_-]*)*)$/;
const STANDALONE: ReadonlySet<TokenKind> = new Set<TokenKind>([
  'section',
  'inverted',
  'close',
  'comment',
]);

function advance(line: number, column: number, text: string): [number, number] {
  for (const ch of text) {
    if (ch === '\n') {
      line++;
      column = 1;
    } else {
      column++;
    }
  }
  return [line, column];
}

function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  let index = 0;
  let line = 1;
  let column = 1;

  const pushText = (text: string): void => {
    // Text is split at line ends so that whole lines can be judged "standalone" later.
    for (const part of text.split(/(\r?\n)/)) {
      if (part === '') continue;
      const kind: TokenKind = part === '\n' || part === '\r\n' ? 'newline' : 'text';
      tokens.push({ kind, value: part, line, column });
      [line, column] = advance(line, column, part);
    }
  };

  while (index < source.length) {
    const open = source.indexOf('{{', index);
    if (open === -1) {
      pushText(source.slice(index));
      break;
    }
    if (open > index) pushText(source.slice(index, open));
    const startLine = line;
    const startColumn = column;
    const triple = source.startsWith('{{{', open);
    const closer = triple ? '}}}' : '}}';
    const end = source.indexOf(closer, open + (triple ? 3 : 2));
    if (end === -1) {
      throw new TemplateSyntaxError(`Unclosed tag, expected "${closer}"`, startLine, startColumn);
    }
    const inner = source.slice(open + (triple ? 3 : 2), end);
    const whole = source.slice(open, end + closer.length);
    index = end + closer.length;
    [line, column] = advance(startLine, startColumn, whole);

    const sigil = triple ? '' : inner.trimStart().charAt(0);
    const body = triple
      ? inner
      : sigil === '' || !'#^/!&>='.includes(sigil)
        ? inner
        : inner.trimStart().slice(1);
    const name = body.trim();
    const emit = (kind: TagKind): void => {
      tokens.push({
        kind,
        value: kind === 'comment' ? inner : name,
        line: startLine,
        column: startColumn,
      });
    };

    if (!triple && sigil === '!') {
      emit('comment');
      continue;
    }
    if (!triple && sigil === '>') {
      throw new TemplateSyntaxError(
        'Partials ({{> name}}) are not supported',
        startLine,
        startColumn,
      );
    }
    if (!triple && sigil === '=') {
      throw new TemplateSyntaxError(
        'Delimiter changes ({{=...=}}) are not supported',
        startLine,
        startColumn,
      );
    }
    if (name === '') {
      throw new TemplateSyntaxError('Empty tag', startLine, startColumn);
    }
    if (!NAME.test(name)) {
      throw new TemplateSyntaxError(
        `Invalid tag name "${name}": use letters, digits, "_" and "-", with "." between path segments`,
        startLine,
        startColumn,
      );
    }
    if (name !== '.') {
      for (const segment of name.split('.')) {
        if (FORBIDDEN_KEYS.has(segment)) {
          throw new TemplateSecurityError(
            `The name "${segment}" is not allowed in a template`,
            startLine,
            startColumn,
          );
        }
      }
    }
    if (triple || sigil === '&') emit('raw');
    else if (sigil === '#') emit('section');
    else if (sigil === '^') emit('inverted');
    else if (sigil === '/') emit('close');
    else emit('variable');
  }
  return stripStandaloneLines(tokens);
}

/**
 * A line that holds only whitespace and section, inverted, close or comment tags produces no
 * output of its own: drop its whitespace and its line end, as the Mustache spec requires.
 */
function stripStandaloneLines(tokens: Token[]): Token[] {
  const out: Token[] = [];
  let current: Token[] = [];
  const flush = (newline?: Token): void => {
    const tags = current.filter((t) => t.kind !== 'text');
    const standalone =
      tags.length > 0 &&
      tags.every((t) => STANDALONE.has(t.kind)) &&
      current.every((t) => t.kind !== 'text' || /^[ \t]*$/.test(t.value));
    if (standalone) {
      out.push(...tags);
    } else {
      out.push(...current);
      if (newline !== undefined) out.push(newline);
    }
    current = [];
  };
  for (const token of tokens) {
    if (token.kind === 'newline') flush(token);
    else current.push(token);
  }
  flush();
  return out;
}

// --------------------------------------------------------------------------------------
// Tree
// --------------------------------------------------------------------------------------

type Node =
  | { type: 'text'; value: string }
  | { type: 'variable'; path: string; raw: boolean; line: number; column: number }
  | {
      type: 'section';
      path: string;
      inverted: boolean;
      children: Node[];
      line: number;
      column: number;
    };

function parse(tokens: Token[], limits: TemplateLimits): Node[] {
  const root: Node[] = [];
  const stack: { name: string; token: Token; children: Node[] }[] = [];
  let children = root;

  for (const token of tokens) {
    switch (token.kind) {
      case 'text':
      case 'newline':
        children.push({ type: 'text', value: token.value });
        break;
      case 'comment':
        break;
      case 'variable':
      case 'raw':
        children.push({
          type: 'variable',
          path: token.value,
          raw: token.kind === 'raw',
          line: token.line,
          column: token.column,
        });
        break;
      case 'section':
      case 'inverted': {
        if (stack.length >= limits.maxDepth) {
          throw new TemplateLimitError(
            `Sections are nested more than ${limits.maxDepth} deep`,
            token.line,
            token.column,
          );
        }
        const section: Node = {
          type: 'section',
          path: token.value,
          inverted: token.kind === 'inverted',
          children: [],
          line: token.line,
          column: token.column,
        };
        children.push(section);
        stack.push({ name: token.value, token, children });
        children = section.children;
        break;
      }
      case 'close': {
        const open = stack.pop();
        if (open === undefined) {
          throw new TemplateSyntaxError(
            `Unexpected closing tag {{/${token.value}}} with no section open`,
            token.line,
            token.column,
          );
        }
        if (open.name !== token.value) {
          throw new TemplateSyntaxError(
            `Expected {{/${open.name}}} to close the section opened at line ${open.token.line}, column ${open.token.column}, found {{/${token.value}}}`,
            token.line,
            token.column,
          );
        }
        children = open.children;
        break;
      }
    }
  }
  const unclosed = stack.pop();
  if (unclosed !== undefined) {
    throw new TemplateSyntaxError(
      `Unclosed section {{#${unclosed.name}}}: no matching {{/${unclosed.name}}}`,
      unclosed.token.line,
      unclosed.token.column,
    );
  }
  return root;
}

// --------------------------------------------------------------------------------------
// Evaluation
// --------------------------------------------------------------------------------------

/** Reads one own property, never anything inherited and never a function. */
function lookupKey(target: unknown, key: string): unknown {
  if (FORBIDDEN_KEYS.has(key)) return undefined;
  if (typeof target === 'string') return key === 'length' ? target.length : undefined;
  if (typeof target !== 'object' || target === null) return undefined;
  if (!Object.prototype.hasOwnProperty.call(target, key)) return undefined;
  const value = (target as Record<string, unknown>)[key];
  return typeof value === 'function' ? undefined : value;
}

function hasKey(target: unknown, key: string): boolean {
  if (typeof target === 'string') return key === 'length';
  return (
    typeof target === 'object' &&
    target !== null &&
    Object.prototype.hasOwnProperty.call(target, key)
  );
}

/**
 * Resolves a dotted path against the context stack, innermost context first. Exported for
 * tests of the evaluation-time sandbox; templates cannot reach a forbidden name here because
 * the compiler refuses it first.
 */
export function resolvePath(path: string, contexts: readonly unknown[]): unknown {
  if (path === '.') return contexts[contexts.length - 1];
  const [first, ...rest] = path.split('.') as [string, ...string[]];
  let value: unknown;
  for (let i = contexts.length - 1; i >= 0; i--) {
    if (hasKey(contexts[i], first)) {
      value = lookupKey(contexts[i], first);
      break;
    }
  }
  for (const key of rest) {
    if (value === undefined || value === null) return undefined;
    value = lookupKey(value, key);
  }
  return value;
}

function isEmpty(value: unknown): boolean {
  if (Array.isArray(value)) return value.length === 0;
  return (
    value === undefined ||
    value === null ||
    value === false ||
    value === 0 ||
    value === '' ||
    Number.isNaN(value)
  );
}

function stringify(value: unknown): string {
  switch (typeof value) {
    case 'string':
      return value;
    case 'number':
    case 'bigint':
    case 'boolean':
      return String(value);
    default:
      // Objects, lists, functions and symbols print as nothing rather than leak their shape.
      return '';
  }
}

/** Escapes the five characters that matter in HTML and XML text and attribute values. */
export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export interface CompiledTemplate {
  /** Renders the template against `data`. Pure: the same data gives the same output. */
  render(data: unknown): string;
}

export interface EngineOptions {
  limits?: Partial<TemplateLimits>;
  /** Escaping for `{{name}}`. Defaults to {@link escapeHtml}; `{{{name}}}` is never escaped. */
  escape?: (value: string) => string;
}

export class ReportTemplateEngine {
  private readonly limits: TemplateLimits;
  private readonly escape: (value: string) => string;

  constructor(options: EngineOptions = {}) {
    this.limits = { ...DEFAULT_TEMPLATE_LIMITS, ...options.limits };
    this.escape = options.escape ?? escapeHtml;
  }

  /**
   * Parses a template once, so it can be rendered against many documents.
   *
   * @throws {TemplateSyntaxError} for an unclosed, mismatched, empty or invalid tag.
   * @throws {TemplateSecurityError} for a path through `__proto__`, `constructor` or `prototype`.
   * @throws {TemplateLimitError} when the template is too long or nests too deeply.
   */
  compile(template: string): CompiledTemplate {
    if (template.length > this.limits.maxTemplateLength) {
      throw new TemplateLimitError(
        `The template is ${template.length} characters long; the limit is ${this.limits.maxTemplateLength}`,
      );
    }
    const tree = parse(tokenize(template), this.limits);
    return { render: (data) => this.evaluate(tree, data) };
  }

  /** Compiles and renders in one step. */
  render(template: string, data: unknown = {}): string {
    return this.compile(template).render(data);
  }

  private evaluate(tree: Node[], data: unknown): string {
    const { maxOutputLength, maxIterations } = this.limits;
    let output = '';
    let iterations = 0;

    const append = (text: string): void => {
      output += text;
      if (output.length > maxOutputLength) {
        throw new TemplateLimitError(`The output grew past ${maxOutputLength} characters`);
      }
    };

    const walk = (nodes: readonly Node[], contexts: unknown[]): void => {
      for (const node of nodes) {
        if (node.type === 'text') {
          append(node.value);
          continue;
        }
        const value = resolvePath(node.path, contexts);
        if (node.type === 'variable') {
          const text = stringify(value);
          append(node.raw ? text : this.escape(text));
          continue;
        }
        // Nesting was capped when the template was compiled, so the walk is as deep as the tree.
        if (node.inverted) {
          if (isEmpty(value)) walk(node.children, contexts);
        } else if (Array.isArray(value)) {
          for (const item of value as unknown[]) {
            if (++iterations > maxIterations) {
              throw new TemplateLimitError(
                `More than ${maxIterations} loop iterations in one render`,
                node.line,
                node.column,
              );
            }
            walk(node.children, [...contexts, item]);
          }
        } else if (!isEmpty(value)) {
          walk(node.children, [...contexts, value]);
        }
      }
    };

    walk(tree, [data]);
    return output;
  }
}

// --------------------------------------------------------------------------------------
// Report data and built-in templates
// --------------------------------------------------------------------------------------

export interface ReportContextOptions {
  /** Tool version, shown as `version`. */
  version?: string;
  /** Domain the file belongs to, shown as `domain`. */
  domain?: string;
}

/** The scalar string, number and boolean fields of an object, and nothing deeper. */
function flatten(value: unknown): Record<string, string | number | boolean> {
  const out: Record<string, string | number | boolean> = {};
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return out;
  for (const [key, v] of Object.entries(value)) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') out[key] = v;
  }
  return out;
}

function diagnosticView(d: Diagnostic, index: number, file: string): Record<string, unknown> {
  return {
    index: index + 1,
    file,
    rule: d.rule,
    severity: d.severity,
    category: d.category,
    message: d.message,
    path: d.path ?? '',
    line: d.position?.line ?? '',
    column: d.position?.column ?? '',
    location: d.position !== undefined ? `${d.position.line}:${d.position.column}` : '',
    suggestion: d.suggestion ?? '',
    helpUri: d.helpUri ?? '',
    isError: d.severity === 'error',
    isWarning: d.severity === 'warning',
    isInfo: d.severity === 'info',
  };
}

/**
 * The data a report template is rendered against: `file`, `domain`, `version`, `ok`, a
 * `summary` (`errors`, `warnings`, `infos`, `total`), the lists `diagnostics`, `errors`,
 * `warnings` and `infos`, and the `currencies` and `validators` of the parsed document (their
 * scalar fields only). Every list item has the fields documented in the README.
 */
export function buildReportContext(
  result: LintResult,
  file: string,
  options: ReportContextOptions = {},
): Record<string, unknown> {
  const diagnostics = result.diagnostics.map((d, i) => diagnosticView(d, i, file));
  const of = (severity: string) => diagnostics.filter((d) => d.severity === severity);
  const parsed = result.parsed as Record<string, unknown> | undefined;
  const list = (key: string): unknown[] => {
    const value = parsed?.[key];
    return Array.isArray(value) ? value.map(flatten) : [];
  };
  return {
    file,
    domain: options.domain ?? '',
    version: options.version ?? '',
    ok: result.ok,
    summary: {
      errors: result.counts.error,
      warnings: result.counts.warning,
      infos: result.counts.info,
      total: result.diagnostics.length,
    },
    diagnostics,
    errors: of('error'),
    warnings: of('warning'),
    infos: of('info'),
    hasFindings: result.diagnostics.length > 0,
    hasErrors: result.counts.error > 0,
    hasWarnings: result.counts.warning > 0,
    currencies: list('CURRENCIES'),
    validators: list('VALIDATORS'),
  };
}

export type BuiltinTemplateName = 'asciidoc' | 'confluence' | 'slack';

export interface BuiltinTemplate {
  description: string;
  source: string;
  /** Escaping suited to the target format; used for `{{name}}` (never `{{{name}}}`). */
  escape: (value: string) => string;
}

function singleLine(value: string): string {
  return value.replace(/\s*[\r\n]+\s*/g, ' ');
}

/** AsciiDoc table cells: `|` separates cells, so it is escaped, and line ends become spaces. */
function escapeAsciiDoc(value: string): string {
  return singleLine(value).replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
}

/** Confluence wiki markup: `|` separates cells and `{` opens a macro. */
function escapeConfluence(value: string): string {
  return singleLine(value).replace(/[\\|{}[\]]/g, (c) => `\\${c}`);
}

/** Slack mrkdwn only treats `&`, `<` and `>` specially. */
function escapeSlack(value: string): string {
  return singleLine(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

export const BUILTIN_TEMPLATES: Readonly<Record<BuiltinTemplateName, BuiltinTemplate>> = {
  asciidoc: {
    description: 'AsciiDoc audit report',
    escape: escapeAsciiDoc,
    source: `= stellar.toml audit: {{file}}
:toc:

== Summary

[cols="1,1,1,1"]
|===
|Errors |Warnings |Notes |Result

|{{summary.errors}}
|{{summary.warnings}}
|{{summary.infos}}
|{{#ok}}PASS{{/ok}}{{^ok}}FAIL{{/ok}}
|===

{{^hasFindings}}
No findings.
{{/hasFindings}}
{{#diagnostics}}
{{#isError}}
=== ERROR {{rule}}

{{/isError}}
{{#isWarning}}
=== WARNING {{rule}}

{{/isWarning}}
{{#isInfo}}
=== NOTE {{rule}}

{{/isInfo}}
{{message}}

{{#location}}
Location: {{file}}:{{location}}
{{/location}}
{{#path}}
Path: \`{{path}}\`
{{/path}}
{{#suggestion}}
Suggestion: {{suggestion}}
{{/suggestion}}

{{/diagnostics}}
`,
  },
  confluence: {
    description: 'Confluence wiki markup table',
    escape: escapeConfluence,
    source: `h2. stellar.toml audit: {{file}}

{{#ok}}{color:green}*PASS*{color}{{/ok}}{{^ok}}{color:red}*FAIL*{color}{{/ok}} - {{summary.errors}} error(s), {{summary.warnings}} warning(s), {{summary.infos}} note(s)

{{#hasFindings}}
||Severity||Rule||Location||Message||
{{/hasFindings}}
{{^hasFindings}}
_No findings._
{{/hasFindings}}
{{#diagnostics}}
|{{severity}}|{{rule}}|{{location}}|{{message}}|
{{/diagnostics}}
`,
  },
  slack: {
    description: 'Compact Slack text',
    escape: escapeSlack,
    source: `{{#ok}}:white_check_mark:{{/ok}}{{^ok}}:x:{{/ok}} *stellar.toml audit* \`{{file}}\`: {{summary.errors}} error(s), {{summary.warnings}} warning(s), {{summary.infos}} note(s)
{{#errors}}
- :red_circle: \`{{rule}}\` {{message}}{{#location}} (line {{line}}){{/location}}
{{/errors}}
{{#warnings}}
- :warning: \`{{rule}}\` {{message}}
{{/warnings}}
`,
  },
};

/** The names accepted by `--template` in place of a file path. */
export function isBuiltinTemplate(name: string): name is BuiltinTemplateName {
  return Object.prototype.hasOwnProperty.call(BUILTIN_TEMPLATES, name);
}

/**
 * Renders one lint result with a template source. `escape` defaults to HTML escaping; pass a
 * built-in template's own function to get the escaping suited to its format.
 */
export function renderReportTemplate(
  source: string,
  result: LintResult,
  file: string,
  options: ReportContextOptions & { escape?: (value: string) => string } = {},
): string {
  const engine = new ReportTemplateEngine(
    options.escape !== undefined ? { escape: options.escape } : {},
  );
  return engine.render(source, buildReportContext(result, file, options));
}
