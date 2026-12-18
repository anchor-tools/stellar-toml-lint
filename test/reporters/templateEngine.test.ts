import { afterEach, describe, expect, it } from 'vitest';
import {
  BUILTIN_TEMPLATES,
  FORBIDDEN_KEYS,
  ReportTemplateEngine,
  TemplateError,
  TemplateLimitError,
  TemplateSecurityError,
  TemplateSyntaxError,
  buildReportContext,
  escapeHtml,
  isBuiltinTemplate,
  renderReportTemplate,
  resolvePath,
  type BuiltinTemplateName,
} from '../../src/reporters/templateEngine.js';
import { lint } from '../../src/lint.js';
import type { LintResult } from '../../src/types.js';

const engine = new ReportTemplateEngine();
const render = (template: string, data: unknown = {}) => engine.render(template, data);

function failure(template: string, data: unknown = {}): TemplateError {
  try {
    render(template, data);
  } catch (error) {
    expect(error).toBeInstanceOf(TemplateError);
    return error as TemplateError;
  }
  throw new Error('expected the template to fail');
}

describe('interpolation', () => {
  it('escapes HTML and XML characters in {{name}}', () => {
    expect(render('{{v}}', { v: `<a href="x">'&'</a>` })).toBe(
      '&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;',
    );
    expect(escapeHtml('a&b')).toBe('a&amp;b');
  });

  it('does not escape {{{name}}} or {{&name}}', () => {
    expect(render('{{{v}}}|{{&v}}', { v: '<b>&</b>' })).toBe('<b>&</b>|<b>&</b>');
  });

  it('looks up dotted paths and the current item', () => {
    expect(render('{{a.b.c}}', { a: { b: { c: 'deep' } } })).toBe('deep');
    expect(render('{{#list}}[{{.}}]{{/list}}', { list: ['x', 'y'] })).toBe('[x][y]');
    expect(render('{{list.1}}', { list: ['x', 'y'] })).toBe('y');
  });

  it('prints numbers, booleans and bigints, and nothing for missing or structured values', () => {
    expect(render('{{n}} {{t}} {{f}} {{big}}', { n: 3, t: true, f: false, big: 10n })).toBe(
      '3 true false 10',
    );
    expect(
      render('[{{missing}}][{{nul}}][{{obj}}][{{arr}}][{{a.missing.deeper}}]', {
        nul: null,
        obj: { x: 1 },
        arr: [1],
        a: {},
      }),
    ).toBe('[][][][][]');
  });

  it('drops comments, including multi-line ones', () => {
    expect(render('a{{! note }}b{{!\n multi\n line }}c')).toBe('abc');
  });

  it('allows spaces inside the braces', () => {
    expect(render('{{ v }}|{{{ v }}}|{{ # list }}x{{ / list }}', { v: 'ok', list: [1] })).toBe(
      'ok|ok|x',
    );
  });

  it('uses the innermost context that has the name, then the outer ones', () => {
    const data = { name: 'outer', items: [{ name: 'inner' }, {}] };
    expect(render('{{#items}}{{name}},{{/items}}', data)).toBe('inner,outer,');
    expect(render('{{#items}}{{name.x}}|{{/items}}', data)).toBe('||');
  });
});

describe('sections', () => {
  it('repeats for each item of a list, in order', () => {
    expect(render('{{#n}}{{v}},{{/n}}', { n: [{ v: 1 }, { v: 2 }, { v: 3 }] })).toBe('1,2,3,');
  });

  it('renders once for an object and for a truthy scalar', () => {
    expect(render('{{#o}}{{k}}{{/o}}', { o: { k: 'v' } })).toBe('v');
    expect(render('{{#flag}}yes{{/flag}}', { flag: true })).toBe('yes');
    expect(render('{{#s}}{{.}}{{/s}}', { s: 'text' })).toBe('text');
    expect(render('{{#n}}{{.}}{{/n}}', { n: 7 })).toBe('7');
  });

  it.each([false, null, undefined, 0, '', Number.NaN, []])('skips for %j', (value) => {
    expect(render('{{#v}}shown{{/v}}', { v: value })).toBe('');
    expect(render('{{^v}}none{{/v}}', { v: value })).toBe('none');
  });

  it('renders an inverted section only when the value is falsy or empty', () => {
    expect(render('{{^v}}none{{/v}}', { v: [1] })).toBe('');
    expect(render('{{^v}}none{{/v}}', {})).toBe('none');
    expect(render('{{^errors}}clean{{/errors}}{{#errors}}bad{{/errors}}', { errors: [] })).toBe(
      'clean',
    );
  });

  it('nests loops and reaches outer context from the inner one', () => {
    const data = {
      title: 'T',
      files: [
        { name: 'a', issues: [{ id: 1 }, { id: 2 }] },
        { name: 'b', issues: [] },
        { name: 'c', issues: [{ id: 3 }] },
      ],
    };
    const template =
      '{{#files}}{{name}}:{{#issues}}{{id}}@{{name}}/{{title}} {{/issues}}{{^issues}}-{{/issues}};{{/files}}';
    expect(render(template, data)).toBe('a:1@a/T 2@a/T ;b:-;c:3@c/T ;');
  });

  it('does not let an inner dotted path fall back to an outer context', () => {
    expect(render('{{#a}}{{b.c}}{{/a}}', { a: { b: {} }, b: { c: 'outer' } })).toBe('');
  });

  it('treats the length of a list or a string as a value', () => {
    expect(render('{{items.length}} {{name.length}}', { items: [1, 2, 3], name: 'abcd' })).toBe(
      '3 4',
    );
    expect(render('{{name.other}}', { name: 'abcd' })).toBe('');
  });
});

describe('standalone lines', () => {
  it('leaves no blank line for a tag alone on its line', () => {
    const template = 'start\n{{#items}}\n- {{.}}\n{{/items}}\nend\n';
    expect(render(template, { items: ['a', 'b'] })).toBe('start\n- a\n- b\nend\n');
  });

  it('strips indentation around a standalone tag', () => {
    expect(render('x\n  {{#t}}  \n  in\n  {{/t}}\ny', { t: true })).toBe('x\n  in\ny');
  });

  it('drops a comment line and an inverted section line', () => {
    expect(render('a\n{{! gone }}\nb\n{{^none}}\nshown\n{{/none}}\nc', {})).toBe('a\nb\nshown\nc');
  });

  it('handles CRLF line ends', () => {
    expect(render('a\r\n{{#t}}\r\nb\r\n{{/t}}\r\nc', { t: true })).toBe('a\r\nb\r\nc');
  });

  it('keeps a line that also has a variable or text', () => {
    expect(render('{{#t}}x{{/t}}\n', { t: true })).toBe('x\n');
    expect(render('{{#t}}\n{{v}}\n{{/t}}', { t: true, v: 'y' })).toBe('y\n');
    expect(render('  {{v}}  \n', { v: 'z' })).toBe('  z  \n');
  });

  it('keeps a trailing standalone tag without a final newline', () => {
    expect(render('a\n{{#t}}\nb\n{{/t}}', { t: true })).toBe('a\nb\n');
  });
});

describe('syntax errors', () => {
  it('reports an unclosed tag with its line and column', () => {
    const error = failure('line one\n  text {{broken');
    expect(error).toBeInstanceOf(TemplateSyntaxError);
    expect(error.line).toBe(2);
    expect(error.column).toBe(8);
    expect(error.message).toBe('Unclosed tag, expected "}}" (line 2, column 8)');
  });

  it('reports an unclosed triple tag', () => {
    const error = failure('{{{raw}}');
    expect(error.message).toContain('expected "}}}"');
    expect([error.line, error.column]).toEqual([1, 1]);
  });

  it('reports an unclosed section where it was opened', () => {
    const error = failure('a\nb\n  {{#items}}\n{{name}}');
    expect(error).toBeInstanceOf(TemplateSyntaxError);
    expect(error.message).toContain('Unclosed section {{#items}}');
    expect([error.line, error.column]).toEqual([3, 3]);
  });

  it('reports a closing tag with nothing open', () => {
    const error = failure('x\n{{/items}}');
    expect(error.message).toContain('Unexpected closing tag {{/items}}');
    expect([error.line, error.column]).toEqual([2, 1]);
  });

  it('reports a mismatched closing tag with both positions', () => {
    const error = failure('{{#a}}\n{{#b}}\nx {{/a}}');
    expect(error.message).toContain(
      'Expected {{/b}} to close the section opened at line 2, column 1',
    );
    expect(error.message).toContain('found {{/a}}');
    expect([error.line, error.column]).toEqual([3, 3]);
  });

  it('reports an empty tag and an invalid name', () => {
    expect(failure('{{}}').message).toContain('Empty tag');
    expect(failure('{{ }}').message).toContain('Empty tag');
    for (const bad of ['a b', 'a..b', '.a', 'a.', '-a', 'a;b', 'a/b', '$x']) {
      const error = failure(`{{${bad}}}`);
      expect(error).toBeInstanceOf(TemplateSyntaxError);
      expect(error.message).toContain('Invalid tag name');
    }
  });

  it('rejects partials and delimiter changes with a location', () => {
    const partial = failure('hi\n{{> other}}');
    expect(partial.message).toContain('Partials');
    expect([partial.line, partial.column]).toEqual([2, 1]);
    expect(failure('{{=<% %>=}}').message).toContain('Delimiter changes');
  });

  it('counts columns after multi-line comments', () => {
    const error = failure('{{! a\nb }}{{#x}}');
    expect([error.line, error.column]).toEqual([2, 5]);
  });
});

describe('sandbox', () => {
  afterEach(() => {
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(Object.prototype.hasOwnProperty.call(Object.prototype, 'polluted')).toBe(false);
  });

  it.each([
    '{{__proto__}}',
    '{{{__proto__}}}',
    '{{constructor}}',
    '{{prototype}}',
    '{{a.__proto__.polluted}}',
    '{{a.constructor.name}}',
    '{{a.b.prototype}}',
    '{{#constructor}}x{{/constructor}}',
    '{{^__proto__}}x{{/__proto__}}',
    '{{&constructor}}',
  ])('refuses %s when the template is compiled', (template) => {
    const error = failure(template);
    expect(error).toBeInstanceOf(TemplateSecurityError);
    expect(error.message).toMatch(/is not allowed in a template/);
    expect(error.line).toBe(1);
  });

  it('reports the location of the forbidden name', () => {
    const error = failure('ok\n  {{a.__proto__}}');
    expect([error.line, error.column]).toEqual([2, 3]);
  });

  it('exports the forbidden names', () => {
    expect([...FORBIDDEN_KEYS].sort()).toEqual(['__proto__', 'constructor', 'prototype']);
  });

  it('never reads inherited properties', () => {
    const data = { own: 'yes' };
    expect(render('{{toString}}|{{hasOwnProperty}}|{{valueOf}}|{{isPrototypeOf}}', data)).toBe(
      '|||',
    );
    expect(render('{{own.toString}}|{{own.constructor_}}', data)).toBe('|');
    expect(render('{{#toString}}x{{/toString}}{{^toString}}none{{/toString}}', data)).toBe('none');
  });

  it('does not reach the prototype of data that holds a __proto__ key of its own', () => {
    const hostile = JSON.parse('{"__proto__": {"polluted": "yes"}, "safe": "ok"}') as unknown;
    expect(render('{{safe}}|{{polluted}}|{{#polluted}}x{{/polluted}}', hostile)).toBe('ok||');
  });

  it('never calls a function found in the data', () => {
    let called = false;
    const data = {
      fn: () => {
        called = true;
        return 'boom';
      },
      nested: { fn: () => 'x' },
    };
    expect(render('{{fn}}|{{{fn}}}|{{nested.fn}}|{{#fn}}x{{/fn}}', data)).toBe('|||');
    expect(called).toBe(false);
  });

  it('prints structured values as nothing instead of leaking their shape', () => {
    expect(render('{{o}}{{a}}', { o: { secret: 1 }, a: [{ secret: 2 }] })).toBe('');
    expect(render('{{s}}', { s: Symbol('x') })).toBe('');
  });

  it('does not treat a template body as code', () => {
    // Nothing here is a tag, so it is output verbatim.
    const text = '${process.exit(1)} `${1+1}` <script>alert(1)</script> {% raw %} {x}';
    expect(render(text)).toBe(text);
    expect(render('{{v}}', { v: '{{constructor}}' })).toBe('{{constructor}}');
  });

  it('does not use eval or the Function constructor in its own source', async () => {
    const { readFile } = await import('node:fs/promises');
    const { fileURLToPath } = await import('node:url');
    const source = await readFile(
      fileURLToPath(new URL('../../src/reporters/templateEngine.ts', import.meta.url)),
      'utf8',
    );
    const code = source
      .split('\n')
      .filter((line) => !/^\s*(\*|\/\/|\/\*)/.test(line))
      .join('\n');
    expect(code).not.toMatch(/\beval\s*\(/);
    expect(code).not.toMatch(/new\s+Function\b/);
    expect(code).not.toMatch(/\bimport\s*\(/);
    expect(code).not.toMatch(/\brequire\s*\(/);
  });
});

describe('limits', () => {
  it('caps the nesting of sections at compile time', () => {
    const small = new ReportTemplateEngine({ limits: { maxDepth: 2 } });
    expect(small.render('{{#a}}{{#a}}x{{/a}}{{/a}}', { a: true })).toBe('x');
    let error: unknown;
    try {
      small.render('{{#a}}\n{{#a}}{{#a}}x{{/a}}{{/a}}{{/a}}', { a: true });
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(TemplateLimitError);
    expect((error as TemplateLimitError).message).toContain('nested more than 2 deep');
    expect((error as TemplateLimitError).line).toBe(2);
  });

  it('accepts the default depth and refuses one level more', () => {
    const nest = (n: number) => '{{#a}}'.repeat(n) + 'x' + '{{/a}}'.repeat(n);
    expect(render(nest(32), { a: true })).toBe('x');
    expect(() => render(nest(33), { a: true })).toThrow(TemplateLimitError);
  });

  it('caps the number of loop iterations in one render', () => {
    const small = new ReportTemplateEngine({ limits: { maxIterations: 10 } });
    const items = Array.from({ length: 11 }, (_, i) => i);
    expect(small.render('{{#i}}.{{/i}}', { i: items.slice(0, 10) })).toBe('..........');
    expect(() => small.render('{{#i}}.{{/i}}', { i: items })).toThrow(
      /More than 10 loop iterations/,
    );
    // Nested loops multiply, and are counted together.
    expect(() => small.render('{{#i}}{{#i}}.{{/i}}{{/i}}', { i: items.slice(0, 5) })).toThrow(
      TemplateLimitError,
    );
  });

  it('caps the size of the output', () => {
    const small = new ReportTemplateEngine({ limits: { maxOutputLength: 20 } });
    expect(small.render('{{v}}', { v: 'x'.repeat(20) })).toHaveLength(20);
    expect(() => small.render('{{v}}', { v: 'x'.repeat(21) })).toThrow(/output grew past 20/);
    expect(() => small.render('{{#i}}0123456789{{/i}}', { i: [1, 2, 3] })).toThrow(
      TemplateLimitError,
    );
  });

  it('caps the length of the template', () => {
    const small = new ReportTemplateEngine({ limits: { maxTemplateLength: 8 } });
    expect(small.render('12345678')).toBe('12345678');
    const error = (() => {
      try {
        small.compile('123456789');
      } catch (e) {
        return e as TemplateLimitError;
      }
      return undefined;
    })();
    expect(error).toBeInstanceOf(TemplateLimitError);
    expect(error?.line).toBeUndefined();
    expect(error?.message).toBe('The template is 9 characters long; the limit is 8');
  });

  it('stops a template that multiplies its output with nested loops', () => {
    const data = { a: Array.from({ length: 200 }, (_, i) => i) };
    const bomb = '{{#a}}{{#a}}{{#a}}{{#a}}{{#a}}x{{/a}}{{/a}}{{/a}}{{/a}}{{/a}}';
    const started = Date.now();
    expect(() => render(bomb, data)).toThrow(TemplateLimitError);
    expect(Date.now() - started).toBeLessThan(5000);
  });
});

describe('compile once, render many', () => {
  it('renders the same compiled template against different data', () => {
    const compiled = engine.compile('Hello {{who}}!');
    expect(compiled.render({ who: 'a' })).toBe('Hello a!');
    expect(compiled.render({ who: 'b' })).toBe('Hello b!');
    expect(compiled.render({})).toBe('Hello !');
  });

  it('uses a custom escape function for {{name}} only', () => {
    const upper = new ReportTemplateEngine({ escape: (v) => v.toUpperCase() });
    expect(upper.render('{{a}}|{{{a}}}', { a: 'x<y' })).toBe('X<Y|x<y');
  });
});

describe('report context', () => {
  const toml = `
VERSION = "2.0.0"
NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"
[[CURRENCIES]]
code = "USD"
issuer = "not-a-key"
desc = "Dollar"
[[VALIDATORS]]
ALIAS = "v1"
`;
  const result = lint(toml);

  it('exposes the counts, lists and parsed data a template needs', () => {
    const context = buildReportContext(result, 'stellar.toml', {
      version: '1.2.3',
      domain: 'ex.test',
    });
    expect(context).toMatchObject({
      file: 'stellar.toml',
      domain: 'ex.test',
      version: '1.2.3',
      ok: result.ok,
      hasFindings: result.diagnostics.length > 0,
      hasErrors: result.counts.error > 0,
      hasWarnings: result.counts.warning > 0,
    });
    expect((context.summary as Record<string, number>).total).toBe(result.diagnostics.length);
    expect((context.summary as Record<string, number>).errors).toBe(result.counts.error);
    expect(context.currencies).toEqual([{ code: 'USD', issuer: 'not-a-key', desc: 'Dollar' }]);
    expect(context.validators).toEqual([{ ALIAS: 'v1' }]);
    const first = (context.diagnostics as Record<string, unknown>[])[0]!;
    expect(first).toMatchObject({ index: 1, file: 'stellar.toml' });
    expect(Object.keys(first)).toEqual(
      expect.arrayContaining([
        'rule',
        'severity',
        'message',
        'location',
        'isError',
        'isWarning',
        'isInfo',
      ]),
    );
  });

  it('splits the findings by severity', () => {
    const context = buildReportContext(result, 'f');
    const count = (key: string) => (context[key] as unknown[]).length;
    expect(count('errors')).toBe(result.counts.error);
    expect(count('warnings')).toBe(result.counts.warning);
    expect(count('infos')).toBe(result.counts.info);
  });

  it('builds a position string only when the finding has one', () => {
    const synthetic: LintResult = {
      ok: true,
      counts: { error: 0, warning: 1, info: 0 },
      diagnostics: [
        {
          rule: 'r',
          severity: 'warning',
          category: 'general',
          message: 'm',
          position: { line: 4, column: 9 },
          helpUri: 'https://example.test',
        },
        { rule: 'r2', severity: 'warning', category: 'general', message: 'm2' },
      ],
    };
    const items = buildReportContext(synthetic, 'f').diagnostics as Record<string, unknown>[];
    expect(items[0]).toMatchObject({
      location: '4:9',
      line: 4,
      column: 9,
      helpUri: 'https://example.test',
    });
    expect(items[1]).toMatchObject({ location: '', line: '', column: '', path: '', helpUri: '' });
    expect(buildReportContext(synthetic, 'f').currencies).toEqual([]);
  });

  it('keeps only scalar fields of parsed lists and skips forbidden keys', () => {
    const hostile = JSON.parse(
      '{"CURRENCIES":[{"code":"A","__proto__":"x","nested":{"a":1},"list":[1],"n":2,"ok":true}, 5]}',
    ) as unknown;
    const synthetic: LintResult = {
      ok: true,
      counts: { error: 0, warning: 0, info: 0 },
      diagnostics: [],
      parsed: hostile as LintResult['parsed'],
    };
    const context = buildReportContext(synthetic, 'f');
    expect(context.currencies).toEqual([{ code: 'A', n: 2, ok: true }, {}]);
  });

  it('renders a template against a lint result', () => {
    const text = renderReportTemplate(
      '{{file}}: {{summary.errors}} error(s){{#errors}}\n- {{rule}}{{/errors}}',
      result,
      'a.toml',
    );
    expect(text.startsWith(`a.toml: ${result.counts.error} error(s)\n- `)).toBe(true);
  });
});

describe('built-in templates', () => {
  const names = Object.keys(BUILTIN_TEMPLATES) as BuiltinTemplateName[];
  const dirty = lint(`
VERSION = "2.0.0"
NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"
[[CURRENCIES]]
code = "USD"
issuer = "not-a-key"
`);
  const clean: LintResult = {
    ok: true,
    counts: { error: 0, warning: 0, info: 0 },
    diagnostics: [],
  };

  it('knows its names and nothing inherited', () => {
    expect(names.sort()).toEqual(['asciidoc', 'confluence', 'slack']);
    for (const name of names) expect(isBuiltinTemplate(name)).toBe(true);
    for (const other of ['nope', 'constructor', '__proto__', 'toString', '']) {
      expect(isBuiltinTemplate(other)).toBe(false);
    }
  });

  it.each(names)(
    'compiles and renders %s for a result with findings and for a clean one',
    (name) => {
      const builtin = BUILTIN_TEMPLATES[name];
      expect(builtin.description).not.toBe('');
      const withFindings = renderReportTemplate(builtin.source, dirty, 'a.toml', {
        escape: builtin.escape,
      });
      const without = renderReportTemplate(builtin.source, clean, 'a.toml', {
        escape: builtin.escape,
      });
      expect(withFindings).toContain('a.toml');
      expect(without).toContain('a.toml');
      expect(withFindings.length).toBeGreaterThan(without.length);
      for (const text of [withFindings, without]) {
        expect(text).not.toMatch(/\{\{|\}\}/);
        expect(text).not.toMatch(/\n\n\n/);
      }
    },
  );

  it('writes an AsciiDoc report with a summary table and a section per finding', () => {
    const text = renderReportTemplate(BUILTIN_TEMPLATES.asciidoc.source, dirty, 'a.toml', {
      escape: BUILTIN_TEMPLATES.asciidoc.escape,
    });
    expect(text).toContain('= stellar.toml audit: a.toml');
    expect(text).toContain('|===');
    expect(text).toMatch(/=== (ERROR|WARNING|NOTE) /);
    expect(text).toContain('FAIL');
    expect(
      renderReportTemplate(BUILTIN_TEMPLATES.asciidoc.source, clean, 'a.toml', {
        escape: BUILTIN_TEMPLATES.asciidoc.escape,
      }),
    ).toMatch(/PASS[\s\S]*No findings\./);
  });

  it('writes a Confluence table with a header row once', () => {
    const text = renderReportTemplate(BUILTIN_TEMPLATES.confluence.source, dirty, 'a.toml', {
      escape: BUILTIN_TEMPLATES.confluence.escape,
    });
    expect(text).toContain('h2. stellar.toml audit: a.toml');
    expect(text.match(/\|\|Severity\|\|/g)).toHaveLength(1);
    expect(text).toMatch(/\|error\|/);
    expect(
      renderReportTemplate(BUILTIN_TEMPLATES.confluence.source, clean, 'a.toml', {
        escape: BUILTIN_TEMPLATES.confluence.escape,
      }),
    ).toContain('_No findings._');
  });

  it('writes compact Slack text', () => {
    const text = renderReportTemplate(BUILTIN_TEMPLATES.slack.source, dirty, 'a.toml', {
      escape: BUILTIN_TEMPLATES.slack.escape,
    });
    expect(text.split('\n')[0]).toContain(':x: *stellar.toml audit*');
    expect(text).toContain(':red_circle:');
    expect(
      renderReportTemplate(BUILTIN_TEMPLATES.slack.source, clean, 'a.toml', {
        escape: BUILTIN_TEMPLATES.slack.escape,
      }),
    ).toBe(
      ':white_check_mark: *stellar.toml audit* `a.toml`: 0 error(s), 0 warning(s), 0 note(s)\n',
    );
  });

  describe('escaping suited to each target format', () => {
    const hostile: LintResult = {
      ok: false,
      counts: { error: 1, warning: 0, info: 0 },
      diagnostics: [
        {
          rule: 'r',
          severity: 'error',
          category: 'general',
          message: 'a | b {macro} <tag> & [x]\nsecond line',
        },
      ],
    };
    const out = (name: BuiltinTemplateName) =>
      renderReportTemplate(BUILTIN_TEMPLATES[name].source, hostile, 'f.toml', {
        escape: BUILTIN_TEMPLATES[name].escape,
      });

    it('escapes the table separator in AsciiDoc and joins lines', () => {
      expect(out('asciidoc')).toContain('a \\| b {macro} <tag> & [x] second line');
    });

    it('escapes pipes, braces and brackets in Confluence', () => {
      expect(out('confluence')).toContain('a \\| b \\{macro\\} <tag> & \\[x\\] second line');
    });

    it('escapes only the three characters Slack treats specially', () => {
      expect(out('slack')).toContain('a | b {macro} &lt;tag&gt; &amp; [x] second line');
    });
  });
});

describe('evaluation-time sandbox', () => {
  it('refuses forbidden names even when the compiler is bypassed', () => {
    const data = JSON.parse('{"__proto__": {"x": 1}, "a": {"b": 1}}') as unknown;
    for (const path of [
      '__proto__',
      'a.__proto__',
      'a.constructor',
      'a.prototype',
      'constructor.name',
    ]) {
      expect(resolvePath(path, [data])).toBeUndefined();
    }
    expect(resolvePath('a.b', [data])).toBe(1);
  });

  it('does not look inside numbers, booleans or null', () => {
    expect(render('{{n.x}}|{{b.x}}', { n: 5, b: true })).toBe('|');
    expect(resolvePath('.', [1, 2])).toBe(2);
  });
});
