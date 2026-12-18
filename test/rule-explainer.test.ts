import { describe, expect, it } from 'vitest';
import {
  RULE_DOCS,
  RuleExplainer,
  buildRuleCatalog,
  formatRuleCard,
  formatRuleJson,
  formatRuleList,
  formatRuleMarkdown,
  suggestRuleIds,
  type RuleDocumentation,
} from '../src/cli/ruleExplainer.js';
import { lint } from '../src/lint.js';
import { allRules } from '../src/rules/index.js';
import type { Rule, RuleCategory, Severity } from '../src/types.js';

function makeDoc(overrides: Partial<RuleDocumentation> = {}): RuleDocumentation {
  const severity = overrides.severity ?? 'error';
  return {
    id: 'test/rule',
    summary: 'A rule summary',
    severity,
    defaultSeverity: severity,
    category: 'file',
    specSection: 'SEP-1 Specification',
    specUrl: 'https://example.com/spec',
    rationale: 'Why the rule matters.',
    fixable: false,
    autofixable: false,
    presets: [],
    ...overrides,
  };
}

function fakeRule(overrides: Partial<Rule> = {}): Rule {
  return {
    id: 'custom/empty-description',
    category: 'file' as RuleCategory,
    severity: 'info' as Severity,
    description: '',
    run() {},
    ...overrides,
  };
}

describe('rule documentation catalog', () => {
  it('documents every registered rule with structured metadata', () => {
    const catalog = buildRuleCatalog(allRules);
    expect(Object.keys(catalog).sort()).toEqual(allRules.map((rule) => rule.id).sort());

    for (const rule of allRules) {
      const doc = catalog[rule.id];
      expect(doc, rule.id).toBeDefined();
      if (!doc) continue;
      expect(doc.id).toBe(rule.id);
      expect(doc.summary).toBe(rule.description);
      expect(doc.summary.length).toBeGreaterThan(0);
      expect(doc.severity).toBe(rule.severity);
      expect(doc.defaultSeverity).toBe(rule.severity);
      expect(doc.category).toBe(rule.category);
      expect(doc.specSection.length).toBeGreaterThan(0);
      expect(doc.specUrl).toMatch(/^https:\/\//);
      expect(doc.rationale.length).toBeGreaterThan(0);
      expect(doc.fixable).toBe(doc.autofixable);
      expect(Array.isArray(doc.presets)).toBe(true);
      for (const preset of doc.presets) {
        expect(['validator', 'anchor-sep24', 'issuer']).toContain(preset);
      }
    }
  });

  it('fills in fallback metadata for a sparse rule and handles an empty description', () => {
    const catalog = buildRuleCatalog([fakeRule()]);
    const doc = catalog['custom/empty-description'];
    expect(doc).toBeDefined();
    if (!doc) return;
    expect(doc.rationale).toContain('SEP-1 requires');
    expect(doc.presets).toEqual(['validator', 'anchor-sep24', 'issuer']);
    expect(doc.invalidExample).toBeUndefined();
    expect(doc.validExample).toBeUndefined();
    expect(formatRuleCard(doc)).toContain('No offline TOML example');
  });

  it('has invalid examples that trigger their exact rule and valid examples that are clean', () => {
    const documented = Object.values(RULE_DOCS).filter(
      (doc) => doc.invalidExample !== undefined || doc.validExample !== undefined,
    );
    expect(documented.length).toBeGreaterThan(50);

    for (const doc of documented) {
      expect(doc.invalidExample, `${doc.id} invalid example`).toBeDefined();
      expect(doc.validExample, `${doc.id} valid example`).toBeDefined();
      if (doc.invalidExample === undefined || doc.validExample === undefined) continue;

      const invalid = lint(doc.invalidExample);
      expect(
        invalid.diagnostics.some((diagnostic) => diagnostic.rule === doc.id),
        `${doc.id} invalid example produced: ${invalid.diagnostics
          .map((diagnostic) => diagnostic.rule)
          .join(', ')}`,
      ).toBe(true);

      const valid = lint(doc.validExample);
      expect(
        valid.diagnostics.map((diagnostic) => `${diagnostic.rule}: ${diagnostic.message}`),
        `${doc.id} valid example should be clean`,
      ).toEqual([]);
    }
  });

  it('marks mechanically fixable rules and preset membership', () => {
    expect(RULE_DOCS['network/passphrase']?.fixable).toBe(true);
    expect(RULE_DOCS['network/passphrase']?.autofixable).toBe(true);
    expect(RULE_DOCS['documentation/phone-e164']?.fixable).toBe(true);
    expect(RULE_DOCS['general/version']?.fixable).toBe(false);
    expect(RULE_DOCS['general/version']?.presets).toContain('validator');
  });
});

describe('rule id suggestions', () => {
  it('returns the closest registered ids for a typo', () => {
    const suggestions = suggestRuleIds('general/versionz');
    expect(suggestions).toContain('general/version');
    expect(suggestRuleIds('')).toEqual([]);
    expect(
      suggestRuleIds('currencies/issuance-exclusiv', ['currencies/issuance-exclusive']),
    ).toEqual(['currencies/issuance-exclusive']);
  });

  it('still returns the nearest id when every distance is above the typo threshold', () => {
    expect(suggestRuleIds('zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz', ['a/b', 'c/d'], 1)).toHaveLength(1);
  });
});

describe('rule card renderers', () => {
  it('renders ANSI cards with colour, long examples, and wrapped rationale', () => {
    const doc = makeDoc({
      id: 'long/example',
      summary: 'A long example rule',
      severity: 'warning',
      defaultSeverity: 'warning',
      fixable: true,
      autofixable: true,
      presets: ['validator', 'issuer'],
      rationale: Array.from({ length: 30 }, (_, index) => `rationale-word-${index}`).join(' '),
      invalidExample: `KEY = "${'x'.repeat(700)}"\n`,
      validExample: 'KEY = "ok"\n',
    });
    const card = formatRuleCard(doc, { color: true });
    expect(card).toContain('\u001b[');
    expect(card).toContain('long/example');
    expect(card).toContain('Summary');
    expect(card).toContain('warning');
    expect(card).toContain('yes');
    expect(card).toContain('validator, issuer');
    expect(card).toContain('Invalid example');
    expect(card).toContain('Valid example');
    expect(card).toContain('...');
    expect(card).toContain('rationale-word-29');
  });

  it('renders plain cards for error, info, no-preset and no-example rules', () => {
    for (const severity of ['error', 'warning', 'info'] as const) {
      const doc = makeDoc({
        id: `${severity}/rule`,
        severity,
        defaultSeverity: severity,
        rationale: 'Short rationale.',
        invalidExample: 'A = 1\n',
        validExample: 'A = 2\n',
      });
      const card = formatRuleCard(doc);
      expect(card).not.toContain('\u001b[');
      expect(card).toContain(severity);
      expect(card).toContain('none');
      expect(card).toContain('Invalid example');
    }
  });

  it('wraps an empty rationale safely', () => {
    const card = formatRuleCard(makeDoc({ rationale: '' }));
    expect(card).toContain('Why it matters');
  });

  it('renders JSON and Markdown with and without examples', () => {
    const withExamples = makeDoc({
      invalidExample: 'BAD = true\n',
      validExample: 'BAD = false\n',
      presets: ['anchor-sep24'],
    });
    expect(JSON.parse(formatRuleJson(withExamples))).toMatchObject({
      id: 'test/rule',
      summary: 'A rule summary',
      defaultSeverity: 'error',
      autofixable: false,
      presets: ['anchor-sep24'],
      invalidExample: 'BAD = true\n',
    });
    const markdown = formatRuleMarkdown(withExamples);
    expect(markdown).toContain('# `test/rule`');
    expect(markdown).toContain('## Invalid example');
    expect(markdown).toContain('```toml');
    expect(markdown).toContain('anchor-sep24');
    expect(markdown).toContain('**Autofixable:** no');

    const fixableMarkdown = formatRuleMarkdown(
      makeDoc({ id: 'fixable/rule', fixable: true, autofixable: true }),
    );
    expect(fixableMarkdown).toContain('**Autofixable:** yes');

    const bare = makeDoc({ id: 'bare/rule' });
    const bareMarkdown = formatRuleMarkdown(bare);
    expect(bareMarkdown).toContain('**Presets:** none');
    expect(bareMarkdown).not.toContain('## Invalid example');
  });
});

describe('rule list formatter', () => {
  it('filters by category, fixable-only, and handles empty and singular lists', () => {
    const docs = Object.values(RULE_DOCS);
    const currency = formatRuleList(docs, { category: 'currencies' });
    expect(currency).toContain('rules');
    expect(currency).toContain('currencies/');
    expect(currency).not.toContain('general/version');
    expect(formatRuleList(docs, { category: 'no-such-category' })).toBe('0 rules\n');

    const fixable = formatRuleList(docs, { fixableOnly: true });
    expect(fixable).toContain('documentation/phone-e164');
    expect(fixable).not.toContain('general/version');

    const single = formatRuleList([makeDoc({ id: 'one/rule' })]);
    expect(single.startsWith('1 rule\n')).toBe(true);

    const colored = formatRuleList(
      [
        makeDoc({ id: 'z/rule', severity: 'warning', defaultSeverity: 'warning' }),
        makeDoc({
          id: 'a/rule',
          severity: 'info',
          defaultSeverity: 'info',
          fixable: true,
          autofixable: true,
        }),
        makeDoc({ id: 'm/rule', severity: 'error', defaultSeverity: 'error' }),
      ],
      { color: true, fixableOnly: true, category: 'file' },
    );
    expect(colored).toContain('\u001b[');
    expect(colored).toContain('1 rule');
    expect(colored).toContain('a/rule');
    expect(colored).not.toContain('m/rule');
  });
});

describe('RuleExplainer facade', () => {
  it('looks up ids, suggests alternatives, and lists documents', () => {
    const explainer = new RuleExplainer();
    const ids = explainer.ids();
    expect(ids.length).toBe(allRules.length);
    expect([...ids].sort()).toEqual(ids);
    expect(explainer.get('general/version')?.id).toBe('general/version');
    expect(explainer.get('missing/rule')).toBeUndefined();
    expect(explainer.suggest('general/versionz', 1)).toEqual(['general/version']);
    expect(
      explainer.listDocs({ category: 'currencies' }).every((doc) => doc.category === 'currencies'),
    ).toBe(true);
    expect(explainer.listDocs({ fixableOnly: true }).every((doc) => doc.fixable)).toBe(true);
    expect(explainer.list({ category: 'currencies' })).toContain('currencies/issuance-exclusive');
  });

  it('renders text, JSON, and Markdown explanations', () => {
    const explainer = new RuleExplainer();
    expect(explainer.explain('general/version')).toContain('Why it matters');
    expect(JSON.parse(explainer.explain('general/version', { format: 'json' })).id).toBe(
      'general/version',
    );
    expect(explainer.explain('general/version', { format: 'markdown' })).toContain(
      '# `general/version`',
    );
  });

  it('throws with suggestions for unknown ids and without suggestions for empty ids', () => {
    const explainer = new RuleExplainer();
    expect(() => explainer.explain('general/versionz')).toThrow(/Did you mean: general\/version/);
    expect(() => explainer.explain('')).toThrow('Unknown rule id "".');
  });
});
