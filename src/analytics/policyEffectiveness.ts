/**
 * Rule-configuration effectiveness: which settings win, which are dead, and what rules cost.
 *
 * Enterprise setups layer a preset, a `.stellartomlrc.json`, a custom policy pack, command-line
 * overrides and inline suppression comments. Over time those layers conflict: a config quietly
 * turns off a security rule a preset made an error, a `# stellar-toml-lint-disable` comment keeps
 * suppressing a rule that no longer fires, and a custom policy rule reuses the id of a built-in
 * check. This module answers three questions about such a setup:
 *
 * 1. {@link PolicyEffectivenessAnalyzer.trace} resolves every rule through the layers in
 *    precedence order and reports shadowed, silenced and unknown settings.
 * 2. {@link PolicyEffectivenessAnalyzer.analyzeDirectives} finds inline disable directives that
 *    suppress nothing, with the exact file, line and column of each, and flags wildcard
 *    directives that are broader than they need to be.
 * 3. {@link PolicyEffectivenessAnalyzer.profile} runs each rule over a corpus and reports how
 *    often it fires and how long it takes, to find rules that never fire, that always fire
 *    together with another, or that are slow.
 *
 * # Inline directives
 *
 * The directive syntax follows ESLint's, in TOML comments:
 *
 * | Directive                                   | Covers                                  |
 * | ------------------------------------------ | --------------------------------------- |
 * | `# stellar-toml-lint-disable-next-line r1, r2` | the next line                         |
 * | `# stellar-toml-lint-disable-line r1`       | the line the comment is on              |
 * | `# stellar-toml-lint-disable r1`            | from here until a matching `-enable`    |
 * | `# stellar-toml-lint-enable r1`             | ends a `-disable` for those rules       |
 *
 * A directive without rule names, or with `*`, covers every rule; `category/*` covers one
 * category. Text after ` -- ` is a free-form reason and is ignored. This module only analyzes the
 * directives; the report says plainly which are unused so they can be removed.
 */
import { parse } from 'smol-toml';
import type { Diagnostic, Position, Rule, RuleContext, RuleOverrides, Severity } from '../types.js';
import { lint } from '../lint.js';
import { SourceIndex } from '../source-index.js';
import { allRules } from '../rules/index.js';
import { securityRuleIds } from '../rules/security.js';

// --------------------------------------------------------------------------------------
// Configuration layers
// --------------------------------------------------------------------------------------

export type LayerKind = 'preset' | 'config' | 'policy' | 'cli';
export type Setting = Severity | 'off';

/** One source of rule settings. Layers are given from lowest to highest precedence. */
export interface ConfigLayer {
  /** Shown in findings, such as `preset:anchor-sep24` or `.stellartomlrc.json`. */
  name: string;
  kind: LayerKind;
  rules: RuleOverrides;
}

export interface LayerSetting {
  layer: string;
  setting: Setting;
}

export interface RuleResolution {
  rule: string;
  category: string;
  /** The severity the rule has when no layer sets it. */
  defaultSeverity: Severity;
  /** What the rule ends up as. */
  effective: Setting;
  /** The layer that decided it, or `builtin` when none did. */
  decidedBy: string;
  /** Every layer that mentioned the rule, lowest precedence first. */
  settings: LayerSetting[];
}

export type FindingKind =
  | 'silenced-critical'
  | 'severity-lowered'
  | 'shadowed-setting'
  | 'redundant-setting'
  | 'unknown-rule'
  | 'policy-shadows-builtin'
  | 'policy-duplicate-id'
  | 'unused-disable'
  | 'redundant-disable'
  | 'broad-wildcard'
  | 'broad-category'
  | 'unknown-directive-rule';

export interface ConfigFinding {
  kind: FindingKind;
  severity: Severity;
  message: string;
  rule?: string;
  layer?: string;
}

export interface TraceReport {
  resolutions: RuleResolution[];
  findings: ConfigFinding[];
  /** The effective overrides: every rule whose outcome differs from its built-in severity. */
  effective: RuleOverrides;
}

/** A custom policy pack's rule ids, for shadowing checks. */
export interface PolicyPackRules {
  name: string;
  rules: readonly { id: string; severity: Severity }[];
}

const ORDER: Record<Setting, number> = { off: 0, info: 1, warning: 2, error: 3 };

// --------------------------------------------------------------------------------------
// Inline directives
// --------------------------------------------------------------------------------------

export type DirectiveKind = 'disable' | 'disable-line' | 'disable-next-line' | 'enable';

export interface DisableDirective {
  kind: DirectiveKind;
  /** Rule names or patterns; empty means every rule. */
  patterns: string[];
  line: number;
  column: number;
  /** First and last line the directive covers (`enable` covers none). */
  startLine: number;
  endLine: number;
}

export interface PatternUsage {
  pattern: string;
  /** Findings of the rule(s) the pattern names that fell inside the directive's lines. */
  hits: number;
}

export interface DirectiveReport {
  /** `file:line:column` of the comment. */
  location: string;
  directive: DisableDirective;
  usage: PatternUsage[];
}

const DIRECTIVE = /stellar-toml-lint-(disable-next-line|disable-line|disable|enable)\b([^\r\n]*)/;

/** Finds the `#` that starts a comment on a line, ignoring those inside TOML strings. */
function commentStart(
  line: string,
  inMulti: '"""' | "'''" | null,
): { index: number; inMulti: '"""' | "'''" | null } {
  let i = 0;
  let multi = inMulti;
  while (i < line.length) {
    if (multi !== null) {
      const end = line.indexOf(multi, i);
      if (end === -1) return { index: -1, inMulti: multi };
      i = end + 3;
      multi = null;
      continue;
    }
    const ch = line[i];
    if (ch === '#') return { index: i, inMulti: null };
    if (line.startsWith('"""', i) || line.startsWith("'''", i)) {
      multi = line.slice(i, i + 3) as '"""' | "'''";
      i += 3;
    } else if (ch === '"') {
      i++;
      while (i < line.length && line[i] !== '"') i += line[i] === '\\' ? 2 : 1;
      i++;
    } else if (ch === "'") {
      const end = line.indexOf("'", i + 1);
      i = end === -1 ? line.length : end + 1;
    } else {
      i++;
    }
  }
  return { index: -1, inMulti: multi };
}

/**
 * Reads every `stellar-toml-lint-*` directive in a TOML source, with the lines each covers.
 * `#` inside a string is not a comment. A `disable` runs until an `enable` that names all of
 * its rules (or names none), or to the end of the file.
 */
export function parseDirectives(source: string): DisableDirective[] {
  const lines = source.split(/\r?\n/);
  const found: DisableDirective[] = [];
  let multi: '"""' | "'''" | null = null;
  for (const [i, text] of lines.entries()) {
    const start = commentStart(text, multi);
    multi = start.inMulti;
    if (start.index === -1) continue;
    const comment = text.slice(start.index);
    const match = DIRECTIVE.exec(comment);
    if (match === null) continue;
    const kind = match[1] as DirectiveKind;
    const names = (match[2] as string).split(' -- ')[0] as string;
    const patterns = names
      .split(/[\s,]+/)
      .map((n) => n.trim())
      .filter((n) => n !== '');
    const line = i + 1;
    const column = start.index + 1 + match.index;
    const base = { kind, patterns, line, column };
    if (kind === 'disable-next-line')
      found.push({ ...base, startLine: line + 1, endLine: line + 1 });
    else if (kind === 'disable-line') found.push({ ...base, startLine: line, endLine: line });
    else if (kind === 'enable') found.push({ ...base, startLine: line, endLine: line - 1 });
    else found.push({ ...base, startLine: line, endLine: lines.length });
  }
  // Close each block `disable` at the first later `enable` that covers all of its rules.
  for (const [index, d] of found.entries()) {
    if (d.kind !== 'disable') continue;
    const closer = found
      .slice(index + 1)
      .find(
        (e) =>
          e.kind === 'enable' &&
          (e.patterns.length === 0 || d.patterns.every((p) => e.patterns.includes(p))),
      );
    if (closer !== undefined) d.endLine = closer.line;
  }
  return found;
}

/** Whether a directive pattern (`*`, `category/*`, or an exact id) covers a rule id. */
export function patternMatches(pattern: string, rule: string): boolean {
  if (pattern === '*') return true;
  if (pattern.endsWith('/*')) return rule.startsWith(pattern.slice(0, -1));
  return pattern === rule;
}

// --------------------------------------------------------------------------------------
// Profiling
// --------------------------------------------------------------------------------------

export interface CorpusFile {
  name: string;
  source: string;
}

export interface RuleProfile {
  rule: string;
  /** Files the rule ran on. */
  runs: number;
  /** Findings reported. */
  hits: number;
  filesWithHits: number;
  totalMs: number;
  meanMs: number;
  maxMs: number;
  /** Share of the total rule time, in percent. */
  sharePercent: number;
  neverFired: boolean;
  slow: boolean;
  /** Other rules that reported exactly the same locations. */
  redundantWith: string[];
}

export interface ProfileReport {
  files: number;
  /** Files skipped because they are not valid TOML. */
  skipped: string[];
  totalMs: number;
  rules: RuleProfile[];
}

export interface ProfileOptions {
  rules?: RuleOverrides;
  /** A rule whose mean time per file is at least this many milliseconds is slow. Default 5. */
  slowMs?: number;
  /** Clock in milliseconds, injectable for tests. */
  now?: () => number;
}

// --------------------------------------------------------------------------------------
// Analyzer
// --------------------------------------------------------------------------------------

export interface AnalyzerOptions {
  /** The rule catalog. Defaults to the built-in rules. */
  rules?: readonly Rule[];
  /** Rule ids that are always critical, in addition to security-category rules. */
  criticalRules?: readonly string[];
}

export class PolicyEffectivenessAnalyzer {
  private readonly rules: readonly Rule[];
  private readonly critical: ReadonlySet<string>;

  constructor(options: AnalyzerOptions = {}) {
    this.rules = options.rules ?? allRules;
    this.critical = new Set([...securityRuleIds, ...(options.criticalRules ?? [])]);
  }

  /** Resolves every rule through `layers` (lowest precedence first) and reports conflicts. */
  trace(layers: readonly ConfigLayer[], policies: readonly PolicyPackRules[] = []): TraceReport {
    const findings: ConfigFinding[] = [];
    const known = new Map(this.rules.map((r) => [r.id, r]));
    const resolutions: RuleResolution[] = [];
    const effective: RuleOverrides = {};

    for (const layer of layers) {
      for (const id of Object.keys(layer.rules).sort()) {
        if (!known.has(id)) {
          findings.push({
            kind: 'unknown-rule',
            severity: 'warning',
            rule: id,
            layer: layer.name,
            message: `${layer.name} sets "${id}", which is not a rule: the setting has no effect (a typo?)`,
          });
        }
      }
    }

    for (const rule of [...this.rules].sort((a, b) => a.id.localeCompare(b.id))) {
      const settings: LayerSetting[] = [];
      for (const layer of layers) {
        const setting = layer.rules[rule.id];
        if (setting !== undefined) settings.push({ layer: layer.name, setting });
      }
      const last = settings[settings.length - 1];
      const effectiveSetting: Setting = last?.setting ?? rule.severity;
      resolutions.push({
        rule: rule.id,
        category: rule.category,
        defaultSeverity: rule.severity,
        effective: effectiveSetting,
        decidedBy: last?.layer ?? 'builtin',
        settings,
      });
      if (effectiveSetting !== rule.severity) effective[rule.id] = effectiveSetting;
      this.explain(rule, settings, effectiveSetting, findings);
    }

    this.checkPolicies(policies, known, findings);
    return { resolutions, findings, effective };
  }

  private explain(
    rule: Rule,
    settings: readonly LayerSetting[],
    effective: Setting,
    findings: ConfigFinding[],
  ): void {
    // The level in force just before each layer, starting from the built-in severity.
    let before: Setting = rule.severity;
    let strongest: { setting: Setting; layer: string } = {
      setting: rule.severity,
      layer: 'builtin',
    };
    for (const [i, s] of settings.entries()) {
      const isLast = i === settings.length - 1;
      if (s.setting === before) {
        findings.push({
          kind: 'redundant-setting',
          severity: 'info',
          rule: rule.id,
          layer: s.layer,
          message: `${s.layer} sets ${rule.id} to ${s.setting}, which is already its level: the line can be removed`,
        });
      } else if (!isLast) {
        const next = settings[i + 1] as LayerSetting;
        findings.push({
          kind: 'shadowed-setting',
          severity: 'info',
          rule: rule.id,
          layer: s.layer,
          message: `${s.layer} sets ${rule.id} to ${s.setting}, but ${next.layer} overrides it to ${next.setting}`,
        });
      }
      if (ORDER[s.setting] > ORDER[strongest.setting])
        strongest = { setting: s.setting, layer: s.layer };
      before = s.setting;
    }
    const isCritical =
      this.critical.has(rule.id) ||
      rule.category === 'security' ||
      settings.some((s) => s.setting === 'error');
    if (settings.length > 0 && ORDER[effective] < ORDER[strongest.setting]) {
      const lowered = effective === 'off' ? 'turns off' : `lowers to ${effective}`;
      const decider = settings[settings.length - 1] as LayerSetting;
      const critical = isCritical && strongest.setting === 'error' && effective === 'off';
      findings.push({
        kind: critical ? 'silenced-critical' : 'severity-lowered',
        severity: critical ? 'error' : 'warning',
        rule: rule.id,
        layer: decider.layer,
        message: `${decider.layer} ${lowered} ${rule.id}, which ${strongest.layer} made ${strongest.setting}${critical ? ': a critical check is silently weakened' : ''}`,
      });
    }
  }

  private checkPolicies(
    policies: readonly PolicyPackRules[],
    known: ReadonlyMap<string, Rule>,
    findings: ConfigFinding[],
  ): void {
    const owner = new Map<string, string>();
    for (const pack of policies) {
      for (const rule of pack.rules) {
        const builtin = known.get(rule.id);
        if (builtin !== undefined) {
          const critical = this.critical.has(rule.id) || builtin.category === 'security';
          findings.push({
            kind: 'policy-shadows-builtin',
            severity: critical ? 'error' : 'warning',
            rule: rule.id,
            layer: pack.name,
            message: `policy "${pack.name}" defines a rule with the id of built-in ${rule.id} (${builtin.severity}); findings from the two cannot be told apart${critical ? ', and it can mask a security check' : ''}`,
          });
        }
        const first = owner.get(rule.id);
        if (first !== undefined && first !== pack.name) {
          findings.push({
            kind: 'policy-duplicate-id',
            severity: 'warning',
            rule: rule.id,
            layer: pack.name,
            message: `policy "${pack.name}" defines ${rule.id}, which policy "${first}" already defines`,
          });
        } else if (first === undefined) {
          owner.set(rule.id, pack.name);
        }
      }
    }
  }

  /**
   * Checks each inline disable directive against the findings the file really produces.
   * `rules` are the effective overrides (from {@link trace}); `file` labels locations.
   */
  analyzeDirectives(
    source: string,
    options: { file?: string; rules?: RuleOverrides } = {},
  ): { directives: DirectiveReport[]; findings: ConfigFinding[] } {
    const file = options.file ?? 'stellar.toml';
    const overrides = options.rules ?? {};
    const directives = parseDirectives(source).filter((d) => d.kind !== 'enable');
    const known = new Set(this.rules.map((r) => r.id));
    const diagnostics = lint(source, { rules: overrides }).diagnostics;
    const findings: ConfigFinding[] = [];
    const reports: DirectiveReport[] = [];

    for (const d of directives) {
      const where = `${file}:${d.line}:${d.column}`;
      const patterns = d.patterns.length === 0 ? ['*'] : d.patterns;
      const usage: PatternUsage[] = [];
      for (const pattern of patterns) {
        const covered = diagnostics.filter((x) => patternMatches(pattern, x.rule) && inScope(x, d));
        usage.push({ pattern, hits: covered.length });
        const label = pattern === '*' && d.patterns.length === 0 ? 'every rule' : pattern;
        if (pattern === '*') {
          findings.push({
            kind: 'broad-wildcard',
            severity: 'warning',
            message: `${where}: ${d.kind} of ${label} hides every present and future finding in its scope; name the rules instead`,
          });
        } else if (pattern.endsWith('/*')) {
          findings.push({
            kind: 'broad-category',
            severity: 'info',
            message: `${where}: ${d.kind} of ${pattern} covers a whole category; name the rules instead`,
          });
        } else if (!known.has(pattern)) {
          findings.push({
            kind: 'unknown-directive-rule',
            severity: 'warning',
            rule: pattern,
            message: `${where}: ${d.kind} names "${pattern}", which is not a rule`,
          });
        } else if (overrides[pattern] === 'off') {
          findings.push({
            kind: 'redundant-disable',
            severity: 'info',
            rule: pattern,
            message: `${where}: ${pattern} is already turned off by the configuration, so this ${d.kind} is redundant`,
          });
        }
        if (covered.length === 0) {
          findings.push({
            kind: 'unused-disable',
            severity: 'warning',
            ...(pattern === '*' ? {} : { rule: pattern }),
            message: `${where}: unused ${d.kind} directive: ${pattern === '*' ? 'no rule reports anything' : `${label} reports nothing`} on lines ${d.startLine}-${d.endLine}`,
          });
        }
      }
      reports.push({ location: where, directive: d, usage });
    }
    return { directives: reports, findings };
  }

  /** Runs each rule alone over `files`, timing it and recording where it reports. */
  profile(files: readonly CorpusFile[], options: ProfileOptions = {}): ProfileReport {
    const now = options.now ?? (() => performance.now());
    const slowMs = options.slowMs ?? 5;
    const overrides = options.rules ?? {};
    const skipped: string[] = [];
    const stats = new Map<
      string,
      {
        runs: number;
        hits: number;
        withHits: number;
        total: number;
        max: number;
        where: Set<string>;
      }
    >();
    const active = this.rules.filter((r) => overrides[r.id] !== 'off');
    for (const rule of active) {
      stats.set(rule.id, { runs: 0, hits: 0, withHits: 0, total: 0, max: 0, where: new Set() });
    }

    let parsedFiles = 0;
    for (const file of files) {
      let doc: Record<string, unknown>;
      try {
        doc = parse(file.source) as Record<string, unknown>;
      } catch {
        skipped.push(file.name);
        continue;
      }
      parsedFiles++;
      const index = new SourceIndex(file.source);
      for (const rule of active) {
        const stat = stats.get(rule.id) as NonNullable<ReturnType<typeof stats.get>>;
        const reported: Diagnostic[] = [];
        const ctx: RuleContext = {
          doc,
          source: file.source,
          options: { rules: overrides },
          locate: (path: string): Position | undefined => index.get(path),
          report: (d) => reported.push({ ...d, severity: d.severity ?? rule.severity }),
        };
        const started = now();
        try {
          rule.run(ctx);
        } catch {
          // A crashing rule is still timed; lint() itself reports it as internal/rule-error.
        }
        const elapsed = Math.max(now() - started, 0);
        stat.runs++;
        stat.total += elapsed;
        stat.max = Math.max(stat.max, elapsed);
        stat.hits += reported.length;
        if (reported.length > 0) stat.withHits++;
        for (const d of reported) {
          stat.where.add(
            `${file.name}|${d.path ?? ''}|${d.position?.line ?? ''}|${d.position?.column ?? ''}`,
          );
        }
      }
    }

    const totalMs = [...stats.values()].reduce((sum, s) => sum + s.total, 0);
    const signature = (id: string) =>
      [...(stats.get(id) as { where: Set<string> }).where].sort().join('\n');
    const rules: RuleProfile[] = active.map((rule) => {
      const s = stats.get(rule.id) as NonNullable<ReturnType<typeof stats.get>>;
      const mine = signature(rule.id);
      const meanMs = s.runs === 0 ? 0 : s.total / s.runs;
      return {
        rule: rule.id,
        runs: s.runs,
        hits: s.hits,
        filesWithHits: s.withHits,
        totalMs: s.total,
        meanMs,
        maxMs: s.max,
        sharePercent: totalMs === 0 ? 0 : (s.total / totalMs) * 100,
        neverFired: s.runs > 0 && s.hits === 0,
        slow: s.runs > 0 && meanMs >= slowMs,
        redundantWith:
          s.where.size === 0
            ? []
            : active
                .filter((o) => o.id !== rule.id && signature(o.id) === mine)
                .map((o) => o.id)
                .sort(),
      };
    });
    rules.sort((a, b) => b.totalMs - a.totalMs || a.rule.localeCompare(b.rule));
    return { files: parsedFiles, skipped, totalMs, rules };
  }
}

function inScope(d: Diagnostic, directive: DisableDirective): boolean {
  // A finding with no position (a missing key) belongs to the file, so only a block `disable`
  // that is still open at the end of the file can cover it.
  if (d.position === undefined) return directive.kind === 'disable';
  return d.position.line >= directive.startLine && d.position.line <= directive.endLine;
}

// --------------------------------------------------------------------------------------
// Rendering
// --------------------------------------------------------------------------------------

export function renderTrace(report: TraceReport): string {
  const lines: string[] = ['Rule configuration trace', ''];
  const changed = report.resolutions.filter((r) => r.settings.length > 0);
  lines.push(
    `${changed.length} rule(s) are set by a layer; ${report.findings.length} finding(s).`,
    '',
  );
  for (const r of changed) {
    const path = r.settings.map((s) => `${s.layer}=${s.setting}`).join(' -> ');
    lines.push(`  ${r.rule}: ${r.defaultSeverity} -> ${path} => ${r.effective}`);
  }
  if (changed.length > 0) lines.push('');
  for (const f of report.findings) lines.push(`  [${f.severity}] ${f.message}`);
  return `${lines.join('\n').trimEnd()}\n`;
}

export function renderDirectives(
  reports: readonly DirectiveReport[],
  findings: readonly ConfigFinding[],
): string {
  const lines: string[] = ['Inline disable directives', ''];
  if (reports.length === 0) lines.push('  none found');
  for (const r of reports) {
    const used = r.usage.map((u) => `${u.pattern} (${u.hits})`).join(', ');
    lines.push(`  ${r.location}  ${r.directive.kind}  ${used}`);
  }
  if (findings.length > 0) lines.push('');
  for (const f of findings) lines.push(`  [${f.severity}] ${f.message}`);
  return `${lines.join('\n').trimEnd()}\n`;
}

export function renderProfile(report: ProfileReport): string {
  const lines: string[] = ['Rule profile', ''];
  lines.push(`${report.files} file(s), ${report.totalMs.toFixed(2)} ms of rule time`);
  if (report.skipped.length > 0) lines.push(`skipped (invalid TOML): ${report.skipped.join(', ')}`);
  lines.push('');
  lines.push('  hits  files  mean ms  share  rule');
  for (const r of report.rules) {
    const flags = [
      r.slow ? 'SLOW' : '',
      r.neverFired ? 'never fired' : '',
      r.redundantWith.length > 0 ? `same as ${r.redundantWith.join(', ')}` : '',
    ]
      .filter((f) => f !== '')
      .join('; ');
    lines.push(
      `  ${String(r.hits).padStart(4)}  ${String(r.filesWithHits).padStart(5)}  ${r.meanMs.toFixed(3).padStart(7)}  ${r.sharePercent.toFixed(1).padStart(4)}%  ${r.rule}${flags === '' ? '' : `  (${flags})`}`,
    );
  }
  return `${lines.join('\n').trimEnd()}\n`;
}
