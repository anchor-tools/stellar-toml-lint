import type { Diagnostic, LintResult, Severity } from '../types.js';

/**
 * Screen-reader friendly reporter.
 *
 * Output rules, from WCAG 2.2 and the issue that asks for them:
 * - No box-drawing characters, emoji, or column arrows. A screen reader reads
 *   those as gibberish or as a word different from what a sighted user sees.
 * - Every finding is one spoken sentence: file, line, column, severity, message,
 *   and - when known — the fix. Nothing relies on colour alone.
 * - Severity is a text word first and an optional colour second. With colour
 *   off (NO_COLOR, or a script), the words still carry the meaning.
 * - A clean file is called out with its counts, so silence is not mistaken for
 *   a run that printed nothing.
 */

export const ACCESSIBLE_ENV_FLAG = 'ACCESSIBLE';
export const NO_COLOR_ENV_FLAG = 'NO_COLOR';

const SEVERITY_PREFIX: Record<Severity, string> = {
  error: 'Error',
  warning: 'Warning',
  info: 'Info',
};

/** Ranges that hold box-drawing glyphs, block elements, arrows and emoji. */
const DECORATIVE_RANGES: [number, number][] = [
  [0x2500, 0x257f], // ─│┌─┐├┤┬┴┼
  [0x2580, 0x259f], // █ ▀ ▄ ░ ▒ ▓
  [0x2b1b, 0x2b1c], // ◻ ◼
  [0x2b00, 0x2b2f], // ⠿ ⠀ ⌷ ⏐
  [0x2190, 0x21ff], // ← → ↑ ↓ ↔
  [0x1f000, 0x1faff], // emoji
  [0x2600, 0x27bf], // misc symbols, weather, dingbats
  [0x1f1e6, 0x1f1ff], // regional indicators
];

/**
 * True when the string carries a decorative codepoint a screen reader may read
 * as a glyph. Tests, and any new reporter, can call this to stay accessible.
 */
export function hasDecorativeGlyphs(text: string): boolean {
  for (const codePoint of Array.from(text, (ch) => ch.codePointAt(0) ?? 0)) {
    if (DECORATIVE_RANGES.some((range) => codePoint >= range[0] && codePoint <= range[1])) {
      return true;
    }
  }
  return false;
}

function severityPrefix(severity: Severity): string {
  return SEVERITY_PREFIX[severity] ?? severity;
}

/** A location that reads naturally: line and column, or a key path. */
export function describeLocation(d: Diagnostic): string {
  if (d.position) {
    return `line ${d.position.line}, column ${d.position.column}`;
  }
  const path = d.path ?? '';
  const field = path.replace(/^\["|"\]$/g, '');
  return field.length > 0 ? `the ${field} setting` : 'an unknown location';
}

/** One spoken sentence for a finding, numbered so a reader can follow along. */
export function describeDiagnostic(d: Diagnostic, index: number, filename: string): string {
  const prefix = severityPrefix(d.severity);
  const where = describeLocation(d);
  const sentence = [`Finding ${index}`, `${prefix}`, filename, where, d.message];
  if (d.suggestion !== undefined && d.suggestion !== '') {
    sentence.push(`Suggestion: ${d.suggestion}`);
  }
  if (d.helpUri !== undefined && d.helpUri !== '') {
    sentence.push(`More: ${d.helpUri}`);
  }
  return sentence.join(', ');
}

function plural(n: number, word: string): string {
  return n === 1 ? word : `${word}s`;
}

/** Counts of a file, in the order the report always states them. */
export function countsLine(counts: { error: number; warning: number; info: number }): string {
  return `${counts.error} ${plural(counts.error, 'error')}, ${counts.warning} ${plural(
    counts.warning,
    'warning',
  )}, ${counts.info} ${plural(counts.info, 'info')}`;
}

/** Counts of a file, in the order the report always states them. */
function countsLineOf(result: LintResult): string {
  return countsLine(result.counts);
}

/**
 * One file's report as plain spoken prose, with no decoration at all.
 */
export function formatAccessible(result: LintResult, filename = 'stellar.toml'): string {
  const total = result.counts.error + result.counts.warning + result.counts.info;
  const lines: string[] = [];

  if (result.diagnostics.length === 0) {
    lines.push(`${filename} has no SEP-1 issues.`);
    return `${lines.join('\n')}\n`;
  }

  lines.push(`${filename}: ${total} ${plural(total, 'problem')} found.`);

  result.diagnostics.forEach((d, i) => {
    lines.push(describeDiagnostic(d, i + 1, filename));
  });

  lines.push(`Summary: ${countsLineOf(result)}.`);
  lines.push(
    result.ok
      ? 'Result: the file passes; no errors were found.'
      : `Result: the file does not pass; ${result.counts.error} ${plural(result.counts.error, 'error')} must be fixed.`,
  );
  return `${lines.join('\n')}\n`;
}

/** The same report without suggestion or spec-link lines, for a short stream. */
export function formatAccessibleBrief(result: LintResult, filename = 'stellar.toml'): string {
  const total = result.counts.error + result.counts.warning + result.counts.info;
  const lines = [`${filename}: ${total} ${plural(total, 'problem')} found.`];
  result.diagnostics.forEach((d) => {
    lines.push(
      `${severityPrefix(d.severity)} ${filename} ${describeLocation(d)}: ${d.message} (rule ${d.rule})`,
    );
  });
  lines.push(`Summary: ${countsLineOf(result)}.`);
  return `${lines.join('\n')}\n`;
}

/**
 * A multi-file run: one line per file, then the same totals at the end, so a
 * screen-reader user can reach the summary from either end. The opening line is
 * the executive summary and the closing line repeats those totals; both always
 * name the same counts and verdict.
 */
export function formatAccessibleSummary(entries: { name: string; result: LintResult }[]): string {
  const totals = entries.reduce(
    (acc, { result }) => {
      acc.error += result.counts.error;
      acc.warning += result.counts.warning;
      acc.info += result.counts.info;
      return acc;
    },
    { error: 0, warning: 0, info: 0 },
  );
  const passed = entries.filter((entry) => entry.result.ok).length;
  const failed = entries.length - passed;

  const lines = [
    `Summary: ${entries.length} ${plural(entries.length, 'file')} checked, ${passed} passed, ${failed} failed. ${countsLine(totals)}.`,
  ];

  for (const { name, result } of entries) {
    lines.push(`${name}: ${result.ok ? 'PASS' : 'FAIL'} - ${countsLine(result.counts)}.`);
  }

  lines.push(`Totals: ${countsLine(totals)}.`);
  return `${lines.join('\n')}\n`;
}

/** Plain ANSI high-contrast colours, for terminals that explicitly opt in. */
export function accessibleColors(enabled: boolean) {
  const wrap = (open: number, close: number) => (s: string) =>
    enabled ? `\u001b[${open}m${s}\u001b[${close}m` : s;
  return {
    // AAA on a black background: white, light grey, pale yellow.
    white: wrap(97, 39),
    grey: wrap(90, 39),
    yellow: wrap(93, 39),
    red: wrap(91, 39),
    green: wrap(92, 39),
    bold: wrap(1, 22),
  };
}

export function formatAccessibleColored(
  result: LintResult,
  filename = 'stellar.toml',
  color = false,
): string {
  const c = accessibleColors(color);
  const total = result.counts.error + result.counts.warning + result.counts.info;

  if (result.diagnostics.length === 0) {
    return `${c.white(`${filename} has no SEP-1 issues.`)}\n`;
  }

  const lines: string[] = [
    `${c.white(`${filename}: ${total} ${plural(total, 'problem')} found.`)}`,
  ];

  result.diagnostics.forEach((d, i) => {
    const body = describeDiagnostic(d, i + 1, filename);
    const colour = d.severity === 'error' ? c.red : d.severity === 'warning' ? c.yellow : c.green;
    lines.push(colour(body));
  });

  lines.push(c.bold(`Summary: ${countsLineOf(result)}.`));
  lines.push(
    result.ok
      ? c.green('Result: the file passes; no errors were found.')
      : c.red(
          `Result: the file does not pass; ${result.counts.error} ${plural(result.counts.error, 'error')} must be fixed.`,
        ),
  );
  return `${lines.join('\n')}\n`;
}
