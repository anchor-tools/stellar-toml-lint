/**
 * Manifest and parser verification for the classic-editor integrations.
 *
 * Vim ALE and Emacs Flycheck do not import our JavaScript; they read the
 * manifests under `editors/` and parse `--format unix` output with regexes.
 * Keeping the regular expressions here as executable JavaScript means the test
 * suite can prove the exact emitted records round-trip through the same parsing
 * rules the manifests declare, including Windows drive letters, spaces, and
 * messages that had their newlines collapsed.
 */
import type { Severity } from '../types.js';

/** A diagnostic parsed back out of one `--format unix` record. */
export interface ParsedUnixRecord {
  file: string;
  line: number;
  column: number;
  severity: Severity;
  ruleId: string;
  message: string;
}

/**
 * The Emacs Flycheck error pattern, translated from the `(file-name)`
 * convention in `editors/emacs/flycheck-stellar-toml.el`. The greedy `.+` for
 * the filename is what keeps `C:\path\stellar.toml` and paths with spaces or
 * colons intact.
 */
export const EMACS_ERROR_PATTERN = /^(.+):(\d+):(\d+): (error|warning|info) \[([^\]]+)\]: (.*)$/;

/**
 * The Vim ALE callback pattern from the manifest, written with Vim's very
 * magic mode: `^(.+):(\d+):(\d+): (error|warning|info) \[([^\]]+)\]: (.*)$`.
 */
export const VIM_ALE_PATTERN = /^(.+):(\d+):(\d+): (error|warning|info) \[([^\]]+)\]: (.*)$/;

/** Emacs `compilation-mode` regex for the same records. */
export const EMACS_COMPILATION_PATTERN =
  '^\\(.+\\):\\([0-9]+\\):\\([0-9]+\\): \\(error\\|warning\\|info\\) \\[\\([^]]+\\)\\]: \\(.*\\)$';

/** Parses one record with either manifest's pattern, returning `undefined` when it does not match. */
export function parseUnixRecord(
  line: string,
  pattern: RegExp = EMACS_ERROR_PATTERN,
): ParsedUnixRecord | undefined {
  const match = pattern.exec(line);
  if (!match) return undefined;

  const file = match[1];
  const lineNumber = match[2];
  const column = match[3];
  const severity = match[4];
  const ruleId = match[5];
  const message = match[6];
  if (
    file === undefined ||
    lineNumber === undefined ||
    column === undefined ||
    severity === undefined ||
    ruleId === undefined ||
    message === undefined
  ) {
    return undefined;
  }

  return {
    file,
    line: Number.parseInt(lineNumber, 10),
    column: Number.parseInt(column, 10),
    severity: severity as Severity,
    ruleId,
    message,
  };
}

/**
 * Parses every record in a `--format unix` output block, ignoring blank lines.
 * Throws when a non-blank line is not parseable so a verifier test fails loudly
 * rather than silently dropping records.
 */
export function parseUnixErrorformat(
  output: string,
  pattern: RegExp = EMACS_ERROR_PATTERN,
): ParsedUnixRecord[] {
  const records: ParsedUnixRecord[] = [];
  for (const line of output.split('\n')) {
    if (line === '') continue;
    const record = parseUnixRecord(line, pattern);
    if (!record) throw new Error(`Unparseable unix diagnostic record: ${line}`);
    records.push(record);
  }
  return records;
}

/** The regex body embedded in the Vim ALE manifest. */
export const VIM_MANIFEST_PATTERN =
  '\\v^(.+):(\\d+):(\\d+): (error|warning|info) \\[([^\\]]+)\\]: (.*)$';

/** Verifies the on-disk editor manifests still contain the parser patterns above. */
export function manifestContainsPatterns(
  vimManifest: string,
  emacsManifest: string,
): { vim: boolean; emacs: boolean } {
  const vim = vimManifest.includes(VIM_MANIFEST_PATTERN) && vimManifest.includes("'type'");
  const emacs =
    emacsManifest.includes('(file-name)') &&
    emacsManifest.includes('(id (one-or-more (not "]")))') &&
    emacsManifest.includes('flycheck-define-checker') &&
    emacsManifest.includes('--format" "unix"');
  return { vim, emacs };
}
