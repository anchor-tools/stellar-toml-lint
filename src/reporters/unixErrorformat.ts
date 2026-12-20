/**
 * Compiler-style single-line diagnostics for classic editors.
 *
 * Vim's `errorformat`, GNU Emacs `compilation-mode`, and Flycheck all agree on
 * the shape `<file>:<line>:<col>: <severity> [<rule>]: <message>`. Emitting one
 * record per diagnostic keeps the output parseable by each of them and by any
 * grep/awk pipeline in between.
 *
 * The reader side of this contract lives in `src/editor/classicEditorAdapter.ts`
 * and in the editor manifests under `editors/`; a test there proves all three
 * agree on every record this module can emit.
 */
import type { LintResult } from '../types.js';

/** Characters that would split or otherwise corrupt a single errorformat line. */
const LINE_BREAKS = /[\r\n\u2028\u2029]+/g;

/** Replaces line breaks and other record terminators with a single space. */
function oneLine(value: string): string {
  return value.replace(LINE_BREAKS, ' ').trim();
}

/**
 * Formats a lint result as Vim/Emacs `errorformat` lines.
 *
 * Diagnostics without a source position use line 1, column 1: both Vim
 * quickfix and Emacs compile buffers expect positive integers and jump to the
 * start of the file for file-level findings. A clean result emits nothing.
 */
export function formatUnixErrorformat(result: LintResult, filename = 'stellar.toml'): string {
  if (result.diagnostics.length === 0) return '';

  const file = oneLine(filename) || 'stellar.toml';
  const lines = result.diagnostics.map((diagnostic) => {
    const line = Math.max(diagnostic.position?.line ?? 1, 1);
    const column = Math.max(diagnostic.position?.column ?? 1, 1);
    const rule = oneLine(diagnostic.rule) || 'unknown';
    const message = oneLine(diagnostic.message) || 'Stellar TOML lint finding';
    return `${file}:${line}:${column}: ${diagnostic.severity} [${rule}]: ${message}`;
  });

  return `${lines.join('\n')}\n`;
}
