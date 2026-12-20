/**
 * Hunk-by-hunk terminal review for mechanical autofixes.
 *
 * `--fix` rewrites every fixable value at once, which is convenient in CI and
 * uncomfortable when editing a production `stellar.toml` by hand. This module
 * keeps the same edit engine but pauses on each non-overlapping hunk, showing
 * the rule that proposed it and a colourised unified diff before asking for a
 * decision. Approved edits are applied from the bottom of the source upward so
 * an earlier edit never changes the byte offsets an earlier edit recorded.
 */
import { createInterface } from 'node:readline';
import type { Readable, Writable } from 'node:stream';
import { computeFixEdits, type OffsetTextEdit } from '../fix.js';
import { formatUnifiedDiff } from '../line-diff.js';
import type { Diagnostic } from '../types.js';

/** Guidance shown when the reviewer is invoked without a terminal to prompt on. */
export const INTERACTIVE_TTY_GUIDANCE =
  'The --fix-interactive reviewer needs an interactive terminal (stdin and stdout must both be TTYs). Run it directly in your terminal, or use --fix to apply every autofix non-interactively.';

/** An autofix edit carrying the diagnostic that proposed it. */
export interface AnnotatedFixEdit extends OffsetTextEdit {
  ruleId: string;
  message: string;
}

/** A group of edits that touch one contiguous line range (usually a single line). */
export interface FixHunk {
  /** 1-based display number, assigned by the partitioner. */
  index: number;
  /** Primary rule id, for callers that only need one. */
  ruleId: string;
  /** Every rule id represented in the hunk, in diagnostic order. */
  ruleIds: string[];
  /** Diagnostic messages represented in the hunk, deduplicated. */
  messages: string[];
  /** First source line touched by an edit, 1-based. */
  startLine: number;
  /** Last source line touched by an edit, 1-based. */
  endLine: number;
  startOffset: number;
  endOffset: number;
  edits: AnnotatedFixEdit[];
}

/** Prompt commands accepted by the reviewer. */
export type ReviewCommand = 'y' | 'n' | 'a' | 'd' | '?' | 'q';

export interface ReviewResult {
  /** Source content after applying the approved hunks (original when aborted/skipped). */
  content: string;
  /** 1-based indexes of hunks the user approved. */
  approvedHunks: number[];
  /** 1-based indexes of hunks the user skipped. */
  skippedHunks: number[];
  /** True when the user chose `q`; no edits are applied. */
  aborted: boolean;
  /** True when `content` differs from the original source. */
  changed: boolean;
}

export interface InteractiveFixReviewerOptions {
  /** Input stream for answers. Defaults to `process.stdin`. */
  input?: Readable;
  /** Output stream for cards, diffs, and prompts. Defaults to `process.stdout`. */
  output?: Writable;
  /** Colourise the unified diff preview. Defaults to false. */
  color?: boolean;
  /** Context lines around each hunk preview. Defaults to 3. */
  context?: number;
  /** Display path used in the diff header. Defaults to `stellar.toml`. */
  path?: string;
  /** Throw when the streams are not TTYs. The CLI performs the same guard. */
  requireTTY?: boolean;
}

export interface ReviewOptions {
  path?: string;
  color?: boolean;
  context?: number;
}

const VALID_COMMANDS = new Set<ReviewCommand>(['y', 'n', 'a', 'd', '?', 'q']);

const HELP_TEXT = [
  '  y  apply this hunk',
  '  n  skip this hunk',
  '  a  apply this and all remaining hunks',
  '  d  skip this and all remaining hunks',
  '  ?  show this help',
  '  q  quit without writing any changes',
  '',
].join('\n');

const PROMPT =
  'Apply this hunk? [y]es / [n]o / [a]ll remaining / [d]iscard remaining / [?]help / [q]uit: ';

/** Returns true for a real terminal stream (as opposed to a pipe or test double). */
export function streamIsTTY(stream: Readable | Writable): boolean {
  return (stream as { isTTY?: boolean }).isTTY === true;
}

/** Throws the standard non-TTY guidance unless both streams are terminals. */
export function assertInteractiveTTY(input: Readable, output: Writable): void {
  if (!streamIsTTY(input) || !streamIsTTY(output)) {
    throw new Error(INTERACTIVE_TTY_GUIDANCE);
  }
}

/** Computes fix edits for each diagnostic while retaining its rule id and message. */
export function deriveFixEdits(
  source: string,
  diagnostics: readonly Diagnostic[],
): AnnotatedFixEdit[] {
  const edits: AnnotatedFixEdit[] = [];
  for (const diagnostic of diagnostics) {
    if (diagnostic.fix === undefined) continue;
    for (const edit of computeFixEdits(source, [diagnostic])) {
      edits.push({
        ...edit,
        ruleId: diagnostic.rule,
        message: diagnostic.message,
      });
    }
  }

  edits.sort((a, b) => a.start - b.start || a.end - b.end);
  const kept: AnnotatedFixEdit[] = [];
  let lastEnd = -1;
  for (const edit of edits) {
    if (edit.start < lastEnd) continue;
    kept.push(edit);
    lastEnd = edit.end;
  }
  return kept;
}

function lineAtOffset(source: string, offset: number): number {
  const limit = Math.min(Math.max(offset, 0), source.length);
  let line = 1;
  for (let i = 0; i < limit; i++) {
    if (source[i] === '\n') line++;
  }
  return line;
}

/** Groups non-overlapping edits that touch the same source line range into hunks. */
export function partitionFixEdits(source: string, edits: readonly AnnotatedFixEdit[]): FixHunk[] {
  if (edits.length === 0) return [];
  const sorted = [...edits].sort((a, b) => a.start - b.start || a.end - b.end);
  const hunks: FixHunk[] = [];
  let current: FixHunk | undefined;

  const flush = (): void => {
    if (current === undefined) return;
    current.index = hunks.length + 1;
    hunks.push(current);
    current = undefined;
  };

  for (const edit of sorted) {
    const startLine = lineAtOffset(source, edit.start);
    const endOffset = Math.max(edit.start, edit.end - 1);
    const endLine = lineAtOffset(source, endOffset);
    if (current !== undefined && startLine <= current.endLine) {
      current.endLine = Math.max(current.endLine, endLine);
      current.endOffset = Math.max(current.endOffset, edit.end);
      current.edits.push(edit);
      if (!current.ruleIds.includes(edit.ruleId)) current.ruleIds.push(edit.ruleId);
      if (!current.messages.includes(edit.message)) current.messages.push(edit.message);
      current.ruleId = current.ruleIds[0] as string;
      continue;
    }

    flush();
    current = {
      index: hunks.length + 1,
      ruleId: edit.ruleId,
      ruleIds: [edit.ruleId],
      messages: [edit.message],
      startLine,
      endLine,
      startOffset: edit.start,
      endOffset: edit.end,
      edits: [edit],
    };
  }
  flush();
  return hunks;
}

/** Convenience wrapper that derives edits from diagnostics and partitions them. */
export function buildFixHunks(source: string, diagnostics: readonly Diagnostic[]): FixHunk[] {
  return partitionFixEdits(source, deriveFixEdits(source, diagnostics));
}

/**
 * Applies edits from the highest byte offset to the lowest.
 *
 * Sorting bottom-to-top means replacing a shorter or longer value never moves
 * the offsets recorded for edits earlier in the file. Overlapping edits and
 * out-of-range offsets throw instead of corrupting the document.
 */
export function applyApprovedFixEdits(source: string, edits: readonly OffsetTextEdit[]): string {
  const sorted = [...edits].sort((a, b) => b.start - a.start || b.end - a.end);
  let result = source;
  let boundary = source.length;

  for (const edit of sorted) {
    if (
      edit.start < 0 ||
      edit.end < edit.start ||
      edit.end > source.length ||
      edit.end > boundary
    ) {
      throw new Error(
        `Refusing to apply overlapping or out-of-range fix edit at ${edit.start}..${edit.end}.`,
      );
    }
    result = result.slice(0, edit.start) + edit.text + result.slice(edit.end);
    boundary = edit.start;
  }
  return result;
}

/** Renders the rule header and diff preview shown above the prompt for a hunk. */
export function renderHunkPreview(
  hunk: FixHunk,
  source: string,
  options: { path?: string; color?: boolean; context?: number; total?: number } = {},
): string {
  const path = options.path ?? 'stellar.toml';
  const after = applyApprovedFixEdits(source, hunk.edits);
  const diff = formatUnifiedDiff(path, source, after, {
    context: options.context ?? 3,
    color: options.color ?? false,
  });
  const total = options.total ?? hunk.index;
  const header = `\n── Hunk ${hunk.index}/${total} · [${hunk.ruleIds.join(', ')}] ──\n`;
  const messages = hunk.messages.map((message) => `   ${message}\n`).join('');
  return `${header}${messages}${diff}`;
}

/** Maps a raw answer to a command, or `undefined` when it is not one we accept. */
export function parseReviewCommand(answer: string): ReviewCommand | undefined {
  const normalized = answer.trim().toLowerCase();
  return VALID_COMMANDS.has(normalized as ReviewCommand)
    ? (normalized as ReviewCommand)
    : undefined;
}

/**
 * Interactive hunk reviewer.
 *
 * Prompts over the supplied streams and returns the final content; callers
 * decide when (or whether) to write it to disk, which keeps `q` and skip-all
 * runs from issuing a single filesystem write.
 */
export class InteractiveFixReviewer {
  private readonly input: Readable;
  private readonly output: Writable;
  private readonly color: boolean;
  private readonly context: number;
  private readonly path: string;
  private readonly requireTTY: boolean;

  constructor(options: InteractiveFixReviewerOptions = {}) {
    this.input = options.input ?? process.stdin;
    this.output = options.output ?? process.stdout;
    this.color = options.color ?? false;
    this.context = options.context ?? 3;
    this.path = options.path ?? 'stellar.toml';
    this.requireTTY = options.requireTTY ?? false;
  }

  /** Reviews diagnostics against `source`, returning the final content and decisions. */
  async review(
    source: string,
    diagnostics: readonly Diagnostic[],
    options: ReviewOptions = {},
  ): Promise<ReviewResult> {
    if (this.requireTTY) assertInteractiveTTY(this.input, this.output);
    const hunks = buildFixHunks(source, diagnostics);
    return this.reviewHunks(source, hunks, options);
  }

  /** Reviews already-partitioned hunks against `source`. */
  async reviewHunks(
    source: string,
    hunks: readonly FixHunk[],
    options: ReviewOptions = {},
  ): Promise<ReviewResult> {
    if (this.requireTTY) assertInteractiveTTY(this.input, this.output);
    if (hunks.length === 0) {
      return {
        content: source,
        approvedHunks: [],
        skippedHunks: [],
        aborted: false,
        changed: false,
      };
    }

    const path = options.path ?? this.path;
    const color = options.color ?? this.color;
    const context = options.context ?? this.context;
    const approved: FixHunk[] = [];
    const approvedHunks: number[] = [];
    const skippedHunks: number[] = [];
    let applyAll = false;
    let skipAll = false;
    let aborted = false;

    const rl = createInterface({ input: this.input, crlfDelay: Infinity });
    const lines = rl[Symbol.asyncIterator]();
    try {
      for (const hunk of hunks) {
        let command: ReviewCommand;
        if (applyAll) {
          command = 'y';
        } else if (skipAll) {
          command = 'n';
        } else {
          this.output.write(
            renderHunkPreview(hunk, source, { path, color, context, total: hunks.length }),
          );
          command = await this.prompt(lines);
        }

        if (command === 'q') {
          aborted = true;
          break;
        }
        if (command === 'a') {
          applyAll = true;
          approved.push(hunk);
          approvedHunks.push(hunk.index);
        } else if (command === 'y') {
          approved.push(hunk);
          approvedHunks.push(hunk.index);
        } else {
          skippedHunks.push(hunk.index);
          if (command === 'd') skipAll = true;
        }
      }
    } finally {
      rl.close();
    }

    if (aborted) {
      return {
        content: source,
        approvedHunks: [],
        skippedHunks: [],
        aborted: true,
        changed: false,
      };
    }

    const selected = approved.flatMap((hunk) => hunk.edits);
    const content = applyApprovedFixEdits(source, selected);
    return {
      content,
      approvedHunks,
      skippedHunks,
      aborted: false,
      changed: content !== source,
    };
  }

  private async prompt(lines: AsyncIterator<string>): Promise<ReviewCommand> {
    for (;;) {
      this.output.write(PROMPT);
      const next = await lines.next();
      if (next.done === true) return 'q';
      const command = parseReviewCommand(next.value);
      if (command === '?') {
        this.output.write(HELP_TEXT);
        continue;
      }
      if (command !== undefined) return command;
      this.output.write('Please answer y, n, a, d, ?, or q.\n');
    }
  }
}
