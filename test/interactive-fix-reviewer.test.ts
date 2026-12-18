import { describe, expect, it } from 'vitest';
import { PassThrough, Writable } from 'node:stream';
import {
  INTERACTIVE_TTY_GUIDANCE,
  InteractiveFixReviewer,
  applyApprovedFixEdits,
  assertInteractiveTTY,
  buildFixHunks,
  deriveFixEdits,
  parseReviewCommand,
  partitionFixEdits,
  renderHunkPreview,
  streamIsTTY,
  type AnnotatedFixEdit,
  type FixHunk,
} from '../src/cli/interactiveFixReviewer.js';
import type { Diagnostic } from '../src/types.js';

const SOURCE =
  'VERSION = "2.7.0"\n' +
  '\n' +
  'NETWORK_PASSPHRASE = "Public Global Stellar Network;September 2015"\n' +
  '\n' +
  'WEB_AUTH_ENDPOINT = "https://api.example.com/auth/"\n';

const FIXED_PASSPHRASE = SOURCE.replace(
  'Public Global Stellar Network;September 2015',
  'Public Global Stellar Network ; September 2015',
);
const FIXED_BOTH = FIXED_PASSPHRASE.replace(
  'https://api.example.com/auth/',
  'https://api.example.com/auth',
);

const DIAGNOSTICS: Diagnostic[] = [
  {
    rule: 'general/trailing-slash-in-endpoint',
    severity: 'warning',
    category: 'general',
    message: 'WEB_AUTH_ENDPOINT should not end with a slash',
    path: 'WEB_AUTH_ENDPOINT',
    fix: { value: 'https://api.example.com/auth' },
  },
  {
    rule: 'network/passphrase',
    severity: 'error',
    category: 'network',
    message: 'NETWORK_PASSPHRASE has a near-miss format',
    path: 'NETWORK_PASSPHRASE',
    fix: { value: 'Public Global Stellar Network ; September 2015' },
  },
];

interface StreamHarness {
  input: PassThrough;
  output: Writable;
  outputText: () => string;
  inputTTY: boolean;
  outputTTY: boolean;
}

function harness(
  inputText: string,
  options: { inputTTY?: boolean; outputTTY?: boolean } = {},
): StreamHarness {
  const input = new PassThrough();
  const inputTTY = options.inputTTY ?? false;
  const outputTTY = options.outputTTY ?? false;
  Object.defineProperty(input, 'isTTY', { value: inputTTY, configurable: true });
  let text = '';
  const output = new Writable({
    write(
      chunk: Buffer | string,
      _encoding: BufferEncoding,
      callback: (error?: Error | null) => void,
    ) {
      text += chunk.toString();
      callback();
    },
  });
  Object.defineProperty(output, 'isTTY', { value: outputTTY, configurable: true });
  if (inputText.length > 0) input.write(inputText);
  input.end();
  return { input, output, outputText: () => text, inputTTY, outputTTY };
}

async function runReview(
  inputText: string,
  options: {
    inputTTY?: boolean;
    outputTTY?: boolean;
    requireTTY?: boolean;
    color?: boolean;
    context?: number;
    path?: string;
  } = {},
): Promise<{
  result: Awaited<ReturnType<InteractiveFixReviewer['review']>>;
  outputText: string;
}> {
  const streams = harness(inputText, options);
  const reviewer = new InteractiveFixReviewer({
    input: streams.input,
    output: streams.output,
    color: options.color ?? false,
    context: options.context ?? 3,
    path: options.path ?? 'stellar.toml',
    requireTTY: options.requireTTY ?? false,
  });
  const result = await reviewer.review(SOURCE, DIAGNOSTICS);
  return { result, outputText: streams.outputText() };
}

describe('interactive reviewer helpers', () => {
  it('detects TTY streams and enforces both input and output terminals', () => {
    const inputTTY = harness('', { inputTTY: true });
    const inputNotTTY = harness('');
    const outputTTY = harness('', { outputTTY: true });
    const outputNotTTY = harness('');

    expect(streamIsTTY(inputTTY.input)).toBe(true);
    expect(streamIsTTY(inputNotTTY.input)).toBe(false);
    expect(() => assertInteractiveTTY(inputTTY.input, outputTTY.output)).not.toThrow();
    expect(() => assertInteractiveTTY(inputNotTTY.input, outputTTY.output)).toThrow(
      INTERACTIVE_TTY_GUIDANCE,
    );
    expect(() => assertInteractiveTTY(inputTTY.input, outputNotTTY.output)).toThrow(
      INTERACTIVE_TTY_GUIDANCE,
    );
  });

  it('parses review commands case-insensitively and ignores invalid answers', () => {
    for (const command of ['y', 'Y', ' y ', 'n', 'a', 'd', '?', 'q'] as const) {
      expect(parseReviewCommand(command)).toBe(command.trim().toLowerCase());
    }
    expect(parseReviewCommand('yes')).toBeUndefined();
    expect(parseReviewCommand('')).toBeUndefined();
  });

  it('derives annotated edits, skips unfixable or unchanged values, and drops overlaps', () => {
    const source = 'A = "one"\nB = "two"\n';
    const diagnostics: Diagnostic[] = [
      {
        rule: 'r/b',
        severity: 'warning',
        category: 'file',
        message: 'Fix B',
        path: 'B',
        fix: { value: 'TWO' },
      },
      {
        rule: 'r/unfixable',
        severity: 'warning',
        category: 'file',
        message: 'No fix',
        path: 'A',
      },
      {
        rule: 'r/unchanged',
        severity: 'warning',
        category: 'file',
        message: 'Same value',
        path: 'A',
        fix: { value: 'one' },
      },
      {
        rule: 'r/a',
        severity: 'warning',
        category: 'file',
        message: 'Fix A',
        path: 'A',
        fix: { value: 'ONE' },
      },
      {
        rule: 'r/a-duplicate',
        severity: 'warning',
        category: 'file',
        message: 'Overlapping A',
        path: 'A',
        fix: { value: 'OTHER' },
      },
    ];
    const edits = deriveFixEdits(source, diagnostics);
    expect(edits.map((edit) => edit.ruleId)).toEqual(['r/a', 'r/b']);
    expect(edits.map((edit) => edit.message)).toEqual(['Fix A', 'Fix B']);
    expect(edits.map((edit) => edit.text)).toEqual(['ONE', 'TWO']);
  });

  it('partitions edits into non-overlapping line hunks and merges same-line edits', () => {
    expect(partitionFixEdits('abc\n', [])).toEqual([]);

    const source = 'abcdefghij\nline two here\nlast\n';
    const edits: AnnotatedFixEdit[] = [
      { start: 0, end: 1, text: 'A', ruleId: 'r/one', message: 'same' },
      { start: 2, end: 3, text: 'C', ruleId: 'r/one', message: 'same' },
      { start: 4, end: 5, text: 'E', ruleId: 'r/two', message: 'other' },
      { start: 11, end: 14, text: 'LINE', ruleId: 'r/three', message: 'third' },
    ];
    const hunks = partitionFixEdits(source, edits);
    expect(hunks).toHaveLength(2);
    expect(hunks[0]).toMatchObject({
      index: 1,
      ruleId: 'r/one',
      ruleIds: ['r/one', 'r/two'],
      messages: ['same', 'other'],
      startLine: 1,
      endLine: 1,
      edits: [edits[0], edits[1], edits[2]],
    });
    expect(hunks[1]).toMatchObject({
      index: 2,
      ruleId: 'r/three',
      ruleIds: ['r/three'],
      messages: ['third'],
      startLine: 2,
      endLine: 2,
      edits: [edits[3]],
    });

    const tiedStarts = partitionFixEdits('abcd\n', [
      { start: 1, end: 3, text: 'later', ruleId: 'r/later', message: 'later' },
      { start: 1, end: 2, text: 'earlier', ruleId: 'r/earlier', message: 'earlier' },
    ]);
    expect(tiedStarts).toHaveLength(1);
    expect(tiedStarts[0]?.edits.map((edit) => edit.text)).toEqual(['earlier', 'later']);

    const multiline = 'line1\nline2\nline3\nline4\n';
    const multiEdit: AnnotatedFixEdit = {
      start: 0,
      end: 11,
      text: 'merged',
      ruleId: 'r/multiline',
      message: 'multi',
    };
    const sameLineAfter: AnnotatedFixEdit = {
      start: 6,
      end: 11,
      text: 'line2',
      ruleId: 'r/second',
      message: 'second',
    };
    const merged = partitionFixEdits(multiline, [sameLineAfter, multiEdit]);
    expect(merged).toHaveLength(1);
    expect(merged[0]).toMatchObject({
      startLine: 1,
      endLine: 2,
      ruleIds: ['r/multiline', 'r/second'],
    });
  });

  it('builds hunks from diagnostics and previews them with headers, diffs, and colour', () => {
    const hunks = buildFixHunks(SOURCE, DIAGNOSTICS);
    expect(hunks).toHaveLength(2);
    const plain = renderHunkPreview(hunks[0] as FixHunk, SOURCE);
    expect(plain).toContain('── Hunk 1/1');
    expect(plain).toContain('network/passphrase');
    expect(plain).toContain('---');
    expect(plain).toContain('+++');
    expect(plain).not.toContain('\u001b[');

    const colored = renderHunkPreview(hunks[1] as FixHunk, SOURCE, {
      path: 'C:\\Users\\Jane Doe\\stellar.toml',
      color: true,
      context: 1,
      total: 4,
    });
    expect(colored).toContain('── Hunk 2/4');
    expect(colored).toContain('general/trailing-slash-in-endpoint');
    expect(colored).toContain('C:\\Users\\Jane Doe\\stellar.toml');
    expect(colored).toContain('\u001b[');
  });

  it('applies edits bottom-to-top and rejects overlapping or out-of-range edits', () => {
    const source = 'A = "one"\nB = "two"';
    expect(applyApprovedFixEdits(source, [])).toBe(source);
    expect(
      applyApprovedFixEdits(source, [
        { start: 5, end: 8, text: 'ONE' },
        { start: 15, end: 18, text: 'TWO' },
      ]),
    ).toBe('A = "ONE"\nB = "TWO"');

    expect(() => applyApprovedFixEdits(source, [{ start: -1, end: 1, text: 'x' }])).toThrow(
      /overlapping or out-of-range/,
    );
    expect(() => applyApprovedFixEdits(source, [{ start: 3, end: 2, text: 'x' }])).toThrow(
      /overlapping or out-of-range/,
    );
    expect(() => applyApprovedFixEdits(source, [{ start: 0, end: 999, text: 'x' }])).toThrow(
      /overlapping or out-of-range/,
    );
    expect(() =>
      applyApprovedFixEdits(source, [
        { start: 0, end: 4, text: 'A' },
        { start: 1, end: 2, text: 'B' },
      ]),
    ).toThrow(/overlapping or out-of-range/);
    expect(() =>
      applyApprovedFixEdits('abcd', [
        { start: 0, end: 2, text: 'A' },
        { start: 0, end: 1, text: 'B' },
      ]),
    ).toThrow(/overlapping or out-of-range/);
  });
});

describe('InteractiveFixReviewer review flow', () => {
  it('applies only approved hunks and skips rejected ones', async () => {
    const { result, outputText } = await runReview('y\nn\n');
    expect(result).toEqual({
      content: FIXED_PASSPHRASE,
      approvedHunks: [1],
      skippedHunks: [2],
      aborted: false,
      changed: true,
    });
    expect(outputText).toContain('Hunk 1/2');
    expect(outputText).toContain('Hunk 2/2');
    expect(outputText).toContain('network/passphrase');
    expect(outputText).toContain('general/trailing-slash-in-endpoint');
    expect(outputText).toContain('Apply this hunk?');
    expect(result.content).not.toBe(SOURCE);
    expect(result.content).toBe(FIXED_PASSPHRASE);
  });

  it('approves the current hunk and every remaining hunk with "a"', async () => {
    const { result, outputText } = await runReview('a\n');
    expect(result).toEqual({
      content: FIXED_BOTH,
      approvedHunks: [1, 2],
      skippedHunks: [],
      aborted: false,
      changed: true,
    });
    expect(outputText).toContain('Hunk 1/2');
    expect(outputText).not.toContain('Hunk 2/2');
  });

  it('skips the current hunk and every remaining hunk with "d"', async () => {
    const { result, outputText } = await runReview('d\n');
    expect(result).toEqual({
      content: SOURCE,
      approvedHunks: [],
      skippedHunks: [1, 2],
      aborted: false,
      changed: false,
    });
    expect(outputText).toContain('Hunk 1/2');
    expect(outputText).not.toContain('Hunk 2/2');
  });

  it('aborts without changes when the user answers "q"', async () => {
    const { result, outputText } = await runReview('q\n');
    expect(result).toEqual({
      content: SOURCE,
      approvedHunks: [],
      skippedHunks: [],
      aborted: true,
      changed: false,
    });
    expect(outputText).toContain('Hunk 1/2');
    expect(outputText).not.toContain('Hunk 2/2');
  });

  it('aborts safely when the input stream reaches EOF', async () => {
    const { result } = await runReview('');
    expect(result.aborted).toBe(true);
    expect(result.content).toBe(SOURCE);
    expect(result.changed).toBe(false);
  });

  it('shows help for "?", rejects invalid answers, and then accepts a decision', async () => {
    const { result, outputText } = await runReview('?\nwat\ny\nn\n');
    expect(result.approvedHunks).toEqual([1]);
    expect(result.skippedHunks).toEqual([2]);
    expect(result.content).toBe(FIXED_PASSPHRASE);
    expect(outputText).toContain('y  apply this hunk');
    expect(outputText).toContain('Please answer y, n, a, d, ?, or q.');
  });

  it('supports colour and custom path/context options', async () => {
    const { result, outputText } = await runReview('y\nn\n', {
      color: true,
      context: 1,
      path: 'custom/stellar.toml',
    });
    expect(result.content).toBe(FIXED_PASSPHRASE);
    expect(outputText).toContain('\u001b[');
    expect(outputText).toContain('custom/stellar.toml');
  });

  it('returns immediately when there are no fixable hunks', async () => {
    const streams = harness('y\n');
    const reviewer = new InteractiveFixReviewer({ input: streams.input, output: streams.output });
    const empty = await reviewer.review(SOURCE, []);
    expect(empty).toEqual({
      content: SOURCE,
      approvedHunks: [],
      skippedHunks: [],
      aborted: false,
      changed: false,
    });
    expect(streams.outputText()).toBe('');

    const defaultReviewer = new InteractiveFixReviewer();
    const emptyHunks = await defaultReviewer.reviewHunks(SOURCE, [], { path: 'ignored' });
    expect(emptyHunks.content).toBe(SOURCE);
  });

  it('enforces the TTY guard when requireTTY is set', async () => {
    const streams = harness('y\ny\n', { inputTTY: true, outputTTY: true });
    const reviewer = new InteractiveFixReviewer({
      input: streams.input,
      output: streams.output,
      requireTTY: true,
    });
    const result = await reviewer.review(SOURCE, DIAGNOSTICS, { color: false });
    expect(result.approvedHunks).toEqual([1, 2]);

    const nonTTY = harness('y\n');
    const guarded = new InteractiveFixReviewer({
      input: nonTTY.input,
      output: nonTTY.output,
      requireTTY: true,
    });
    await expect(guarded.review(SOURCE, DIAGNOSTICS)).rejects.toThrow(INTERACTIVE_TTY_GUIDANCE);
    await expect(guarded.reviewHunks(SOURCE, buildFixHunks(SOURCE, DIAGNOSTICS))).rejects.toThrow(
      INTERACTIVE_TTY_GUIDANCE,
    );
  });

  it('reviews prebuilt hunks directly', async () => {
    const hunks = buildFixHunks(SOURCE, DIAGNOSTICS);
    const streams = harness('y\nn\n');
    const reviewer = new InteractiveFixReviewer({
      input: streams.input,
      output: streams.output,
    });
    const result = await reviewer.reviewHunks(SOURCE, hunks, { path: 'stellar.toml' });
    expect(result.content).toBe(FIXED_PASSPHRASE);
  });
});
