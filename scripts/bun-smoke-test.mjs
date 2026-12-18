#!/usr/bin/env node
/**
 * Runtime smoke test that runs unchanged under Node and Bun.
 *
 *   npm run build
 *   bun scripts/bun-smoke-test.mjs     # under Bun
 *   node scripts/bun-smoke-test.mjs    # the same checks under Node
 *
 * Vitest is Node-only, so this shim uses nothing but `node:assert` and the
 * built package. It covers the three paths a Bun user exercises first: the
 * core `lint()` API, lossless CST formatting, and the CLI's exit codes, which
 * are spawned with the current runtime (`process.execPath`), so under Bun the
 * CLI itself runs on Bun.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import process from 'node:process';
import { URL, fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const at = (path) => fileURLToPath(new URL(`../${path}`, import.meta.url));
const runtime =
  typeof globalThis.Bun === 'undefined'
    ? `node ${process.versions.node}`
    : `bun ${globalThis.Bun.version}`;

const { lint, LosslessCstFormatter } = await import(
  new URL('../dist/index.js', import.meta.url).href
);

const checks = [
  [
    'lint() accepts the valid fixture in strict mode',
    () => {
      const result = lint(readFileSync(at('test/fixtures/valid.toml'), 'utf8'), { strict: true });
      assert.equal(result.ok, true, JSON.stringify(result.diagnostics.slice(0, 3)));
    },
  ],
  [
    'lint() reports errors on the broken fixture',
    () => {
      const result = lint(readFileSync(at('test/fixtures/broken.toml'), 'utf8'));
      assert.equal(result.ok, false);
      assert.ok(result.counts.error > 0);
    },
  ],
  [
    'CST formatting is lossless and idempotent',
    () => {
      const source =
        '# Comment kept\nVERSION = "2.7.0"   # trailing\n\n[DOCUMENTATION]\nORG_NAME = "Example"\n';
      const formatter = new LosslessCstFormatter();
      const once = formatter.format(source);
      assert.equal(formatter.format(once), once);
      assert.ok(once.includes('# Comment kept') && once.includes('# trailing'));
    },
  ],
  [
    'CLI exits 0 on the valid fixture',
    () => {
      const run = spawnSync(
        process.execPath,
        [at('dist/cli.js'), at('test/fixtures/valid.toml'), '--strict'],
        {
          cwd: root,
          encoding: 'utf8',
        },
      );
      assert.equal(run.status, 0, run.stderr || run.stdout);
    },
  ],
  [
    'CLI exits 1 on the broken fixture',
    () => {
      const run = spawnSync(
        process.execPath,
        [at('dist/cli.js'), at('test/fixtures/broken.toml')],
        {
          cwd: root,
          encoding: 'utf8',
        },
      );
      assert.equal(run.status, 1, run.stderr);
    },
  ],
  [
    'CLI exits 2 on bad usage',
    () => {
      const run = spawnSync(process.execPath, [at('dist/cli.js'), '--no-such-flag'], {
        cwd: root,
        encoding: 'utf8',
      });
      assert.equal(run.status, 2);
    },
  ],
];

let failures = 0;
for (const [name, check] of checks) {
  try {
    await check();
    process.stdout.write(`ok    ${name}\n`);
  } catch (error) {
    failures++;
    process.stdout.write(
      `FAIL  ${name}\n      ${String(error?.message ?? error)
        .split('\n')
        .join('\n      ')}\n`,
    );
  }
}
process.stdout.write(`\n${checks.length - failures}/${checks.length} passed on ${runtime}\n`);
process.exit(failures === 0 ? 0 : 1);
