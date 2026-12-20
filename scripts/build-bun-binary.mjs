#!/usr/bin/env node
/**
 * Compile the CLI into single-file executables with `bun build --compile`,
 * then record each binary's startup latency and size.
 *
 *   npm run build
 *   node scripts/build-bun-binary.mjs                      # every target
 *   node scripts/build-bun-binary.mjs --target linux-x64   # one target
 *   node scripts/build-bun-binary.mjs --bench-runs 10 --json bun-bench.json
 *
 * Only a binary for the host platform can be started, so only that one is
 * benchmarked; the others are reported by size. Without `bun` on PATH the
 * script prints the plan and exits 0, so Node-only machines and CI jobs
 * without Bun skip cleanly instead of failing.
 */
import { existsSync } from 'node:fs';
import { mkdir, stat, writeFile } from 'node:fs/promises';
import process from 'node:process';
import { URL } from 'node:url';

const harness = new URL('../dist/runtime/bunVerifier.js', import.meta.url);
if (!existsSync(harness)) {
  process.stderr.write('dist/ is missing: run `npm run build` first.\n');
  process.exit(2);
}
const { BUN_COMPILE_TARGETS, benchmarkBinary, detectBun, nodeCommandRunner, planBunCompile } =
  await import(harness.href);

const args = process.argv.slice(2);
const option = (name) => {
  const index = args.indexOf(name);
  return index === -1 ? undefined : args[index + 1];
};

const requested = option('--target');
const targets = requested === undefined ? Object.keys(BUN_COMPILE_TARGETS) : [requested];
const outDir = option('--out-dir') ?? 'release';
const benchRuns = Number(option('--bench-runs') ?? 5);
const jsonOut = option('--json');

for (const target of targets) {
  if (!(target in BUN_COMPILE_TARGETS)) {
    process.stderr.write(
      `Unknown target ${target}. Targets: ${Object.keys(BUN_COMPILE_TARGETS).join(', ')}\n`,
    );
    process.exit(2);
  }
}

const plans = targets.map((target) => planBunCompile(target, { outDir }));
const bun = await detectBun();
if (bun === null) {
  process.stdout.write('bun: not found on PATH — skipping compile. Planned invocations:\n');
  for (const plan of plans) process.stdout.write(`  bun ${plan.args.join(' ')}\n`);
  process.exit(0);
}

const hostTarget = `${process.platform === 'win32' ? 'windows' : process.platform}-${process.arch}`;
const run = nodeCommandRunner();
await mkdir(outDir, { recursive: true });

const results = [];
let failed = false;
for (const plan of plans) {
  process.stdout.write(`bun ${bun}: compiling ${plan.target} → ${plan.outfile}\n`);
  const compiled = await run('bun', plan.args);
  if (compiled.code !== 0) {
    process.stderr.write(compiled.stderr || compiled.stdout);
    failed = true;
    results.push({ target: plan.target, error: `bun build exited with ${compiled.code}` });
    continue;
  }
  const entry = {
    target: plan.target,
    outfile: plan.outfile,
    sizeBytes: (await stat(plan.outfile)).size,
  };
  if (plan.target === hostTarget) {
    Object.assign(entry, await benchmarkBinary(plan.outfile, { runs: benchRuns, run }));
  }
  results.push(entry);
}

for (const entry of results) {
  if (entry.error !== undefined) {
    process.stdout.write(`${entry.target.padEnd(13)} FAILED: ${entry.error}\n`);
    continue;
  }
  const size = `${(entry.sizeBytes / 1024 / 1024).toFixed(1)} MiB`;
  const startup =
    entry.startupMs === undefined
      ? 'not benchmarked (cross-compiled)'
      : `startup median ${entry.startupMs.median} ms`;
  process.stdout.write(`${entry.target.padEnd(13)} ${size.padStart(10)}  ${startup}\n`);
}

if (jsonOut !== undefined) {
  await writeFile(jsonOut, `${JSON.stringify({ bun, results }, null, 2)}\n`);
}
process.exit(failed ? 1 : 0);
