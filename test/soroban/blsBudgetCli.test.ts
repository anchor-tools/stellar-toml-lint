import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';

const CLI = fileURLToPath(new URL('../../dist/cli.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'bls-cli-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const run = (...args: string[]) =>
  spawnSync(process.execPath, [CLI, 'estimate-bls-budget', ...args], { encoding: 'utf8' });

// Each case spawns the built CLI; allow for slow process start on loaded machines.
describe('estimate-bls-budget CLI', { timeout: 60_000 }, () => {
  it('prices a Groth16 verifier and exits 0 when it fits', () => {
    const result = run('--groth16-inputs', '3');
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('(fits)');
    expect(result.stdout).toContain('bls12_381_multi_pairing_check(4)');
  });

  it('exits 1 with JSON output when pairings exceed a configured 100M limit', () => {
    const params = join(dir, 'params.json');
    writeFileSync(params, JSON.stringify({ limits: { txMaxInstructions: 100_000_000 } }));
    const result = run('--msm-g1', '10', '--pairings', '20', '--params', params, '--json');
    expect(result.status).toBe(1);
    const output = JSON.parse(result.stdout) as {
      fits: boolean;
      cpu: { lower: string };
      diagnostics: { rule: string }[];
    };
    expect(output.fits).toBe(false);
    expect(BigInt(output.cpu.lower)).toBeGreaterThan(100_000_000n);
    expect(output.diagnostics.map((d) => d.rule)).toContain('soroban/bls-budget-cpu-over-limit');
  });

  it('lists the BLS imports of a contract WASM', () => {
    const wasm = join(dir, 'contract.wasm');
    // Header plus an import section with one function import "c"."g".
    writeFileSync(
      wasm,
      Buffer.from([
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x02, 0x07, 0x01, 0x01, 0x63, 0x01, 0x67,
        0x00, 0x00,
      ]),
    );
    const result = run('--threshold-signers', '3', '--msm-g2', '2', '--wasm', wasm);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('imports bls12_381_multi_pairing_check (c.g)');
  });

  it('rejects a missing workload and bad counts', () => {
    expect(run().status).not.toBe(0);
    const bad = run('--pairings', 'two');
    expect(bad.status).not.toBe(0);
    expect(bad.stderr).toContain('--pairings must be a non-negative integer');
  });
});
