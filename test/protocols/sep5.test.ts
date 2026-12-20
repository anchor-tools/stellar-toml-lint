import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import {
  SEP5_TEST_VECTORS,
  Sep5DerivationVerifier,
  deriveHardenedChild,
  deriveMasterKey,
  deriveSep5PrefixKey,
  deriveSep5PublicKey,
  mnemonicToSeed,
  normalizeMnemonic,
  parseSep5Path,
  renderSep5Report,
  verifySep5,
} from '../../src/protocols/sep5Verifier.js';

const MNEMONIC = SEP5_TEST_VECTORS[0]!.mnemonic;

describe('SEP-5 path validation', () => {
  it("accepts hardened m/44'/148'/i' paths", () => {
    expect(parseSep5Path("m/44'/148'/0'")).toEqual([44, 148, 0]);
    expect(parseSep5Path("m/44'/148'/2147483647'")).toEqual([44, 148, 2147483647]);
  });

  it('rejects non-hardened components immediately', () => {
    expect(() => parseSep5Path("m/44'/148'/0")).toThrow(/must be hardened/);
    expect(() => parseSep5Path('m/44/148/0')).toThrow(/must be hardened/);
    expect(() => parseSep5Path("m/44'/148'/0/1'")).toThrow(/three components/);
  });

  it('rejects the wrong purpose, coin type, notation and bounds', () => {
    expect(() => parseSep5Path("m/49'/148'/0'")).toThrow(/purpose 44/);
    expect(() => parseSep5Path("m/44'/0'/0'")).toThrow(/coin type 148/);
    expect(() => parseSep5Path('m/44h/148h/0h')).toThrow(/Use "'"/);
    expect(() => parseSep5Path("m/44'/148'/2147483648'")).toThrow(/hardened maximum/);
    expect(() => parseSep5Path('44/148/0')).toThrow(/must start with/);
    expect(() => parseSep5Path("m/44'/x'/0'")).toThrow(/Invalid derivation path/);
  });
});

describe('BIP-39 and SLIP-0010 primitives', () => {
  it('normalizes NFKD mnemonics and passphrases', () => {
    expect(normalizeMnemonic('  abandon   abandon\tabout  ')).toBe('abandon abandon about');
    expect(mnemonicToSeed(SEP5_TEST_VECTORS[4]!.mnemonic, 'e\u0301')).toEqual(
      mnemonicToSeed(SEP5_TEST_VECTORS[4]!.mnemonic, 'é'),
    );
  });

  it('expands the official BIP-39 seed', () => {
    const seed = mnemonicToSeed(SEP5_TEST_VECTORS[0]!.mnemonic);
    expect(seed.toString('hex')).toBe(SEP5_TEST_VECTORS[0]!.seed);
  });

  it('throws on a mnemonic with an invalid word count', () => {
    expect(() => mnemonicToSeed('abandon about')).toThrow(/12, 15, 18, 21 or 24/);
  });

  it('derives the SLIP-0010 master key and hardened children', () => {
    const master = deriveMasterKey(Buffer.from('00'.repeat(64), 'hex'));
    expect(master.key.length).toBe(32);
    expect(master.chainCode.length).toBe(32);
    const child = deriveHardenedChild(master, 44);
    expect(child.key.length).toBe(32);
    expect(() => deriveHardenedChild(master, -1)).toThrow(/Hardened child index/);
    expect(() => deriveHardenedChild(master, 0x80000000)).toThrow(/Hardened child index/);
  });

  it("derives the m/44'/148' intermediate key", () => {
    expect(deriveSep5PrefixKey(MNEMONIC)).toBe(SEP5_TEST_VECTORS[0]!.accountPrefixKey);
  });

  it("derives the primary public key at m/44'/148'/0'", () => {
    expect(deriveSep5PublicKey(MNEMONIC, "m/44'/148'/0'")).toBe(
      'GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6',
    );
  });
});

describe('official SEP-5 test vectors', () => {
  it('passes every vector and every public key', () => {
    const report = new Sep5DerivationVerifier().selfTest();
    const failures = report.vectors.flatMap((v) => v.failures);
    expect(failures).toEqual([]);
    expect(report.passed).toBe(true);
    expect(report.failedKeys).toBe(0);
    expect(report.totalKeys).toBe(50);
  });

  it('renders a passing report', () => {
    const text = renderSep5Report(new Sep5DerivationVerifier().selfTest());
    expect(text).toContain('SEP-5 derivation self-test:');
    expect(text).toContain('Result: all 5 vectors and 50 public keys match SEP-5.');
  });

  it('verifies a single derivation for a 12-word and a 24-word mnemonic', () => {
    const twelve = verifySep5(SEP5_TEST_VECTORS[0]!.mnemonic, "m/44'/148'/0'");
    expect(twelve.publicKey).toBe('GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6');
    expect(twelve.valid).toBe(true);

    const twentyFour = verifySep5(SEP5_TEST_VECTORS[2]!.mnemonic, "m/44'/148'/9'");
    expect(twentyFour.publicKey).toBe('GDXOY6HXPIDT2QD352CH7VWX257PHVFR72COWQ74QE3TEV4PK2KCKZX7');
  });

  it('never exposes secret keys in results', () => {
    const result = verifySep5(MNEMONIC, "m/44'/148'/0'");
    expect(JSON.stringify(result)).not.toMatch(/\bS[A-Z2-7]{55}\b/);
    expect(Object.keys(result)).toEqual(['path', 'publicKey', 'valid', 'message']);
  });
});

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', '..', 'dist', 'cli.js');
let dir: string;

async function cli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await run('node', [CLI, ...args], {
      env: { ...process.env, NO_COLOR: '1' },
      cwd: dir,
      maxBuffer: 8 * 1024 * 1024,
    });
    return { code: 0, stdout, stderr };
  } catch (error) {
    const e = error as { code?: number; stdout?: string; stderr?: string };
    return { code: e.code ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), 'sep5-cli-'));
  await writeFile(join(dir, 'mnemonic.txt'), SEP5_TEST_VECTORS[0]!.mnemonic + '\n');
  await writeFile(join(dir, 'mnemonic-nfkd.txt'), SEP5_TEST_VECTORS[4]!.mnemonic + '\n');
});

afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe('verify-sep5 CLI', () => {
  it('runs the official vectors with --self-test', async () => {
    const { code, stdout } = await cli(['verify-sep5', '--self-test']);
    expect(code).toBe(0);
    expect(stdout).toContain('Result: all 5 vectors and 50 public keys match SEP-5.');
  });

  it('derives a public key from a mnemonic file without printing secrets', async () => {
    const { code, stdout } = await cli([
      'verify-sep5',
      '--path',
      "m/44'/148'/0'",
      '--mnemonic-file',
      'mnemonic.txt',
    ]);
    expect(code).toBe(0);
    expect(stdout).toContain('GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6');
    expect(stdout).not.toMatch(/\bS[A-Z2-7]{55}\b/);
    expect(stdout).not.toContain(SEP5_TEST_VECTORS[0]!.seed);
  });

  it('refuses a mnemonic on the command line unless --test-vector-only is set', async () => {
    const refused = await cli([
      'verify-sep5',
      '--path',
      "m/44'/148'/0'",
      '--mnemonic',
      SEP5_TEST_VECTORS[4]!.mnemonic,
    ]);
    expect(refused.code).toBe(2);
    expect(refused.stderr).toContain('Refusing to read a mnemonic from the command line');

    const allowed = await cli([
      'verify-sep5',
      '--path',
      "m/44'/148'/0'",
      '--mnemonic',
      SEP5_TEST_VECTORS[4]!.mnemonic,
      '--test-vector-only',
      '--json',
    ]);
    expect(allowed.code).toBe(0);
    expect(JSON.parse(allowed.stdout).publicKey).toBe(
      'GB3JDWCQJCWMJ3IILWIGDTQJJC5567PGVEVXSCVPEQOTDN64VJBDQBYX',
    );
  });

  it('exits 2 for bad paths and usage errors', async () => {
    expect((await cli(['verify-sep5'])).code).toBe(2);
    expect(
      (await cli(['verify-sep5', '--path', "m/44'/148'/0", '--mnemonic-file', 'mnemonic.txt']))
        .code,
    ).toBe(2);
    expect(
      (await cli(['verify-sep5', '--path', "m/44'/148'/0'", '--mnemonic-file', 'missing.txt']))
        .code,
    ).toBe(2);
    expect((await cli(['verify-sep5', '--self-test', '--bogus'])).code).toBe(2);
  });
});
