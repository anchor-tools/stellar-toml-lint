import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import {
  Account,
  Asset,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
} from '@stellar/stellar-base';

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', 'dist', 'cli.js');

const key = (n: number) => Keypair.fromRawEd25519Seed(Buffer.alloc(32, n)).publicKey();
const SOURCE = key(1);
const DEST = key(2);
const ISSUER = key(3);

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

function accountJson(id: string, overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    account_id: id,
    sequence: '100',
    subentry_count: 0,
    num_sponsoring: 0,
    num_sponsored: 0,
    flags: {},
    balances: [{ asset_type: 'native', balance: '100.0000000' }],
    data: {},
    signers: [{ key: id, weight: 1 }],
    ...overrides,
  });
}

function envelope(sequence: bigint): string {
  return new TransactionBuilder(new Account(SOURCE, (sequence - 1n).toString()), {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(Operation.payment({ destination: DEST, asset: Asset.native(), amount: '1' }))
    .setTimeout(0)
    .build()
    .toXDR();
}

const CLEAN_TOML = `VERSION = "2.0.0"
NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"
`;
const BAD_TOML = `VERSION = "2.0.0"
NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"
[DOCUMENTATION]
ORG_NAME = "=cmd|' /C calc'!A0"
[[CURRENCIES]]
code = "USD"
issuer = "not-a-key"
name = "@evil"
`;

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), 'classic-cli-'));
  await writeFile(join(dir, 'clean.toml'), CLEAN_TOML);
  await writeFile(join(dir, 'bad.toml'), BAD_TOML);
  await writeFile(join(dir, 'source.json'), accountJson(SOURCE));
  await writeFile(join(dir, 'dest.json'), accountJson(DEST));
  await writeFile(
    join(dir, 'busy.json'),
    accountJson(SOURCE, {
      subentry_count: 1,
      balances: [
        { asset_type: 'native', balance: '100.0000000' },
        {
          asset_type: 'credit_alphanum4',
          asset_code: 'USDC',
          asset_issuer: ISSUER,
          balance: '5.0000000',
        },
      ],
    }),
  );
  await writeFile(join(dir, 'missing.json'), 'null');
  await mkdir(join(dir, 'queue'));
  await writeFile(join(dir, 'queue', 'a.txt'), `${envelope(150n)}\n`);
  await writeFile(join(dir, 'queue', 'b.json'), JSON.stringify([envelope(300n), envelope(200n)]));
});

afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe('simulate-merge', () => {
  const base = ['simulate-merge', '--source', SOURCE, '--dest', DEST, '--ledger', '1000'];

  it('exits 0 for an account that can be merged now', async () => {
    const { code, stdout } = await cli([
      ...base,
      '--source-snapshot',
      'source.json',
      '--dest-snapshot',
      'dest.json',
    ]);
    expect(code).toBe(0);
    expect(stdout).toContain('mergeable now');
  });

  it('exits 1 and prints the blockers and the ordered plan', async () => {
    const { code, stdout } = await cli([
      ...base,
      '--source-snapshot',
      'busy.json',
      '--dest-snapshot',
      'dest.json',
    ]);
    expect(code).toBe(1);
    expect(stdout).toContain('[op_has_sub_entries]');
    expect(stdout).toMatch(/1\. Payment/);
    expect(stdout).toMatch(/3\. AccountMerge/);
  });

  it('prints JSON with --format json and with --json', async () => {
    for (const flag of [['--format', 'json'], ['--json']]) {
      const { code, stdout } = await cli([
        ...base,
        ...flag,
        '--source-snapshot',
        'busy.json',
        '--dest-snapshot',
        'dest.json',
      ]);
      expect(code).toBe(1);
      const report = JSON.parse(stdout) as { mergeable: boolean; blockers: { code: string }[] };
      expect(report.mergeable).toBe(false);
      expect(report.blockers[0]?.code).toBe('op_has_sub_entries');
    }
  });

  it('treats a destination snapshot of null as a missing account', async () => {
    const { code, stdout } = await cli([
      ...base,
      '--destination',
      DEST,
      '--source-snapshot',
      'source.json',
      '--dest-snapshot',
      'missing.json',
    ]);
    expect(code).toBe(1);
    expect(stdout).toContain('[op_no_account]');
  });

  it('exits 2 for a usage error', async () => {
    const usage = await cli(['simulate-merge', '--source', SOURCE]);
    expect(usage.code).toBe(2);
    expect(usage.stderr).toContain('Usage: stellar-toml-lint simulate-merge');
    expect((await cli([...base, '--nope'])).stderr).toContain('Unknown option --nope');
    expect((await cli([...base, '--format', 'xml'])).stderr).toContain('Unknown format xml');
    expect((await cli([...base, '--ledger', 'abc'])).stderr).toContain('--ledger must be');
    expect((await cli([...base, '--source-snapshot'])).code).toBe(2);
  });

  it('exits 2 for an unreadable or invalid snapshot, or an invalid account id', async () => {
    await writeFile(join(dir, 'broken.json'), '{ not json');
    await writeFile(join(dir, 'wrong.json'), '{"account_id":"nope"}');
    const results = await Promise.all([
      cli([...base, '--source-snapshot', 'does-not-exist.json']),
      cli([...base, '--source-snapshot', 'broken.json']),
      cli([...base, '--source-snapshot', 'wrong.json']),
      cli([...base, '--source-snapshot', 'missing.json']),
      cli(['simulate-merge', '--source', 'x', '--dest', DEST]),
    ]);
    for (const r of results) expect(r.code).toBe(2);
    expect(results[2]!.stderr).toContain('valid G... account id');
    expect(results[3]!.stderr).toContain('the source account must exist');
  });
});

describe('audit-bump-seq', () => {
  it('exits 0 for a forward bump', async () => {
    const { code, stdout } = await cli([
      'audit-bump-seq',
      '--current-seq',
      '100',
      '--bump-to',
      '500',
    ]);
    expect(code).toBe(0);
    expect(stdout).toContain('effect:          forward');
  });

  it('exits 1 for a backward bump and for INT64_MAX', async () => {
    const backward = await cli(['audit-bump-seq', '--current-seq', '100', '--bump-to', '50']);
    expect(backward.code).toBe(1);
    expect(backward.stdout).toContain('backward-bump'.replace('-bump', ''));
    const max = await cli([
      'audit-bump-seq',
      '--current-seq',
      '100',
      '--bump-to',
      '9223372036854775807',
      '--format',
      'json',
    ]);
    expect(max.code).toBe(1);
    expect(JSON.parse(max.stdout).findings[0].id).toBe('int64-exhausted');
  });

  it('keeps 64-bit precision end to end', async () => {
    const { stdout } = await cli([
      'audit-bump-seq',
      '--current-seq',
      '9007199254740993',
      '--bump-to',
      '9007199254740999',
      '--json',
    ]);
    const report = JSON.parse(stdout);
    expect(report.bumpTo).toBe('9007199254740999');
    expect(report.headroom).toBe('9214364837600034808');
  });

  const envelopeArgs = [
    'audit-bump-seq',
    '--current-seq',
    '100',
    '--bump-to',
    '200',
    '--network',
    'testnet',
    '--json',
  ];

  it('classifies the envelopes in a directory', async () => {
    const { stdout } = await cli([...envelopeArgs, '--envelopes', 'queue']);
    const report = JSON.parse(stdout);
    expect(report.impacts.map((i: { classification: string }) => i.classification)).toEqual([
      'invalidated',
      'exact-boundary',
      'preserved',
    ]);
  });

  it('classifies the envelopes in one file, and prints a table without --json', async () => {
    const { stdout } = await cli([...envelopeArgs, '--envelopes', 'queue/a.txt']);
    expect(JSON.parse(stdout).impacts).toHaveLength(1);
    const text = await cli([...envelopeArgs.slice(0, -1), '--envelopes', 'queue/a.txt']);
    expect(text.stdout).toMatch(/invalidated/);
  });

  it('classifies the envelopes matched by a glob', async () => {
    const { stdout } = await cli([...envelopeArgs, '--envelopes', 'queue/*.json']);
    expect(JSON.parse(stdout).impacts).toHaveLength(2);
  });

  it('leaves out envelopes from another account', async () => {
    const { stdout } = await cli([
      'audit-bump-seq',
      '--current-seq',
      '100',
      '--bump-to',
      '200',
      '--network',
      'testnet',
      '--account',
      DEST,
      '--envelopes',
      'queue',
      '--json',
    ]);
    const report = JSON.parse(stdout);
    expect(report.impacts).toEqual([]);
    expect(report.summary.ignored).toBe(3);
  });

  it('accepts a network passphrase and a warning distance', async () => {
    const { code, stdout } = await cli([
      'audit-bump-seq',
      '--current-seq',
      '1',
      '--bump-to',
      '9223372036854775000',
      '--network',
      'Some Private Net',
      '--warn-headroom',
      '100',
      '--json',
    ]);
    expect(code).toBe(0);
    expect(JSON.parse(stdout).findings).toEqual([]);
  });

  it('exits 2 for usage errors and bad numbers', async () => {
    const results = await Promise.all([
      cli(['audit-bump-seq', '--current-seq', '1']),
      cli(['audit-bump-seq', '--current-seq', '1', '--bump-to', '-5']),
      cli(['audit-bump-seq', '--current-seq', '1', '--bump-to', '1.5']),
      cli(['audit-bump-seq', '--current-seq', '1', '--bump-to', '9223372036854775808']),
      cli(['audit-bump-seq', '--current-seq', '1', '--bump-to', '5', '--nope']),
      cli(['audit-bump-seq', '--current-seq', '1', '--bump-to', '5', '--format', 'xml']),
      cli([
        'audit-bump-seq',
        '--current-seq',
        '1',
        '--bump-to',
        '5',
        '--envelopes',
        'nothing-here',
      ]),
      cli([
        'audit-bump-seq',
        '--current-seq',
        '1',
        '--bump-to',
        '5',
        '--envelopes',
        'zzz*.nothing',
      ]),
      cli(['audit-bump-seq', '--current-seq', '1', '--bump-to', '5', '--warn-headroom', 'x']),
    ]);
    for (const r of results) expect(r.code).toBe(2);
    expect(results[0]!.stderr).toContain('Usage: stellar-toml-lint audit-bump-seq');
    expect(results[1]!.stderr).toContain('plain decimal integer');
    expect(results[3]!.stderr).toContain('larger than');
  });

  it('exits 2 for an empty directory and for mixed accounts', async () => {
    await mkdir(join(dir, 'empty'));
    const empty = await cli([
      'audit-bump-seq',
      '--current-seq',
      '1',
      '--bump-to',
      '5',
      '--envelopes',
      'empty',
    ]);
    expect(empty.code).toBe(2);
    expect(empty.stderr).toContain('holds no files');
    await mkdir(join(dir, 'mixed'));
    const other = new TransactionBuilder(new Account(DEST, '149'), {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(Operation.payment({ destination: SOURCE, asset: Asset.native(), amount: '1' }))
      .setTimeout(0)
      .build()
      .toXDR();
    await writeFile(join(dir, 'mixed', 'a.txt'), `${envelope(150n)}\n${other}\n`);
    const mixed = await cli([
      'audit-bump-seq',
      '--current-seq',
      '100',
      '--bump-to',
      '200',
      '--network',
      'testnet',
      '--envelopes',
      'mixed',
    ]);
    expect(mixed.code).toBe(2);
    expect(mixed.stderr).toContain('2 different source accounts');
  });
});

describe('--format csv', () => {
  it('writes one header and the rows of every file, with CRLF line ends', async () => {
    const { code, stdout } = await cli(['--format', 'csv', 'clean.toml', 'bad.toml']);
    expect(code).toBe(1);
    const lines = stdout.split('\r\n');
    expect(lines[0]).toBe('file,line,column,severity,rule,category,message,path,suggestion');
    expect(stdout.match(/^file,/gm)).toHaveLength(1);
    expect(stdout.endsWith('\r\n')).toBe(true);
    expect(stdout).toContain('bad.toml');
    expect(stdout).not.toContain('\n\n');
  });

  it('selects columns and tables', async () => {
    const columns = await cli([
      '-f',
      'csv',
      '--columns',
      'file,line,severity,rule,message',
      'bad.toml',
    ]);
    expect(columns.stdout.split('\r\n')[0]).toBe('file,line,severity,rule,message');
    const assets = await cli([
      '-f',
      'csv',
      '--csv-table',
      'assets',
      '--columns',
      'code,issuer,errors',
      'bad.toml',
    ]);
    expect(assets.stdout).toContain('code,issuer,errors\r\nUSD,not-a-key,');
    const validators = await cli(['-f', 'csv', '--csv-table', 'validators', 'bad.toml']);
    expect(validators.stdout.split('\r\n')[0]).toContain('alias,display_name');
  });

  it('neutralizes formulas from the file in what it prints', async () => {
    const { stdout } = await cli([
      '-f',
      'csv',
      '--csv-table',
      'assets',
      '--columns',
      'code,name',
      'bad.toml',
    ]);
    expect(stdout).toContain("USD,'@evil");
  });

  it('starts with a byte order mark on request', async () => {
    const { stdout } = await cli(['-f', 'csv', '--csv-bom', 'clean.toml']);
    expect(stdout.charCodeAt(0)).toBe(0xfeff);
    expect((await cli(['-f', 'csv', 'clean.toml'])).stdout.charCodeAt(0)).not.toBe(0xfeff);
  });

  it('filters to errors with --quiet', async () => {
    const all = await cli(['-f', 'csv', 'bad.toml']);
    const errors = await cli(['-f', 'csv', '--quiet', 'bad.toml']);
    expect(errors.stdout.split('\r\n').length).toBeLessThanOrEqual(all.stdout.split('\r\n').length);
    expect(errors.stdout).not.toMatch(/,warning,/);
  });

  it('rejects a bad column list and CSV-only options without --format csv', async () => {
    const unknown = await cli(['-f', 'csv', '--columns', 'file,nope', 'clean.toml']);
    expect(unknown.code).toBe(2);
    expect(unknown.stderr).toContain('Unknown column "nope"');
    expect((await cli(['-f', 'csv', '--columns', 'file,file', 'clean.toml'])).code).toBe(2);
    expect((await cli(['--columns', 'file', 'clean.toml'])).stderr).toContain(
      'only apply with --format csv',
    );
    expect((await cli(['--csv-bom', 'clean.toml'])).code).toBe(2);
    expect((await cli(['-f', 'csv', '--csv-table', 'nope', 'clean.toml'])).stderr).toContain(
      'Unknown CSV table',
    );
    expect(
      (await cli(['-f', 'csv', '--columns', 'line', '--csv-table', 'assets', 'clean.toml'])).code,
    ).toBe(2);
  });
});

describe('--template', () => {
  it('renders a built-in template', async () => {
    const { code, stdout } = await cli(['--template', 'slack', 'bad.toml']);
    expect(code).toBe(1);
    expect(stdout).toContain(':x: *stellar.toml audit* `bad.toml`');
    expect((await cli(['--template', 'asciidoc', 'clean.toml'])).stdout).toContain(
      '= stellar.toml audit: clean.toml',
    );
    expect((await cli(['--template', 'confluence', 'clean.toml'])).stdout).toContain(
      'h2. stellar.toml audit',
    );
  });

  it('renders a template file against each input and escapes {{name}}', async () => {
    await writeFile(
      join(dir, 'report.mustache'),
      '<h1>{{file}}</h1>\n{{#errors}}\n<p>{{rule}}: {{message}}</p>\n{{/errors}}\n{{{file}}} v{{version}}\n',
    );
    const { stdout } = await cli(['--template', 'report.mustache', 'bad.toml', 'clean.toml']);
    expect(stdout).toContain('<h1>bad.toml</h1>');
    expect(stdout).toContain('<h1>clean.toml</h1>');
    expect(stdout).toMatch(/<p>[a-z0-9/-]+: /);
    expect(stdout).toContain('bad.toml v0.1.0');
  });

  it('prefers a file over a built-in name', async () => {
    await writeFile(join(dir, 'slack'), 'custom {{file}}\n');
    const { stdout } = await cli(['--template', 'slack', 'clean.toml']);
    expect(stdout).toBe('custom clean.toml\n');
    await rm(join(dir, 'slack'));
  });

  it('passes the domain to the template', async () => {
    await writeFile(join(dir, 'domain.mustache'), '{{domain}}\n');
    const { stdout } = await cli([
      '--template',
      'domain.mustache',
      '--domain',
      'example.test',
      'clean.toml',
    ]);
    expect(stdout).toBe('example.test\n');
  });

  it('reports a syntax error with its location, before linting anything', async () => {
    await writeFile(join(dir, 'broken.mustache'), 'ok\n{{#errors}}\nnever closed\n');
    const { code, stdout, stderr } = await cli(['--template', 'broken.mustache', 'bad.toml']);
    expect(code).toBe(2);
    expect(stdout).toBe('');
    expect(stderr).toContain('broken.mustache: Unclosed section {{#errors}}');
    expect(stderr).toContain('(line 2, column 1)');
  });

  it('refuses a template that names a forbidden key', async () => {
    await writeFile(join(dir, 'evil.mustache'), '{{constructor.constructor}}\n');
    const { code, stderr } = await cli(['--template', 'evil.mustache', 'clean.toml']);
    expect(code).toBe(2);
    expect(stderr).toContain('is not allowed in a template');
  });

  it('rejects a missing template, an oversized one, and a clash with --format', async () => {
    const missing = await cli(['--template', 'no-such-template', 'clean.toml']);
    expect(missing.code).toBe(2);
    expect(missing.stderr).toContain('Cannot read the template "no-such-template"');
    expect(missing.stderr).toContain('asciidoc, confluence, slack');
    await writeFile(join(dir, 'huge.mustache'), 'x'.repeat(1_000_001));
    expect((await cli(['--template', 'huge.mustache', 'clean.toml'])).stderr).toContain(
      'larger than',
    );
    expect((await cli(['--template', 'slack', '--format', 'json', 'clean.toml'])).stderr).toContain(
      'cannot be combined',
    );
    expect((await cli(['--format', 'json', '--template', 'slack', 'clean.toml'])).stderr).toContain(
      'cannot be combined',
    );
  });

  it('is described in --help', async () => {
    const { stdout } = await cli(['--help']);
    expect(stdout).toContain('--template <t>');
    expect(stdout).toContain('csv (RFC 4180');
    expect(stdout).toContain('simulate-merge');
    expect(stdout).toContain('audit-bump-seq');
    expect(await readFile(CLI, 'utf8')).toContain('simulate-merge');
  });
});
