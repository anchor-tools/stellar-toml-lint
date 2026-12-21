import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { runSupplyChainCommand } from '../../src/supply-chain/cli.js';
import { makePki, makeProvenance } from './provenanceFixtures.js';

const fixture = (name: string): string =>
  fileURLToPath(new URL(`../fixtures/${name}`, import.meta.url));
const CLI = fileURLToPath(new URL('../../dist/cli.js', import.meta.url));

let dir: string;
let output: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'supply-chain-cli-'));
  output = '';
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
    output += String(chunk);
    return true;
  });
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  rmSync(dir, { recursive: true, force: true });
});

const file = (name: string, content: unknown): string => {
  const path = join(dir, name);
  writeFileSync(path, typeof content === 'string' ? content : JSON.stringify(content));
  return path;
};
const run = async (command: string, ...args: string[]) => {
  output = '';
  return { code: await runSupplyChainCommand(command, args), output };
};

describe('audit-licenses', () => {
  beforeEach(() => {
    file('package-lock.json', {
      packages: {
        '': { name: 'app' },
        'node_modules/a': { version: '1.0.0', license: 'MPL-2.0' },
        'node_modules/b': { version: '1.0.0', license: 'GPL-3.0', dev: true },
      },
    });
  });

  it('exits by verdict and accepts a policy file', async () => {
    expect((await run('audit-licenses', '--policy', 'permissive', '--root', dir)).code).toBe(1);
    const policy = file('policy.json', { allow: ['GPL-3.0'], review: ['MPL-2.0'] });
    const args = ['--policy', policy, `--root=${dir}`];
    expect((await run('audit-licenses', ...args)).output).toContain('(policy.json): PASS');
    expect((await run('audit-licenses', ...args, '--strict')).code).toBe(1);
    const json = await run('audit-licenses', ...args, '--format', 'json', '--omit-dev');
    expect(JSON.parse(json.output)).toMatchObject({ ok: true, scanned: 0 });
  });

  it('rejects bad usage', async () => {
    await expect(run('audit-licenses')).rejects.toThrow('requires --policy');
    await expect(run('audit-licenses', '--policy')).rejects.toThrow('expects a value');
    await expect(run('audit-licenses', '--nope')).rejects.toThrow('Unknown option "--nope"');
    await expect(
      run('audit-licenses', '--policy', 'permissive', '--format', 'xml'),
    ).rejects.toThrow('--format must be');
    await expect(run('audit-licenses', '--policy', file('p.json', '{'))).rejects.toThrow(
      'is not valid JSON',
    );
  });
});

describe('bundle', () => {
  it('creates, verifies and extracts a bundle', async () => {
    const out = join(dir, 'audit.stlbundle.json.gz');
    const fixtures = join(dir, 'fixtures');
    mkdirSync(join(fixtures, 'horizon'), { recursive: true });
    writeFileSync(join(fixtures, 'horizon', 'index.json'), '{}');
    vi.stubEnv('SOURCE_DATE_EPOCH', '1764547200');
    const created = await run(
      'bundle',
      'create',
      ...['--out', out, '--toml', fixture('valid.toml'), '--fixtures', fixtures],
      ...['--include', file('iso4217.json', '[]'), '--config', file('rc.json', '{}')],
      ...['--har', file('h.har', { log: { entries: [] } })],
    );
    expect(created.code).toBe(0);
    const digest = /sha256:([0-9a-f]{64})/.exec(created.output)?.[1] as string;

    const extract = join(dir, 'out');
    const args = ['--in', out, '--max-age-days', '99999'];
    const verified = await run(
      'bundle',
      'verify',
      ...args,
      ...['--expect-digest', `sha256:${digest}`, '--extract', extract],
    );
    expect(verified.code).toBe(0);
    expect(verified.output).toContain('VERIFIED');
    expect(existsSync(join(extract, 'fixtures', 'horizon', 'index.json'))).toBe(true);
    expect(readFileSync(join(extract, 'extras', 'iso4217.json'), 'utf8')).toBe('[]');
    await expect(run('bundle', 'verify', ...args, '--extract', extract)).rejects.toThrow('EEXIST');

    const wrong = await run('bundle', 'verify', ...args, '--expect-digest', '0', '--format=json');
    expect(wrong.code).toBe(1);
    expect(JSON.parse(wrong.output)).toMatchObject({ ok: false, verification: { entries: [] } });
  });

  it('fails stale bundles only under --strict', async () => {
    const out = join(dir, 'b.gz');
    const { DEFAULT_TIER1_CATALOG } = await import('../../src/overlay/tier1Catalog.js');
    const catalog = file('tier1.json', { ...DEFAULT_TIER1_CATALOG, updated: '2020-01-01' });
    await run(
      'bundle',
      'create',
      ...['--out', out, '--toml', fixture('valid.toml'), '--tier1-catalog', catalog],
    );
    const loose = await run('bundle', 'verify', '--in', out, '--format', 'json');
    expect(loose.code).toBe(0);
    expect(JSON.parse(loose.output).verification.warnings).toHaveLength(1);
    expect((await run('bundle', 'verify', '--in', out, '--strict')).code).toBe(1);
  });

  it('rejects bad usage', async () => {
    const toml = fixture('valid.toml');
    const create = (...args: string[]) => run('bundle', 'create', '--toml', toml, ...args);
    await expect(run('bundle')).rejects.toThrow('create|verify');
    await expect(create()).rejects.toThrow('requires --out');
    await expect(create('--out', join(dir, 'x'), '--fixtures', toml)).rejects.toThrow('directory');
    await expect(
      create('--out', join(dir, 'x'), '--include', toml, '--include', toml),
    ).rejects.toThrow('Two files are named');
    await expect(run('bundle', 'verify', '--in', toml, '--max-age-days', 'x')).rejects.toThrow(
      'non-negative integer',
    );
    vi.stubEnv('SOURCE_DATE_EPOCH', 'soon');
    await expect(create('--out', join(dir, 'x'))).rejects.toThrow('SOURCE_DATE_EPOCH');
  });
});

describe('audit-git-sigs', () => {
  it('audits stellar.toml, extra paths, and an allowlist kept in the repository', async () => {
    const git = (...args: string[]): string =>
      execFileSync('git', ['-c', 'user.name=A', '-c', 'user.email=a@x', ...args], {
        cwd: dir,
        stdio: 'pipe',
        encoding: 'utf8',
      });
    git('init', '-q', '-b', 'main');
    const keys = file('maintainers.txt', 'A'.repeat(40));
    git('add', '.');
    git('commit', '-q', '--no-gpg-sign', '-m', 'add maintainers');
    file('other.md', 'x');
    git('add', '.');
    git('commit', '-q', '--no-gpg-sign', '-m', 'docs');
    const args = ['--repo', dir, '--allowed-keys', keys];

    const report = await run('audit-git-sigs', ...args, '--range', 'HEAD');
    expect(report.code).toBe(1);
    expect(report.output).toContain('"add maintainers": No signature');
    expect(report.output).not.toContain('docs');

    const none = await run('audit-git-sigs', ...args, '--range', 'HEAD~1..HEAD');
    expect(none.code).toBe(0);
    const extra = await run(
      'audit-git-sigs',
      ...args,
      ...['--range', 'HEAD~1..HEAD', '--path', 'other.md', '--format', 'json'],
    );
    expect(JSON.parse(extra.output)).toMatchObject({ ok: false, records: [{ status: 'N' }] });

    git('tag', 'v1');
    const outside = join(tmpdir(), `keys-${process.pid}`);
    writeFileSync(outside, 'A'.repeat(40));
    try {
      const tag = await run(
        'audit-git-sigs',
        ...['--repo', dir, '--allowed-keys', outside, '--tag', 'v1'],
      );
      expect(tag.output).toContain('Lightweight tag');
    } finally {
      rmSync(outside);
    }
  });
});

describe('audit-oidc-policy', () => {
  const policy = {
    issuer: 'https://token.actions.githubusercontent.com',
    subject: 'repo:org/app:ref:refs/heads/main',
    audiences: ['x'],
  };
  const claims = { iss: policy.issuer, sub: policy.subject, aud: 'x', exp: 4e9 };

  it('audits a policy and evaluates a token from a file', async () => {
    const path = file('policy.json', policy);
    expect((await run('audit-oidc-policy', '--policy', path)).code).toBe(0);
    expect((await run('audit-oidc-policy', '--policy', path, '--strict')).code).toBe(1);
    const token = (value: object): string => file('token', value);
    const good = await run('audit-oidc-policy', '--policy', path, '--token-file', token(claims));
    expect(good).toMatchObject({ code: 0, output: expect.stringContaining('ACCEPTED') });
    const bad = await run(
      'audit-oidc-policy',
      ...['--policy', path, '--token-file', token({ ...claims, aud: 'y' }), '--format', 'json'],
    );
    expect(bad.code).toBe(1);
    expect(JSON.parse(bad.output).token.accepted).toBe(false);
  });

  it('reads several YAML documents', async () => {
    const path = file(
      'policy.yaml',
      `issuer: ${policy.issuer}\nsubject: repo:o/a:pull_request\naudiences:\n- x\n---\nissuer: ${policy.issuer}\nsubject: repo:o/a:environment:p\naudiences: [x]\n`,
    );
    const { output: text } = await run('audit-oidc-policy', '--policy', path);
    expect(text).toContain('oidc/pull-request-subject at [0].federatedCredential');
  });

  it('never echoes a token, however it is misplaced', async () => {
    const path = file('policy.json', policy);
    const secret = 'eyJhbGciOiJSUzI1NiJ9.c2VjcmV0.c2ln';
    for (const args of [
      ['--policy', path, '--token', secret],
      ['--policy', path, `--token=${secret}`],
      ['--policy', path, `--tokn=${secret}`],
      ['--policy', path, secret],
      ['--policy', file('mistake', secret)],
    ]) {
      const error = await run('audit-oidc-policy', ...args).catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(Error);
      expect(String(error)).not.toContain('eyJ');
      expect(String(error)).not.toContain('c2Vj');
    }
  });
});

describe('audit-lookalikes', () => {
  const phishing = [
    'TRANSFER_SERVER_SEP0024 = "https://sep24.stellaar.org"',
    '[DOCUMENTATION]',
    'ORG_URL = "https://stellar.org"',
    '[[CURRENCIES]]',
    'code = "USDC"',
    'toml = "https://lobstr-co.com/usdc.toml"',
  ].join('\n');

  it('exits 1 on lookalikes and reports them as text or JSON', async () => {
    const toml = file('stellar.toml', phishing);
    const text = await run('audit-lookalikes', toml);
    expect(text.code).toBe(1);
    expect(text.output).toContain('Lookalike domain audit for stellar.toml');
    expect(text.output).toContain('- error TRANSFER_SERVER_SEP0024 [typosquat]: stellaar.org');
    expect(text.output).toContain('- error CURRENCIES[0].toml [combosquat]: lobstr-co.com spells');

    const json = await run('audit-lookalikes', '--format', 'json', toml);
    expect(JSON.parse(json.output)).toMatchObject({ ok: false, scanned: 3 });
  });

  it('adds the home domain and a brand catalog', async () => {
    const toml = file('stellar.toml', '[DOCUMENTATION]\nORG_URL = "https://acme-anchor.com"');
    expect((await run('audit-lookalikes', toml)).code).toBe(0);

    const brands = file('brands.json', { brands: [{ name: 'Acme', domain: 'acme-anchor.com' }] });
    const report = await run(
      'audit-lookalikes',
      toml,
      '--brands',
      brands,
      '--home-domain=acme-anchor.co',
      '--format=json',
    );
    expect(report.code).toBe(1);
    expect(JSON.parse(report.output).findings.map((f: any) => f.signals)).toEqual([
      ['typosquat'],
      ['org-url-mismatch'],
    ]);
  });

  it('fails warnings only under --strict', async () => {
    const toml = file('stellar.toml', 'TRANSFER_SERVER = "https://lobstr.com"');
    expect((await run('audit-lookalikes', toml)).code).toBe(0);
    expect((await run('audit-lookalikes', toml, '--strict')).code).toBe(1);
    const clean = file('clean.toml', 'TRANSFER_SERVER = "https://api.stellar.org"');
    expect((await run('audit-lookalikes', clean, '--strict')).output).toContain('PASS');
  });

  it('rejects bad usage', async () => {
    const toml = file('stellar.toml', phishing);
    await expect(run('audit-lookalikes')).rejects.toThrow(
      'Usage: stellar-toml-lint audit-lookalikes',
    );
    await expect(run('audit-lookalikes', toml, toml)).rejects.toThrow('Usage:');
    await expect(run('audit-lookalikes', toml, '--brands')).rejects.toThrow(
      '--brands expects a value',
    );
    await expect(run('audit-lookalikes', toml, '--bogus')).rejects.toThrow('Unknown option');
    const broken = file('broken.toml', 'KEY = = 1');
    await expect(run('audit-lookalikes', broken)).rejects.toThrow('is not valid TOML');
    await expect(run('audit-lookalikes', join(dir, 'missing.toml'))).rejects.toThrow('ENOENT');
    const badCatalog = file('bad.json', { brands: 'x' });
    await expect(run('audit-lookalikes', toml, '--brands', badCatalog)).rejects.toThrow(
      'catalog: expected',
    );
  });
});

describe('verify-plugin-provenance', () => {
  const sigstore = fixture('provenance/sigstore-3.0.0.json');
  const integrity =
    'sha512-PHMifhh3EN4loMcHCz6l3v/luzgT3za+9f8subGgeMNjbJjzH4Ij/YoX3Gvu+kaouJRIlVdTHHCREADYf+ZteA==';

  it('verifies a registry attestation response against an integrity string', async () => {
    const text = await run(
      'verify-plugin-provenance',
      '--bundle',
      sigstore,
      '--repo',
      'https://github.com/sigstore/*',
      '--integrity',
      integrity,
      '--package',
      'sigstore@3.0.0',
      '--ref=refs/heads/main',
    );
    expect(text.code).toBe(0);
    expect(text.output).toContain('npm provenance for sigstore-3.0.0.json');
    expect(text.output).toContain('  ok   checkpoint: signed tree head from rekor.sigstore.dev');
    expect(text.output.endsWith('VERIFIED\n')).toBe(true);

    const json = await run(
      'verify-plugin-provenance',
      '--bundle',
      sigstore,
      '--repo',
      'https://github.com/anchor-tools/*',
      '--integrity',
      integrity,
      '--format',
      'json',
    );
    expect(json.code).toBe(1);
    expect(JSON.parse(json.output)).toMatchObject({ ok: false, package: 'sigstore' });
  });

  it('hashes a tarball and takes a trusted root, scoped names and several repos', async () => {
    const pki = makePki();
    const provenance = makeProvenance(pki);
    const args = [
      '--bundle',
      file('bundle.json', provenance.bundle),
      '--trusted-root',
      file('trusted_root.json', pki.trustedRoot),
      '--repo',
      'https://github.com/someone/else',
      '--repo',
      'https://github.com/anchor-tools/rules',
      '--package',
      '@anchor-tools/rules@1.2.0',
    ];
    const tarball = file('rules.tgz', '');
    writeFileSync(tarball, provenance.tarball);
    expect((await run('verify-plugin-provenance', ...args, '--tarball', tarball)).code).toBe(0);
    writeFileSync(tarball, 'tampered');
    const tampered = await run('verify-plugin-provenance', ...args, '--tarball', tarball);
    expect(tampered.code).toBe(1);
    expect(tampered.output).toContain(
      '  FAIL digest: the tarball SHA-512 digest does not match the provenance subject',
    );
  });

  it('rejects bad usage', async () => {
    const command = 'verify-plugin-provenance';
    const repo = ['--repo', 'https://github.com/sigstore/*'];
    await expect(run(command, ...repo, '--integrity', integrity)).rejects.toThrow(
      'verify-plugin-provenance requires --bundle.',
    );
    await expect(run(command, '--bundle', sigstore, '--integrity', integrity)).rejects.toThrow(
      'verify-plugin-provenance requires --repo.',
    );
    await expect(run(command, '--bundle', sigstore, ...repo)).rejects.toThrow(
      'requires either --tarball or --integrity',
    );
    await expect(
      run(command, '--bundle', sigstore, ...repo, '--integrity', integrity, '--tarball', sigstore),
    ).rejects.toThrow('requires either --tarball or --integrity');
    await expect(
      run(command, '--bundle', sigstore, ...repo, '--integrity', 'sha1-abc='),
    ).rejects.toThrow('has no sha512 digest');
    for (const spec of ['sigstore', '@scope@1.0.0', 'a@b@c']) {
      await expect(
        run(command, '--bundle', sigstore, ...repo, '--integrity', integrity, '--package', spec),
      ).rejects.toThrow('--package must be <name>@<version>');
    }
    await expect(
      run(command, '--bundle', sigstore, '--repo', 'github.com/x', '--integrity', integrity),
    ).rejects.toThrow('must be an https URL');
    const notJson = file('bundle.json', '{');
    await expect(
      run(command, '--bundle', notJson, ...repo, '--integrity', integrity),
    ).rejects.toThrow('is not valid JSON');
  });
});

// Exercises the built artifact, so it depends on `npm run build`.
describe('stellar-toml-lint wiring', () => {
  const cli = (...args: string[]): string =>
    execFileSync('node', [CLI, ...args], { cwd: dir, encoding: 'utf8', stdio: 'pipe' });

  it('lists the commands and prints their usage', () => {
    for (const text of [cli('--help'), cli('audit-licenses', '--help')]) {
      for (const command of [
        'audit-licenses',
        'bundle create',
        'audit-git-sigs',
        'audit-oidc',
        'audit-lookalikes',
        'verify-plugin-provenance',
      ]) {
        expect(text).toContain(command);
      }
    }
  });

  it('accepts --bundle-offline as an alias', () => {
    cli('--bundle-offline', 'b.gz', '--toml', fixture('valid.toml'));
    expect(cli('bundle', 'verify', '--in', 'b.gz')).toContain('VERIFIED');
  });

  it('exits 2 on bad usage', () => {
    let status: unknown;
    try {
      cli('audit-licenses');
    } catch (error) {
      ({ status } = error as { status: number });
    }
    expect(status).toBe(2);
  });
});
