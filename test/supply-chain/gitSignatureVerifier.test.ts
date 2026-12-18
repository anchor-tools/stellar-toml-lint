import { execFileSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createGitRunner,
  GitSignatureVerifier,
  parseAllowedSigners,
  renderGitSignatureReport,
  type GitResult,
  type GitRunner,
} from '../../src/supply-chain/gitSignatureVerifier.js';

const verifier = new GitSignatureVerifier();
const FPR = 'A'.repeat(40);
const PRIMARY = 'B'.repeat(40);
const ED25519 = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBx1l0Vh1cWqTqN8r0p2c7y3y7Qm7Yy5o0v5l1m2n3o4';

const ok = (stdout = '', stderr = ''): GitResult => ({ status: 0, stdout, stderr });
const fail = (stderr: string): GitResult => ({ status: 128, stdout: '', stderr });

/** Answers by subcommand and records every call. */
function fakeGit(answers: Record<string, GitResult>): { git: GitRunner; calls: string[][] } {
  const calls: string[][] = [];
  const git: GitRunner = (args) => {
    calls.push(args);
    const command = args.find((arg, i) => !arg.startsWith('-') && args[i - 1] !== '-c') as string;
    const key = command === 'cat-file' ? `${command} ${args[args.indexOf(command) + 1]}` : command;
    return answers[key] ?? ok('false\n');
  };
  return { git, calls };
}

const commit = (status: string, fingerprint = '', primary = '', subject = 'msg'): string =>
  ['c'.repeat(40), 'Ann <a@x>', status, 'Ann', fingerprint, primary, subject, ''].join('\0');

describe('parseAllowedSigners', () => {
  it('reads GPG and SSH fingerprints and allowed_signers lines', () => {
    const spaced = `${'abcd '.repeat(5)} ${'abcd '.repeat(5)}`.trim();
    const { fingerprints, sshLines } = parseAllowedSigners(
      [
        '# maintainers',
        '',
        `${spaced}  # Ann`,
        `0x${'1'.repeat(64)}`,
        `SHA256:${'x'.repeat(43)}`,
        `ann@x namespaces="git",valid-before="2030 01" ${ED25519} laptop`,
      ].join('\r\n'),
    );
    expect([...fingerprints].slice(0, 3)).toEqual([
      'ABCD'.repeat(10),
      '1'.repeat(64),
      `SHA256:${'x'.repeat(43)}`,
    ]);
    expect(fingerprints.size).toBe(4);
    expect(sshLines).toHaveLength(1);
  });

  it('rejects ambiguous or unusable entries', () => {
    expect(() =>
      parseAllowedSigners(
        [
          'DEADBEEF',
          'hello',
          ED25519,
          `* cert-authority ${ED25519}`,
          'ann ssh-ed25519 AAAA',
          'ann ssh-ed25519',
          '"unterminated',
          '"',
        ].join('\n'),
      ),
    ).toThrow(
      /line 1: GPG key ids can be forged[^]*line 2: expected[^]*line 3: expected[^]*line 4: cert-authority[^]*line 5: the SSH[^]*line 6: the SSH[^]*line 7: expected[^]*line 8: expected/,
    );
    expect(() => parseAllowedSigners('# nobody\n')).toThrow('lists no keys');
  });
});

describe('GitSignatureVerifier with mocked git output', () => {
  const allowedSigners = parseAllowedSigners(PRIMARY);
  const audit = (stdout: string) =>
    verifier.verify({
      cwd: '.',
      range: 'main..HEAD',
      allowedSigners,
      git: fakeGit({ log: ok(stdout) }).git,
    });

  it.each([
    ['G', PRIMARY, PRIMARY, 'verified'],
    ['G', FPR, PRIMARY, 'verified'],
    ['G', FPR, FPR, 'unauthorized'],
    ['G', '', '', 'unauthorized'],
    ['N', '', '', 'unsigned'],
    ['B', PRIMARY, PRIMARY, 'bad'],
    ['U', PRIMARY, PRIMARY, 'untrusted'],
    ['X', PRIMARY, PRIMARY, 'expired-signature'],
    ['Y', PRIMARY, PRIMARY, 'expired-key'],
    ['R', PRIMARY, PRIMARY, 'revoked-key'],
    ['E', '', '', 'unverifiable'],
    ['?', PRIMARY, PRIMARY, 'unverifiable'],
  ])('status %s from %s (primary %s) is %s', (status, fingerprint, primary, verdict) => {
    const report = audit(commit(status, fingerprint, primary));
    expect(report.records).toMatchObject([{ type: 'commit', verdict }]);
    expect(report.ok).toBe(verdict === 'verified');
  });

  it('renders a table and the reason for each failure, without control characters', () => {
    const text = renderGitSignatureReport(
      audit(commit('G', PRIMARY, PRIMARY) + commit('N', '', '', 'evil\u001b[2K')),
    );
    expect(text).toContain('REVISION');
    expect(text).toContain('1 of 2 verified');
    expect(text).toContain('No signature');
    expect(text).not.toContain('\u001b');
  });

  it('passes a range that touches no audited file', () => {
    const report = audit('');
    expect(report.ok).toBe(true);
    expect(renderGitSignatureReport(report)).toContain('No commit in main..HEAD touches');
  });

  it('passes revisions and paths as separate arguments after --end-of-options', () => {
    const { git, calls } = fakeGit({ log: ok() });
    verifier.verify({ cwd: '.', range: 'a..b', paths: ['ops/'], allowedSigners, git });
    const log = calls.find((args) => args.includes('log')) as string[];
    expect(log.slice(log.indexOf('--end-of-options'), log.indexOf('--') + 1)).toEqual([
      '--end-of-options',
      'a..b',
      '--',
    ]);
    expect(log.at(-1)).toBe('ops/');
    expect(log.join(' ')).not.toContain('gpg.ssh.allowedSignersFile');
  });

  it('warns about a shallow clone', () => {
    const { git } = fakeGit({ 'rev-parse': ok('true\n'), log: ok() });
    const report = verifier.verify({ cwd: '.', range: 'HEAD', allowedSigners, git });
    expect(renderGitSignatureReport(report)).toContain('warning: This is a shallow clone');
  });

  it('rejects bad input and surfaces git failures', () => {
    const run = (range: string | undefined, answers = {}, tags: string[] = []) =>
      verifier.verify({ cwd: '.', range, tags, allowedSigners, git: fakeGit(answers).git });
    expect(() => run(undefined)).toThrow('Nothing to verify');
    expect(() => run('--output=/etc/x')).toThrow('Invalid revision range');
    expect(() => run('')).toThrow('Invalid revision range');
    expect(() => run(undefined, {}, ['a b'])).toThrow('Invalid tag');
    expect(() => run('HEAD', { 'rev-parse': fail('not a git repository') })).toThrow('not a git');
    expect(() => run('nope', { log: fail('bad revision') })).toThrow('bad revision');
    expect(() => run(undefined, { 'cat-file -t': fail('x') }, ['v1'])).toThrow('does not exist');
  });

  const gpg = (...lines: string[]): string => lines.map((line) => `[GNUPG:] ${line}`).join('\n');
  const valid = `VALIDSIG ${FPR} 2026-01-01 0 0 4 0 1 10 00 ${PRIMARY}`;
  it.each([
    ['trusted', gpg('GOODSIG 1 Ann <a@x>', valid, 'TRUST_ULTIMATE 0 pgp'), 'G', 'verified'],
    ['untrusted', gpg('GOODSIG 1 Ann', valid, 'TRUST_UNDEFINED'), 'U', 'untrusted'],
    ['bad', gpg('BADSIG 1 Ann'), 'B', 'bad'],
    ['expired signature', gpg('EXPSIG 1 Ann', valid), 'X', 'expired-signature'],
    ['expired key', gpg('EXPKEYSIG 1 Ann', valid), 'Y', 'expired-key'],
    ['revoked key', gpg('REVKEYSIG 1 Ann', valid), 'R', 'revoked-key'],
    ['unknown key', gpg('ERRSIG 1'), 'E', 'unverifiable'],
    ['double signature', gpg('GOODSIG 1 Ann', 'GOODSIG 2 Bob', valid), 'E', 'unverifiable'],
    ['unsigned', 'error: no signature found', 'N', 'unsigned'],
    ['bad ssh', 'Could not verify signature.', 'B', 'bad'],
    ['unconfigured', 'error: cannot run gpg', 'E', 'unverifiable'],
    ['foreign ssh', `Good "git" signature with ED25519 key SHA256:abc`, 'U', 'untrusted'],
    ['other ssh', `Good "git" signature for bob with ED25519 key SHA256:abc`, 'G', 'unauthorized'],
  ])('reads a tag signature: %s', (_name, stderr, status, verdict) => {
    const { git } = fakeGit({
      'cat-file -t': ok('tag\n'),
      'cat-file tag': ok('object abc\ntype commit\ntag v1\ntagger x\n\ntag v9\n'),
      'verify-tag': { status: 1, stdout: '', stderr },
    });
    const report = verifier.verify({ cwd: '.', tags: ['v1'], allowedSigners, git });
    expect(report.records).toMatchObject([{ type: 'tag', id: 'v1', status, verdict }]);
    expect(renderGitSignatureReport(report)).toContain('tag v1');
  });

  it('rejects a lightweight tag, and a signed tag published under another name', () => {
    const light = fakeGit({ 'cat-file -t': ok('commit\n') });
    expect(
      verifier.verify({ cwd: '.', tags: ['v1'], allowedSigners, git: light.git }).records,
    ).toMatchObject([{ verdict: 'unsigned', reason: expect.stringContaining('Lightweight') }]);

    for (const [header, shown] of [
      ['tag v0\n\n', '"v0"'],
      ['\n\n', '""'],
    ] as const) {
      const { git } = fakeGit({
        'cat-file -t': ok('tag\n'),
        'cat-file tag': ok(header),
        'verify-tag': ok('', gpg('GOODSIG 1 Ann', valid, 'TRUST_FULLY')),
      });
      expect(
        verifier.verify({ cwd: '.', tags: ['v1'], allowedSigners, git }).records,
      ).toMatchObject([{ verdict: 'tag-mismatch', reason: expect.stringContaining(shown) }]);
    }
  });
});

describe('createGitRunner', () => {
  it('returns a failed exit, but throws when git cannot run at all', () => {
    expect(createGitRunner(tmpdir())(['no-such-command'])).toMatchObject({ status: 1 });
    expect(() => createGitRunner(join(tmpdir(), 'no-such-dir'))(['version'])).toThrow();
  });
});

const has = (command: string, args: string[]): boolean => {
  try {
    execFileSync(command, args, { stdio: 'ignore' });
    return true;
  } catch (error) {
    return typeof (error as { status?: number | null }).status === 'number';
  }
};

// Windows runners ship an OpenSSH whose key-file permission checks reject temp keys.
describe.skipIf(process.platform === 'win32' || !has('ssh-keygen', ['-?']))(
  'GitSignatureVerifier on a real repository (SSH)',
  () => {
    let dir: string;
    let repo: string;
    const env = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' };
    const git = (...args: string[]): string =>
      execFileSync('git', args, { cwd: repo, encoding: 'utf8', env, stdio: 'pipe' });
    const change = (content: string, key?: string, name = 'Ann', file = 'stellar.toml'): string => {
      writeFileSync(join(repo, file), content);
      git('add', '.');
      const sign = key === undefined ? ['--no-gpg-sign'] : [`-S${join(dir, key)}`];
      git('-c', `user.name=${name}`, 'commit', '-q', ...sign, '-m', content);
      return git('rev-parse', 'HEAD').trim();
    };
    const keys = (...names: string[]) =>
      parseAllowedSigners(
        names.map((n) => `${n}@x ${readFileSync(join(dir, `${n}.pub`), 'utf8')}`).join('\n'),
      );
    const verdicts = (range: string, ...names: string[]) =>
      verifier
        .verify({ cwd: repo, range, allowedSigners: keys(...names) })
        .records.map((record) => record.verdict);

    beforeAll(() => {
      dir = mkdtempSync(join(tmpdir(), 'git-sigs-'));
      repo = join(dir, 'repo');
      for (const name of ['ann', 'mallory']) {
        execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', join(dir, name)]);
        // A default ACL on the temp directory can leave the key group-readable.
        chmodSync(join(dir, name), 0o600);
      }
      execFileSync('git', ['init', '-q', '-b', 'main', repo], { env });
      git('config', 'user.email', 'ann@x');
      git('config', 'user.name', 'Ann');
      git('config', 'gpg.format', 'ssh');
      change('base', 'ann');
      git('tag', 'base');
    });
    afterAll(() => rmSync(dir, { recursive: true, force: true }));

    it('verifies authorized commits and ignores unrelated unsigned ones', () => {
      change('signed', 'ann');
      change('docs', undefined, 'Ann', 'README.md');
      expect(verdicts('base..HEAD', 'ann')).toEqual(['verified']);
      expect(verdicts('HEAD', 'ann')).toEqual(['verified', 'verified']);
    });

    it('rejects unsigned and unauthorized commits', () => {
      git('tag', 'before');
      change('mallory', 'mallory');
      change('unsigned');
      expect(verdicts('before..HEAD', 'ann')).toEqual(['unsigned', 'untrusted']);
    });

    it('finds an unsigned commit on a side branch whose change the merge dropped', () => {
      git('tag', 'fork');
      git('switch', '-q', '-c', 'side');
      const hidden = change('side change');
      git('switch', '-q', 'main');
      change('main change', 'ann');
      git('merge', '-q', '--no-gpg-sign', '-s', 'ours', '-m', 'merge', 'side');
      const report = verifier.verify({
        cwd: repo,
        range: 'fork..HEAD',
        allowedSigners: keys('ann'),
      });
      expect(report.records.find((record) => record.id === hidden)?.verdict).toBe('unsigned');
    });

    it('is not fooled by separators in an author name or subject', () => {
      git('tag', 'spoof');
      change('x\u001fG\u001ey', undefined, `A\u001fG\u001f${FPR}`);
      expect(verdicts('spoof..HEAD', 'ann')).toEqual(['unsigned']);
    });

    it('verifies signed tags and catches a tag moved to another name', () => {
      git('tag', '-s', '-u', join(dir, 'ann'), '-m', 'release', 'v1.0.0');
      git('tag', '-a', '--no-sign', '-m', 'release', 'v1.1.0');
      git('update-ref', 'refs/tags/v2.0.0', git('rev-parse', 'refs/tags/v1.0.0').trim());
      const report = verifier.verify({
        cwd: repo,
        tags: ['v1.0.0', 'v1.1.0', 'v2.0.0', 'base'],
        allowedSigners: keys('ann'),
      });
      expect(report.records.map((record) => record.verdict)).toEqual([
        'verified',
        'unsigned',
        'tag-mismatch',
        'unsigned',
      ]);
      expect(
        verifier.verify({ cwd: repo, tags: ['v1.0.0'], allowedSigners: keys('mallory') }).records,
      ).toMatchObject([{ verdict: 'untrusted' }]);
    });
  },
);

describe.skipIf(process.platform !== 'linux' || !has('gpg', ['--version']))(
  'GitSignatureVerifier on a real repository (GPG)',
  () => {
    let dir: string;
    const saved = process.env.GNUPGHOME;
    beforeAll(() => {
      dir = mkdtempSync(join(tmpdir(), 'gpg-'));
      process.env.GNUPGHOME = dir;
    });
    afterAll(() => {
      execFileSync('gpgconf', ['--kill', 'gpg-agent'], { stdio: 'ignore' });
      if (saved === undefined) delete process.env.GNUPGHOME;
      else process.env.GNUPGHOME = saved;
      rmSync(dir, { recursive: true, force: true });
    });

    it('verifies by full fingerprint and rejects a key that is not listed', () => {
      const run = (command: string, ...args: string[]): string =>
        execFileSync(command, args, { cwd: dir, encoding: 'utf8', stdio: 'pipe' });
      const batch = ['--batch', '--passphrase', '', '--quick-gen-key'];
      run('gpg', ...batch, 'Ann <ann@x>', 'ed25519', 'sign', 'never');
      const fingerprint = /^fpr:+([0-9A-F]+):/m.exec(
        run('gpg', '--list-keys', '--with-colons'),
      )?.[1] as string;

      run('git', 'init', '-q', '-b', 'main', 'repo');
      const repo = join(dir, 'repo');
      // Codespaces and some desktops configure a wrapper that only signs for them.
      run('git', '-C', repo, 'config', 'gpg.program', 'gpg');
      writeFileSync(join(repo, 'stellar.toml'), 'VERSION="2.0.0"');
      run('git', '-C', repo, 'add', '.');
      const identity = [
        '-c',
        'user.name=Ann',
        '-c',
        'user.email=ann@x',
        '-c',
        'gpg.format=openpgp',
      ];
      run('git', '-C', repo, ...identity, 'commit', '-q', `-S${fingerprint}`, '-m', 'init');
      run('git', '-C', repo, ...identity, 'tag', '-s', '-u', fingerprint, '-m', 'r', 'v1');

      const audit = (keys: string) =>
        verifier
          .verify({
            cwd: repo,
            range: 'HEAD',
            tags: ['v1'],
            allowedSigners: parseAllowedSigners(keys),
          })
          .records.map((record) => record.verdict);
      expect(audit(fingerprint)).toEqual(['verified', 'verified']);
      expect(audit(FPR)).toEqual(['unauthorized', 'unauthorized']);
    });
  },
);
