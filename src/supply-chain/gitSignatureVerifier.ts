/**
 * Git commit and tag signature policy verifier.
 *
 * Anchors that deploy `stellar.toml` from Git trust whoever can push. This
 * verifier requires every commit that touches the file, or the policy files
 * that guard it, to carry a valid GPG or SSH signature from a maintainer on an
 * explicit allowlist.
 *
 * Git does the cryptography. What is easy to get wrong is everything around it:
 * a "good" signature only proves that *some* key signed, history simplification
 * can hide the commit that matters, and a genuinely signed old tag can be
 * republished under a new name. Those are the cases handled here.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { printable } from './printable.js';

export interface GitResult {
  status: number;
  stdout: string;
  stderr: string;
}

/** Runs `git` with an argument array. Must not throw on a non-zero exit. */
export type GitRunner = (args: string[]) => GitResult;

/** Keys allowed to sign, parsed from an allowlist file. */
export interface AllowedSigners {
  /** Uppercase GPG fingerprints and `SHA256:...` SSH fingerprints. */
  fingerprints: Set<string>;
  /** The file's OpenSSH `allowed_signers` lines, passed to Git verbatim. */
  sshLines: string[];
}

export type SignatureVerdict =
  | 'verified'
  | 'unauthorized'
  | 'unsigned'
  | 'bad'
  | 'untrusted'
  | 'expired-signature'
  | 'expired-key'
  | 'revoked-key'
  | 'unverifiable'
  | 'tag-mismatch';

export interface SignatureRecord {
  type: 'commit' | 'tag';
  /** Commit hash, or the tag name. */
  id: string;
  /** Author of a commit; empty for a tag. */
  author: string;
  /** Subject of a commit; empty for a tag. */
  subject: string;
  /** Git's `%G?` status letter. */
  status: string;
  signer: string;
  fingerprint: string;
  verdict: SignatureVerdict;
  reason: string;
}

export interface GitSignatureReport {
  range?: string;
  records: SignatureRecord[];
  warnings: string[];
  /** `true` when every audited commit and tag is verified. */
  ok: boolean;
}

export interface GitSignatureOptions {
  cwd: string;
  allowedSigners: AllowedSigners;
  /** Revision range, as `git log` reads it. */
  range?: string;
  tags?: string[];
  /** Extra pathspecs to audit besides {@link DEFAULT_AUDITED_PATHS}. */
  paths?: string[];
  git?: GitRunner;
}

/** `stellar.toml` and the files that decide who may change it, anywhere in the tree. */
export const DEFAULT_AUDITED_PATHS: readonly string[] = [
  ':(top,glob)**/stellar.toml',
  ':(top,glob)**/.stellartomlrc.json',
  ':(top,glob)**/allowed_signers',
  ':(top,glob)**/CODEOWNERS',
];

const STATUS: Record<string, { verdict: SignatureVerdict; reason: string }> = {
  N: { verdict: 'unsigned', reason: 'No signature' },
  B: { verdict: 'bad', reason: 'The signature does not match the content' },
  U: {
    verdict: 'untrusted',
    reason: 'Valid signature, but the key is not trusted by this keyring or allowed_signers file',
  },
  X: { verdict: 'expired-signature', reason: 'The signature has expired' },
  Y: { verdict: 'expired-key', reason: 'Signed by a key that has expired' },
  R: { verdict: 'revoked-key', reason: 'Signed by a key that was revoked' },
  E: { verdict: 'unverifiable', reason: 'Cannot be checked; is the public key available?' },
};

const SSH_KEY_TYPE =
  /^(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$/;

/**
 * Parses an allowlist that may mix full GPG fingerprints, `SHA256:` SSH
 * fingerprints, and OpenSSH `allowed_signers` lines. Throws one error that
 * lists every bad line.
 */
export function parseAllowedSigners(source: string): AllowedSigners {
  const fingerprints = new Set<string>();
  const sshLines: string[] = [];
  const errors: string[] = [];

  source.split(/\r?\n/).forEach((raw, index) => {
    const line = raw.trim();
    if (line === '' || line.startsWith('#')) return;
    const fail = (message: string): void => void errors.push(`line ${index + 1}: ${message}`);

    // GPG prints fingerprints in groups of four, and a trailing comment is handy.
    const comment = line.search(/\s#/);
    const bare = comment < 0 ? line : line.slice(0, comment).trim();
    const compact = bare.replace(/\s+/g, '').replace(/^0x/i, '');
    if (/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(compact)) {
      fingerprints.add(compact.toUpperCase());
      return;
    }
    if (/^[0-9a-f]+$/i.test(compact)) {
      fail('GPG key ids can be forged; use the full 40 or 64 digit fingerprint');
      return;
    }
    if (/^SHA256:[A-Za-z0-9+/]{43}$/.test(bare)) {
      fingerprints.add(bare);
      return;
    }

    // principals [options] keytype base64 [comment]; quotes may contain spaces.
    const fields = line.match(/(?:[^\s"]|"[^"]*")+/g) ?? [];
    const type = fields.findIndex((field, position) => position > 0 && SSH_KEY_TYPE.test(field));
    if (type < 0) {
      fail('expected a GPG fingerprint or an OpenSSH allowed_signers entry');
      return;
    }
    if (fields.slice(1, type).some((option) => /(?:^|,)cert-authority(?:,|$)/i.test(option))) {
      // A CA entry admits keys that are not in this file, so it is no allowlist.
      fail('cert-authority entries are not supported; list each signing key');
      return;
    }
    const blob = Buffer.from(fields[type + 1] ?? '', 'base64');
    const name = Buffer.from(fields[type] as string);
    if (!blob.subarray(4, 4 + name.length).equals(name)) {
      fail('the SSH public key is malformed');
      return;
    }
    const digest = createHash('sha256').update(blob).digest('base64').slice(0, 43);
    fingerprints.add(`SHA256:${digest}`);
    sshLines.push(line);
  });

  if (errors.length > 0) throw new Error(`Invalid allowed keys:\n  - ${errors.join('\n  - ')}`);
  if (fingerprints.size === 0) throw new Error('The allowed keys file lists no keys');
  return { fingerprints, sshLines };
}

/** Default runner: no shell, untranslated output, and no repository `replace` refs. */
export function createGitRunner(cwd: string): GitRunner {
  return (args) => {
    // `execFileSync` discards stderr when a command succeeds, and that is where
    // `verify-tag` writes its verdict, so stderr goes to a file instead.
    const directory = mkdtempSync(join(tmpdir(), 'stellar-git-'));
    const errorFile = join(directory, 'stderr');
    const descriptor = openSync(errorFile, 'w');
    const finish = (status: number, stdout: string): GitResult => ({
      status,
      stdout,
      stderr: readFileSync(errorFile, 'utf8'),
    });
    try {
      const stdout = execFileSync('git', ['--no-replace-objects', ...args], {
        cwd,
        encoding: 'utf8',
        env: { ...process.env, LC_ALL: 'C' },
        maxBuffer: 256 * 1024 * 1024,
        stdio: ['ignore', 'pipe', descriptor],
      });
      return finish(0, stdout);
    } catch (error) {
      const { status, stdout } = error as { status?: number | null; stdout?: string };
      // No exit status means git never ran, or was killed: not a verdict.
      if (typeof status !== 'number') throw error;
      return finish(status, String(stdout));
    } finally {
      closeSync(descriptor);
      rmSync(directory, { recursive: true, force: true });
    }
  };
}

/** Rejects a revision that Git could read as an option, or that cannot be one. */
function assertRevision(value: string, what: string): void {
  if (value === '' || value.startsWith('-') || /[\s\p{Cc}]/u.test(value)) {
    throw new Error(`Invalid ${what} "${printable(value)}"`);
  }
}

/**
 * NUL is the one byte a commit cannot contain, so it is the only safe
 * separator: with any other, an author name could forge the fields after it.
 */
const LOG_FIELDS = ['%H', '%an <%ae>', '%G?', '%GS', '%GF', '%GP', '%s'];

export class GitSignatureVerifier {
  verify(options: GitSignatureOptions): GitSignatureReport {
    const { range, tags = [], allowedSigners } = options;
    if (range === undefined && tags.length === 0) {
      throw new Error('Nothing to verify: give a commit range or a tag');
    }
    if (range !== undefined) assertRevision(range, 'revision range');
    for (const tag of tags) assertRevision(tag, 'tag');

    const git = options.git ?? createGitRunner(options.cwd);
    const directory = mkdtempSync(join(tmpdir(), 'stellar-git-sigs-'));
    try {
      const config = ['-c', 'log.showSignature=false', '-c', 'log.follow=false'];
      // Without SSH keys in the allowlist, Git keeps the repository's own setting.
      if (allowedSigners.sshLines.length > 0) {
        const file = join(directory, 'allowed_signers');
        writeFileSync(file, `${allowedSigners.sshLines.join('\n')}\n`, { mode: 0o600 });
        config.push('-c', `gpg.ssh.allowedSignersFile=${file}`);
      }
      const run: GitRunner = (args) => git([...config, ...args]);

      const warnings: string[] = [];
      const shallow = run(['rev-parse', '--is-shallow-repository']);
      if (shallow.status !== 0) throw new Error(`git failed: ${printable(shallow.stderr.trim())}`);
      if (shallow.stdout.trim() === 'true') {
        warnings.push(
          'This is a shallow clone, so older commits are missing from the audit. ' +
            'Fetch the full history (fetch-depth: 0).',
        );
      }

      const records = [
        ...(range === undefined ? [] : this.commits(run, range, options)),
        ...tags.map((tag) => this.tag(run, tag, allowedSigners)),
      ];
      return {
        ...(range === undefined ? {} : { range }),
        records,
        warnings,
        ok: records.every((record) => record.verdict === 'verified'),
      };
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  }

  private commits(
    run: GitRunner,
    range: string,
    { paths = [], allowedSigners }: GitSignatureOptions,
  ): SignatureRecord[] {
    const result = run([
      'log',
      '-z',
      // By default Git drops side branches whose change a merge discarded or
      // duplicated. Those commits are still in the range and must be signed.
      '--full-history',
      '--no-color',
      `--format=tformat:${LOG_FIELDS.join('%x00')}`,
      '--end-of-options',
      range,
      '--',
      ...DEFAULT_AUDITED_PATHS,
      ...paths,
    ]);
    if (result.status !== 0) throw new Error(`git log failed: ${printable(result.stderr.trim())}`);

    const fields = result.stdout.split('\0');
    const records: SignatureRecord[] = [];
    for (let at = 0; at + LOG_FIELDS.length <= fields.length; at += LOG_FIELDS.length) {
      const [id, author, status, signer, fingerprint, primary, subject] = fields.slice(
        at,
        at + LOG_FIELDS.length,
      ) as [string, string, string, string, string, string, string];
      records.push({
        type: 'commit',
        id,
        author,
        subject,
        status,
        signer,
        fingerprint,
        ...judge(status, [fingerprint, primary], allowedSigners),
      });
    }
    return records;
  }

  private tag(run: GitRunner, tag: string, allowedSigners: AllowedSigners): SignatureRecord {
    const ref = `refs/tags/${tag}`;
    const base = { type: 'tag' as const, id: tag, author: '', subject: '' };
    const unsigned = { ...base, status: 'N', signer: '', fingerprint: '' };

    const type = run(['cat-file', '-t', ref]);
    if (type.status !== 0) throw new Error(`Tag "${printable(tag)}" does not exist`);
    if (type.stdout.trim() !== 'tag') {
      return {
        ...unsigned,
        verdict: 'unsigned',
        reason: 'Lightweight tag, which cannot carry a signature',
      };
    }

    // The name is part of what was signed. If it differs from the ref, a valid
    // tag for another release has been published under this name.
    const [header] = run(['cat-file', 'tag', ref]).stdout.split('\n\n', 1) as [string];
    const named = /^tag (.*)$/m.exec(header)?.[1];
    const signature = parseVerifyTag(run(['verify-tag', '--raw', ref]).stderr);
    const judged = judge(signature.status, signature.fingerprints, allowedSigners);
    return {
      ...base,
      status: signature.status,
      signer: signature.signer,
      fingerprint: signature.fingerprints[0] ?? '',
      ...(judged.verdict === 'verified' && named !== tag
        ? {
            verdict: 'tag-mismatch' as const,
            reason: `The signed tag object is named "${named ?? ''}", not "${tag}"`,
          }
        : judged),
    };
  }
}

function judge(
  status: string,
  fingerprints: string[],
  allowed: AllowedSigners,
): Pick<SignatureRecord, 'verdict' | 'reason'> {
  if (status !== 'G') {
    return (
      STATUS[status] ?? { verdict: 'unverifiable', reason: `Unknown signature status "${status}"` }
    );
  }
  // GPG signs with a subkey; maintainers usually publish the primary key.
  return fingerprints.some((fingerprint) => allowed.fingerprints.has(fingerprint))
    ? { verdict: 'verified', reason: 'Signed by an authorized maintainer' }
    : {
        verdict: 'unauthorized',
        reason: 'Valid signature from a key that is not on the allowlist',
      };
}

interface TagSignature {
  status: string;
  signer: string;
  fingerprints: string[];
}

const GPG_RESULTS: Record<string, string> = {
  GOODSIG: 'G',
  BADSIG: 'B',
  EXPSIG: 'X',
  EXPKEYSIG: 'Y',
  REVKEYSIG: 'R',
  ERRSIG: 'E',
};

/**
 * Reads `git verify-tag --raw` output into the letters `%G?` uses for commits;
 * Git has no format placeholder for tag signatures.
 */
function parseVerifyTag(output: string): TagSignature {
  const ssh = /^Good "git" signature (?:for (.+) )?with \S+ key (SHA256:\S+)\s*$/m.exec(output);
  if (ssh !== null) {
    // Without a principal, the signature is intact but the key is unknown.
    const [, signer = '', fingerprint] = ssh as unknown as [string, string | undefined, string];
    return { status: signer === '' ? 'U' : 'G', signer, fingerprints: [fingerprint] };
  }

  const lines = [...output.matchAll(/^\[GNUPG:\] (\S+) ?(.*)$/gm)].map((match) => ({
    keyword: match[1] as string,
    rest: match[2] as string,
  }));
  const results = lines.filter((line) => Object.hasOwn(GPG_RESULTS, line.keyword));
  const [first] = results;
  if (first === undefined) {
    const status = /no signature found/i.test(output)
      ? 'N'
      : /^Could not verify/m.test(output)
        ? 'B'
        : 'E';
    return { status, signer: '', fingerprints: [] };
  }
  // Several signatures make it ambiguous which one the fingerprint belongs to.
  if (results.length > 1) return { status: 'E', signer: '', fingerprints: [] };

  const valid =
    lines
      .find((line) => line.keyword === 'VALIDSIG')
      ?.rest.trim()
      .split(/\s+/) ?? [];
  const trusted = lines.some((line) => /^TRUST_(?:FULLY|ULTIMATE)$/.test(line.keyword));
  const status = GPG_RESULTS[first.keyword] as string;
  return {
    status: status === 'G' && !trusted ? 'U' : status,
    signer: first.rest.replace(/^\S+\s*/, ''),
    // First the key that signed, last its primary key.
    fingerprints: valid.length === 0 ? [] : [valid[0] as string, valid.at(-1) as string],
  };
}

/** Renders the per-commit table. */
export function renderGitSignatureReport(report: GitSignatureReport): string {
  const failed = report.records.filter((record) => record.verdict !== 'verified');
  const lines = [`Git signatures: ${report.ok ? 'PASS' : 'FAIL'}`];
  for (const warning of report.warnings) lines.push(`warning: ${warning}`);

  if (report.records.length === 0) {
    lines.push(`No commit in ${report.range} touches stellar.toml or a security policy file`);
  } else {
    const rows = [
      ['REVISION', 'STATUS', 'RESULT', 'AUTHOR', 'SIGNER', 'KEY'],
      ...report.records.map((record) => [
        record.type === 'commit' ? record.id.slice(0, 12) : `tag ${record.id}`,
        record.status,
        record.verdict,
        record.author || '-',
        record.signer || '-',
        record.fingerprint || '-',
      ]),
    ].map((row) => row.map(printable));
    const widths = [0, 1, 2, 3, 4].map((column) =>
      Math.max(...rows.map((row) => (row[column] as string).length)),
    );
    for (const row of rows) {
      lines.push(
        row
          .map((cell, column) => cell.padEnd(widths[column] ?? 0))
          .join('  ')
          .trimEnd(),
      );
    }
    lines.push(`${report.records.length - failed.length} of ${report.records.length} verified`);
    for (const record of failed) {
      const subject = record.subject === '' ? '' : ` "${record.subject}"`;
      lines.push(printable(`- ${record.id.slice(0, 64)}${subject}: ${record.reason}`));
    }
  }
  return `${lines.join('\n')}\n`;
}
