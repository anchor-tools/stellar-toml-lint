/** Command-line front ends for the supply-chain audits. */
import { createHash } from 'node:crypto';
import {
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { basename, dirname, join, relative, resolve, sep } from 'node:path';
import process from 'node:process';
import { parse as parseToml } from 'smol-toml';
import { formatText } from '../reporters.js';
import {
  createGitRunner,
  GitSignatureVerifier,
  parseAllowedSigners,
  renderGitSignatureReport,
} from './gitSignatureVerifier.js';
import { IconPerceptualHashDetector, type IconCloneReport } from './iconHashDetector.js';
import { LookalikeDomainDetector, renderLookalikeReport } from './lookalikeDetector.js';
import {
  LICENSE_POLICIES,
  LicenseComplianceScanner,
  parseLicensePolicy,
  renderLicenseReport,
} from './licenseScanner.js';
import {
  OfflineAuditBundler,
  renderBundleVerification,
  type BundleInput,
} from './offlineBundler.js';
import {
  decodeTokenClaims,
  OidcWorkloadValidator,
  parsePolicySource,
  renderOidcReport,
} from './oidcWorkloadValidator.js';
import {
  NpmProvenanceVerifier,
  renderNpmProvenanceReport,
  sha512FromIntegrity,
} from './npmProvenanceVerifier.js';
import { printable } from './printable.js';
import {
  ReleaseSignatureVerifier,
  type ReleaseVerificationReport,
} from './releaseSignatureVerifier.js';

export const SUPPLY_CHAIN_COMMANDS: ReadonlySet<string> = new Set([
  'audit-licenses',
  'bundle',
  'audit-git-sigs',
  'audit-oidc-policy',
  'audit-icon-clones',
  'verify-release',
  'audit-lookalikes',
  'verify-plugin-provenance',
]);

export const SUPPLY_CHAIN_USAGE = `SUPPLY-CHAIN COMMANDS
  stellar-toml-lint audit-licenses --policy <permissive|apache2-compatible|file.json>
                          [--root <dir>] [--omit-dev] [--strict] [--format text|json]
                          Check the SPDX license of every installed npm package
  stellar-toml-lint bundle create --out <bundle.stlbundle.json.gz>
                          [--toml <file>] [--config <file>] [--tier1-catalog <file>]
                          [--fixtures <dir>] [--har <file>] [--include <file>]
                          Pack an air-gapped audit bundle (alias: --bundle-offline <out>)
  stellar-toml-lint bundle verify --in <bundle.stlbundle.json.gz>
                          [--expect-digest <sha256>] [--max-age-days <n>]
                          [--extract <dir>] [--strict] [--format text|json]
                          Check every digest, then lint with the network blocked
  stellar-toml-lint audit-git-sigs --range <rev-range> --allowed-keys <file>
                          [--tag <tag>] [--path <pathspec>] [--repo <dir>]
                          [--format text|json]
                          Require authorized signatures on commits to stellar.toml
  stellar-toml-lint audit-oidc-policy --policy <trust-policy.json>
                          [--token <jwt> | --token-file <file>] [--strict]
                          [--format text|json]
                          Audit an AWS, GCP, or Azure OIDC trust policy
  stellar-toml-lint audit-icon-clones --image <file.png> --issuer <G...>
                          [--catalog <hashes.json>] [--format text|json]
                          Flag near-identical clones of official asset icons
  stellar-toml-lint verify-release --sums <SHA256SUMS.txt>
                          --sig <SHA256SUMS.txt.minisig> --pubkey <RW...>
                          --file <binary> [--format text|json]
                          Verify a minisign-signed manifest and binary digest
  stellar-toml-lint audit-lookalikes <stellar.toml> [--brands <catalog.json>]
                          [--home-domain <domain>] [--strict] [--format text|json]
                          Flag typosquatted, lookalike, and combosquatted domains
  stellar-toml-lint verify-plugin-provenance --bundle <attestations.json>
                          --repo <url> [--repo <url>...] (--tarball <file.tgz> |
                          --integrity <sha512-...>) [--package <name@version>]
                          [--ref <git-ref>] [--trusted-root <trusted_root.json>]
                          [--format text|json]
                          Verify an npm package's Sigstore provenance and Rekor proofs
`;

interface Flags {
  one(name: string): string | undefined;
  many(name: string): string[];
  has(name: string): boolean;
}

/**
 * Parses `--flag value` and `--flag=value`. Unexpected arguments are reported by
 * position and never echoed, since a stray one may be a bearer token.
 */
function parseFlags(argv: string[], values: string[], switches: string[] = []): Flags {
  const found = new Map<string, string[]>();
  for (let i = 0; i < argv.length; i++) {
    const [name, inline] = (argv[i] as string).split(/=(.*)/s, 2) as [string, string?];
    const add = (value: string): void => void found.set(name, [...(found.get(name) ?? []), value]);
    if (switches.includes(name) && inline === undefined) {
      add('');
    } else if ([...values, '--format'].includes(name)) {
      const value = inline ?? argv[++i];
      if (value === undefined || value === '' || (inline === undefined && value.startsWith('-'))) {
        throw new Error(`${name} expects a value.`);
      }
      add(value);
    } else {
      throw new Error(
        /^--[a-z0-9-]{1,30}$/.test(name)
          ? `Unknown option "${name}".`
          : `Unexpected argument at position ${i + 1}.`,
      );
    }
  }
  const flags: Flags = {
    one: (name) => found.get(name)?.at(-1),
    many: (name) => found.get(name) ?? [],
    has: (name) => found.has(name),
  };
  if (!['text', 'json'].includes(flags.one('--format') ?? 'text')) {
    throw new Error('--format must be text or json.');
  }
  return flags;
}

function required(flags: Flags, name: string, command: string): string {
  const value = flags.one(name);
  if (value === undefined) throw new Error(`${command} requires ${name}.`);
  return value;
}

function emit(flags: Flags, report: unknown, text: () => string): void {
  process.stdout.write(
    flags.one('--format') === 'json' ? `${JSON.stringify(report, null, 2)}\n` : text(),
  );
}

function parseJsonFile(path: string): unknown {
  const source = readFileSync(path, 'utf8');
  try {
    return JSON.parse(source);
  } catch (error) {
    throw new Error(`${path} is not valid JSON`, { cause: error });
  }
}

/** Runs one supply-chain command. Returns the exit code; throws on bad usage. */
export async function runSupplyChainCommand(command: string, argv: string[]): Promise<number> {
  if (argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(SUPPLY_CHAIN_USAGE);
    return 0;
  }
  if (command === 'audit-licenses') return auditLicenses(argv);
  if (command === 'audit-git-sigs') return auditGitSignatures(argv);
  if (command === 'audit-oidc-policy') return auditOidcPolicy(argv);
  if (command === 'audit-icon-clones') return auditIconClones(argv);
  if (command === 'verify-release') return verifyRelease(argv);
  if (command === 'audit-lookalikes') return auditLookalikes(argv);
  if (command === 'verify-plugin-provenance') return verifyPluginProvenance(argv);
  const [action, ...rest] = argv;
  if (action === 'create') return createBundle(rest);
  if (action === 'verify') return verifyBundle(rest);
  throw new Error('Usage: stellar-toml-lint bundle create|verify');
}

function auditLicenses(argv: string[]): number {
  const flags = parseFlags(argv, ['--policy', '--root'], ['--omit-dev', '--strict']);
  const name = required(flags, '--policy', 'audit-licenses');
  const policy = Object.hasOwn(LICENSE_POLICIES, name)
    ? (LICENSE_POLICIES[name] as (typeof LICENSE_POLICIES)[string])
    : parseLicensePolicy(parseJsonFile(name), basename(name));
  const report = new LicenseComplianceScanner().scan({
    root: resolve(flags.one('--root') ?? '.'),
    policy,
    omitDev: flags.has('--omit-dev'),
  });
  emit(flags, report, () => renderLicenseReport(report));
  return report.ok && !(flags.has('--strict') && report.findings.length > 0) ? 0 : 1;
}

function auditGitSignatures(argv: string[]): number {
  const flags = parseFlags(argv, ['--range', '--allowed-keys', '--tag', '--path', '--repo']);
  const given = resolve(required(flags, '--allowed-keys', 'audit-git-sigs'));
  // Git compares real paths, and a temp or home directory is often a symlink.
  const keyFile = join(realpathSync.native(dirname(given)), basename(given));
  const cwd = realpathSync.native(flags.one('--repo') ?? '.');
  const range = flags.one('--range');
  const git = createGitRunner(cwd);
  // An allowlist kept in the repository decides who is trusted, so changes to it
  // are audited as well. Outside the repository, Git reports an error instead.
  const tracked = git(['ls-files', '--full-name', '-z', '--', keyFile]).stdout.split('\0')[0];
  const report = new GitSignatureVerifier().verify({
    cwd,
    git,
    allowedSigners: parseAllowedSigners(readFileSync(keyFile, 'utf8')),
    ...(range === undefined ? {} : { range }),
    tags: flags.many('--tag'),
    paths: [...flags.many('--path'), ...(tracked ? [`:(top,literal)${tracked}`] : [])],
  });
  emit(flags, report, () => renderGitSignatureReport(report));
  return report.ok ? 0 : 1;
}

function auditOidcPolicy(argv: string[]): number {
  const flags = parseFlags(argv, ['--policy', '--token', '--token-file'], ['--strict']);
  const path = required(flags, '--policy', 'audit-oidc-policy');
  const documents = parsePolicySource(readFileSync(path, 'utf8'));
  const tokenFile = flags.one('--token-file');
  const raw = tokenFile === undefined ? flags.one('--token') : readFileSync(tokenFile, 'utf8');

  const validator = new OidcWorkloadValidator();
  const policy = documents.length === 1 ? documents[0] : documents;
  const report = validator.audit(policy);
  const token =
    raw === undefined ? undefined : validator.evaluateToken(policy, decodeTokenClaims(raw));
  emit(flags, { ...report, ...(token === undefined ? {} : { token }) }, () =>
    renderOidcReport(report, token),
  );
  const clean = report.ok && !(flags.has('--strict') && report.findings.length > 0);
  return clean && token?.accepted !== false ? 0 : 1;
}

function renderIconCloneReport(report: IconCloneReport): string {
  const lines = [
    `Icon clone audit for ${printable(report.issuer)}`,
    `  dHash: ${report.dhash} (${report.width}x${report.height})`,
    `  catalog: ${report.catalogSize} entries, threshold ${report.threshold}`,
  ];
  if (report.ok) {
    lines.push('  PASS: no matching official asset icon from a different issuer');
  } else {
    lines.push(`  FAIL: ${report.findings.length} unauthorized icon clone match(es)`);
    for (const finding of report.findings) {
      lines.push(
        `  - ${printable(finding.asset)} (${printable(finding.officialIssuer)}): ` +
          `distance ${finding.distance} <= ${report.threshold}`,
      );
    }
  }
  return `${lines.join('\n')}\n`;
}

function auditIconClones(argv: string[]): number {
  const flags = parseFlags(argv, ['--image', '--issuer', '--catalog']);
  const imagePath = required(flags, '--image', 'audit-icon-clones');
  const issuer = required(flags, '--issuer', 'audit-icon-clones');
  if (!issuer.startsWith('G')) {
    throw new Error('--issuer must be a Stellar public key starting with G.');
  }
  const catalogPath = flags.one('--catalog');
  const catalog = catalogPath === undefined ? undefined : parseJsonFile(catalogPath);
  const detector = new IconPerceptualHashDetector(catalog === undefined ? {} : { catalog });
  const report = detector.detect(readFileSync(imagePath), issuer);
  emit(flags, report, () => renderIconCloneReport(report));
  return report.ok ? 0 : 1;
}

function renderReleaseVerification(report: ReleaseVerificationReport): string {
  const lines = [`Release verification for ${printable(report.file)}`];
  if (report.signature.ok) {
    lines.push(
      `  signature: VERIFIED (${report.signature.algorithm ?? 'unknown'}, key ${report.signature.keyId ?? 'unknown'})`,
    );
    if (report.signature.trustedComment !== undefined) {
      lines.push(`  trusted comment: ${printable(report.signature.trustedComment)}`);
    }
  } else {
    lines.push(`  signature: FAIL (${report.signature.status})`);
  }
  if (report.checksum.ok) {
    lines.push(`  checksum: VERIFIED (${report.checksum.actualSha256 ?? ''})`);
  } else {
    lines.push(`  checksum: FAIL (${report.checksum.status})`);
    if (report.checksum.expectedSha256 !== undefined) {
      lines.push(`    expected: ${report.checksum.expectedSha256}`);
    }
    if (report.checksum.actualSha256 !== undefined) {
      lines.push(`    actual:   ${report.checksum.actualSha256}`);
    }
  }
  for (const error of report.errors) lines.push(`  error: ${printable(error)}`);
  lines.push(`  result: ${report.ok ? 'PASS' : 'FAIL'}`);
  return `${lines.join('\n')}\n`;
}

async function verifyRelease(argv: string[]): Promise<number> {
  const flags = parseFlags(argv, ['--sums', '--sig', '--pubkey', '--file']);
  const report = await new ReleaseSignatureVerifier().verifyRelease({
    sumsPath: required(flags, '--sums', 'verify-release'),
    sigPath: required(flags, '--sig', 'verify-release'),
    pubkey: required(flags, '--pubkey', 'verify-release'),
    filePath: required(flags, '--file', 'verify-release'),
  });
  emit(flags, report, () => renderReleaseVerification(report));
  return report.ok ? 0 : 1;
}

/**
 * Splits out the one positional argument, which may come before or after the
 * flags. Values of flags that take one are never mistaken for it.
 */
function takePositional(argv: string[], values: string[], usage: string): [string, string[]] {
  const rest: string[] = [];
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if ([...values, '--format'].includes(arg)) {
      rest.push(arg, ...argv.slice(i + 1, i + 2));
      i++;
    } else if (arg.startsWith('-')) {
      rest.push(arg);
    } else {
      positional.push(arg);
    }
  }
  if (positional.length !== 1) throw new Error(usage);
  return [positional[0] as string, rest];
}

function auditLookalikes(argv: string[]): number {
  const values = ['--brands', '--home-domain'];
  const [path, rest] = takePositional(
    argv,
    values,
    'Usage: stellar-toml-lint audit-lookalikes <stellar.toml> [--brands <catalog.json>]',
  );
  const flags = parseFlags(rest, values, ['--strict']);
  const brands = flags.one('--brands');
  const homeDomain = flags.one('--home-domain');
  const detector = new LookalikeDomainDetector(
    brands === undefined ? {} : { catalog: parseJsonFile(brands) },
  );
  let doc: unknown;
  try {
    doc = parseToml(readFileSync(path, 'utf8'));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== undefined) throw error;
    throw new Error(`${path} is not valid TOML`, { cause: error });
  }
  const report = detector.audit(doc, homeDomain === undefined ? {} : { homeDomain });
  emit(flags, report, () => renderLookalikeReport(report, basename(path)));
  return report.ok && !(flags.has('--strict') && report.findings.length > 0) ? 0 : 1;
}

function verifyPluginProvenance(argv: string[]): number {
  const command = 'verify-plugin-provenance';
  const flags = parseFlags(argv, [
    '--bundle',
    '--repo',
    '--tarball',
    '--integrity',
    '--package',
    '--ref',
    '--trusted-root',
  ]);
  const bundlePath = required(flags, '--bundle', command);
  const repositories = flags.many('--repo');
  if (repositories.length === 0) throw new Error(`${command} requires --repo.`);
  const tarball = flags.one('--tarball');
  const integrity = flags.one('--integrity');
  if ((tarball === undefined) === (integrity === undefined)) {
    throw new Error(`${command} requires either --tarball or --integrity.`);
  }
  const sha512 =
    tarball === undefined
      ? sha512FromIntegrity(integrity as string)
      : createHash('sha512').update(readFileSync(tarball)).digest();
  const spec = flags.one('--package');
  const pkg = spec === undefined ? undefined : /^(@[^@/]+\/[^@/]+|[^@/]+)@([^@/]+)$/.exec(spec);
  if (spec !== undefined && pkg === null) {
    throw new Error('--package must be <name>@<version>, such as @anchor-tools/rules@1.2.0.');
  }
  const trustedRoot = flags.one('--trusted-root');
  const ref = flags.one('--ref');
  const verifier = new NpmProvenanceVerifier({
    allowedRepositories: repositories,
    ...(trustedRoot === undefined ? {} : { trustedRoot: parseJsonFile(trustedRoot) }),
  });
  const report = verifier.verify(parseJsonFile(bundlePath), {
    sha512,
    ...(pkg ? { name: pkg[1] as string, version: pkg[2] as string } : {}),
    ...(ref === undefined ? {} : { ref }),
  });
  emit(flags, report, () => renderNpmProvenanceReport(report, basename(bundlePath)));
  return report.ok ? 0 : 1;
}

/** Reads a directory tree into `relative/path` → contents. Symlinks are skipped. */
function readTree(root: string): Record<string, Buffer> {
  return Object.fromEntries(
    readdirSync(root, { recursive: true, encoding: 'utf8' })
      .map((name) => join(root, name))
      .filter((path) => lstatSync(path).isFile())
      .map((path) => [relative(root, path).split(sep).join('/'), readFileSync(path)]),
  );
}

/** Reads files keyed by base name, refusing two that would overwrite each other. */
function readNamed(paths: string[]): Record<string, Buffer> {
  const files: Record<string, Buffer> = {};
  for (const path of paths) {
    const name = basename(path);
    if (Object.hasOwn(files, name)) throw new Error(`Two files are named ${name}; rename one.`);
    files[name] = readFileSync(path);
  }
  return files;
}

function createBundle(argv: string[]): number {
  const flags = parseFlags(argv, [
    '--out',
    '--toml',
    '--config',
    '--tier1-catalog',
    '--fixtures',
    '--har',
    '--include',
  ]);
  const out = required(flags, '--out', 'bundle create');
  const config = flags.one('--config');
  const catalog = flags.one('--tier1-catalog');
  const fixtures = flags.one('--fixtures');
  // The convention for reproducible builds. Without it the bundle has no date.
  const epoch = process.env.SOURCE_DATE_EPOCH;
  if (epoch !== undefined && !/^\d{1,11}$/.test(epoch)) {
    throw new Error('SOURCE_DATE_EPOCH must be a Unix time in seconds.');
  }
  if (fixtures !== undefined && !statSync(fixtures).isDirectory()) {
    throw new Error('--fixtures must be a directory.');
  }
  const input: BundleInput = {
    toml: readFileSync(flags.one('--toml') ?? 'stellar.toml'),
    ...(config === undefined ? {} : { config: readFileSync(config, 'utf8') }),
    ...(catalog === undefined ? {} : { tier1Catalog: parseJsonFile(catalog) }),
    ...(fixtures === undefined ? {} : { fixtures: readTree(fixtures) }),
    hars: readNamed(flags.many('--har')),
    extras: readNamed(flags.many('--include')),
    ...(epoch === undefined ? {} : { createdAt: new Date(Number(epoch) * 1000).toISOString() }),
  };
  const { bytes, digest, manifest } = new OfflineAuditBundler().pack(input);
  writeFileSync(out, bytes);
  emit(
    flags,
    { out, digest, manifest },
    () =>
      `Wrote ${out} (${Object.keys(manifest.files).length} entries)\n` +
      `digest: sha256:${digest}\n` +
      'Send the digest separately and check it with --expect-digest.\n',
  );
  return 0;
}

async function verifyBundle(argv: string[]): Promise<number> {
  const flags = parseFlags(
    argv,
    ['--in', '--expect-digest', '--max-age-days', '--extract'],
    ['--strict'],
  );
  const bytes = readFileSync(required(flags, '--in', 'bundle verify'));
  const expected = flags.one('--expect-digest')?.replace(/^sha256:/i, '');
  const maxAgeDays = Number(flags.one('--max-age-days') ?? 30);
  if (!Number.isInteger(maxAgeDays) || maxAgeDays < 0) {
    throw new Error('--max-age-days must be a non-negative integer.');
  }

  const run = await new OfflineAuditBundler().run(bytes, {
    maxAgeDays,
    ...(expected === undefined ? {} : { expectedDigest: expected }),
  });
  const { verification, result, blockedAttempts } = run;
  const { entries, ...summary } = verification;

  const directory = flags.one('--extract');
  if (directory !== undefined) {
    for (const [path, data] of entries) {
      const target = join(directory, path);
      mkdirSync(dirname(target), { recursive: true });
      // `wx` refuses to replace a file that is already there.
      writeFileSync(target, data, { flag: 'wx' });
    }
  }

  emit(
    flags,
    {
      ok: run.ok,
      verification: { ...summary, entries: [...entries.keys()] },
      ...(result === undefined
        ? {}
        : { lint: { ok: result.ok, counts: result.counts, diagnostics: result.diagnostics } }),
      blockedAttempts,
    },
    () =>
      [
        renderBundleVerification(verification),
        ...blockedAttempts.map((attempt) => `error: blocked network call: ${attempt}\n`),
        result === undefined ? '' : formatText(result, { color: false }),
      ].join(''),
  );
  const stale = verification.warnings.length > 0 || (result?.counts.warning ?? 0) > 0;
  return run.ok && !(flags.has('--strict') && stale) ? 0 : 1;
}
