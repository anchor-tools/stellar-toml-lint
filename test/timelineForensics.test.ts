import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  TomlTimelineForensics,
  formatTimelineMarkdown,
  formatTimelineTable,
} from '../src/analytics/timelineForensics.js';

const tempDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function git(cwd: string, args: string[], env?: NodeJS.ProcessEnv): string {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, ...env },
  });
}

function initGitRepo(): string {
  const dir = createTempDir('stellar-toml-forensics-git-');
  git(dir, ['init']);
  git(dir, ['config', 'user.name', 'Test Responder']);
  git(dir, ['config', 'user.email', 'responder@example.com']);
  return dir;
}

function commitToml(
  repoDir: string,
  fileName: string,
  content: string,
  message: string,
  dateIso: string,
): void {
  writeFileSync(join(repoDir, fileName), content, 'utf8');
  git(repoDir, ['add', fileName]);
  git(repoDir, ['commit', '-m', message], {
    GIT_AUTHOR_DATE: dateIso,
    GIT_COMMITTER_DATE: dateIso,
  });
}

const BASE_TOML = `VERSION = "2.0.0"
SIGNING_KEY = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
FEDERATION_SERVER = "https://anchor.example.com/federation"
TRANSFER_SERVER = "https://anchor.example.com/sep6"

[DOCUMENTATION]
ORG_NAME = "Example Anchor"
ORG_URL = "https://anchor.example.com"

[[PRINCIPALS]]
name = "Alice"
email = "alice@example.com"

[[CURRENCIES]]
code = "USDC"
issuer = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"

[[CURRENCIES]]
code = "EURC"
issuer = "GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP2"

[[VALIDATORS]]
ALIAS = "validator-1"
PUBLIC_KEY = "GCGB2S2KGYARPVIA37HYZXVRM2YZUEXA6S33ZU5BUDC6THSB62LZSTYH"
`;

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe('TomlTimelineForensics', () => {
  it('reconstructs Git history and classifies high-risk events and silent swaps', () => {
    const repo = initGitRepo();

    // Revision 1: initial
    commitToml(
      repo,
      'stellar.toml',
      BASE_TOML,
      'chore: initial stellar.toml',
      '2026-01-01T00:00:00Z',
    );

    // Revision 2: silent signing key swap + HTTP downgrade without version bump or security scope
    const rev2 = BASE_TOML.replace(
      'SIGNING_KEY = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"',
      'SIGNING_KEY = "GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBQ7A"',
    )
      .replace(
        'TRANSFER_SERVER = "https://anchor.example.com/sep6"',
        'TRANSFER_SERVER = "http://anchor.example.com/sep6"',
      )
      .replace('ORG_URL = "https://anchor.example.com"', 'ORG_URL = "http://anchor.example.com"');
    commitToml(repo, 'stellar.toml', rev2, 'update config', '2026-01-05T00:00:00Z');

    // Revision 3: legitimate issuer modification with conventional commit scope + version bump
    const rev3 = rev2
      .replace('VERSION = "2.0.0"', 'VERSION = "2.1.0"')
      .replace(
        'issuer = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"',
        'issuer = "GCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC7AA"',
      );
    commitToml(
      repo,
      'stellar.toml',
      rev3,
      'security(issuer): rotate USDC issuer',
      '2026-01-10T00:00:00Z',
    );

    // Revision 4: asset removed, validator dropped, principal changed
    const rev4 = `VERSION = "2.1.0"
SIGNING_KEY = "GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBQ7A"
FEDERATION_SERVER = "https://anchor.example.com/federation"
TRANSFER_SERVER = "http://anchor.example.com/sep6"

[DOCUMENTATION]
ORG_NAME = "Example Anchor"
ORG_URL = "http://anchor.example.com"

[[PRINCIPALS]]
name = "Bob"
email = "bob@example.com"

[[CURRENCIES]]
code = "USDC"
issuer = "GCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC7AA"
`;
    commitToml(
      repo,
      'stellar.toml',
      rev4,
      'chore: remove EURC and rotate validator',
      '2026-01-15T00:00:00Z',
    );

    const forensics = new TomlTimelineForensics();
    const report = forensics.analyzeGitHistory('stellar.toml', { cwd: repo });

    expect(report.source).toBe('git');
    expect(report.revisionCount).toBe(4);
    expect(report.eventCounts.SIGNING_KEY_CHANGED).toBe(1);
    expect(report.eventCounts.ENDPOINT_DOWNGRADED_HTTP).toBe(2);
    expect(report.eventCounts.ISSUER_MODIFIED).toBe(1);
    expect(report.eventCounts.ASSET_REMOVED).toBe(1);
    expect(report.eventCounts.VALIDATOR_DROPPED).toBe(1);
    expect(report.eventCounts.PRINCIPAL_CHANGED).toBe(1);

    // Revision 2 had 3 silent swaps (signing key + 2 HTTP downgrades)
    expect(report.entries[1]!.silentSwapDetected).toBe(true);
    expect(report.silentSwapCount).toBe(3);

    // Revision 3 had version bump + security(issuer) commit, so NOT a silent swap
    expect(report.entries[2]!.silentSwapDetected).toBe(false);
    expect(report.entries[2]!.events[0]!.type).toBe('ISSUER_MODIFIED');

    // Revision 4 has ASSET_REMOVED, VALIDATOR_DROPPED, PRINCIPAL_CHANGED
    const rev4Types = report.entries[3]!.events.map((e) => e.type);
    expect(rev4Types).toContain('ASSET_REMOVED');
    expect(rev4Types).toContain('VALIDATOR_DROPPED');
    expect(rev4Types).toContain('PRINCIPAL_CHANGED');
  });

  it('supports --since, --until, and --maxCount options on Git history', () => {
    const repo = initGitRepo();
    commitToml(repo, 'stellar.toml', BASE_TOML, 'chore: rev 1', '2026-01-01T00:00:00Z');
    commitToml(
      repo,
      'stellar.toml',
      BASE_TOML.replace('2.0.0', '2.0.1'),
      'chore: rev 2',
      '2026-02-01T00:00:00Z',
    );
    commitToml(
      repo,
      'stellar.toml',
      BASE_TOML.replace('2.0.0', '2.0.2'),
      'chore: rev 3',
      '2026-03-01T00:00:00Z',
    );

    const forensics = new TomlTimelineForensics();
    const filtered = forensics.analyzeGitHistory(join(repo, 'stellar.toml'), {
      since: '2026-01-15T00:00:00Z',
      until: '2026-02-15T00:00:00Z',
      maxCount: 5,
    });
    expect(filtered.revisionCount).toBe(1);
    expect(filtered.entries[0]!.version).toBe('2.0.1');
  });

  it('analyzes an ordered directory of archived snapshots and handles parse errors', () => {
    const archiveDir = createTempDir('stellar-toml-archive-');
    writeFileSync(join(archiveDir, '2026-01-01.toml'), BASE_TOML, 'utf8');
    writeFileSync(
      join(archiveDir, '2026-01-02.toml'),
      BASE_TOML.replace(
        'SIGNING_KEY = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"',
        'SIGNING_KEY = "GDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD7AA"',
      ),
      'utf8',
    );
    writeFileSync(join(archiveDir, '2026-01-03.toml'), 'INVALID = [unterminated', 'utf8');
    writeFileSync(join(archiveDir, 'README.txt'), 'ignored', 'utf8');

    const forensics = new TomlTimelineForensics();
    const report = forensics.analyzeArchiveDirectory(archiveDir);

    expect(report.source).toBe('archive');
    expect(report.revisionCount).toBe(3);
    expect(report.eventCounts.SIGNING_KEY_CHANGED).toBe(1);
    expect(report.silentSwapCount).toBe(1);
    expect(report.entries[2]!.parseError).toBeDefined();
  });

  it('renders Markdown, JSON, and terminal table formats', () => {
    const archiveDir = createTempDir('stellar-toml-format-');
    writeFileSync(join(archiveDir, '001.toml'), BASE_TOML, 'utf8');
    writeFileSync(join(archiveDir, '002.toml'), BASE_TOML.replace('2.0.0', '2.1.0'), 'utf8');

    const forensics = new TomlTimelineForensics();
    const report = forensics.analyzeArchiveDirectory(archiveDir);

    const jsonOut = forensics.formatReport(report, 'json');
    expect(JSON.parse(jsonOut).revisionCount).toBe(2);

    const mdOut = forensics.formatReport(report, 'markdown');
    expect(mdOut).toContain('# stellar.toml Timeline Forensics Report');
    expect(mdOut).toContain('| Revision | Timestamp |');
    expect(formatTimelineMarkdown(report)).toBe(mdOut);

    const tableOut = forensics.formatReport(report, 'table');
    expect(tableOut).toContain('Timeline Forensics:');
    expect(tableOut).toContain('INITIAL');
    expect(formatTimelineTable(report)).toBe(tableOut);
  });
});
