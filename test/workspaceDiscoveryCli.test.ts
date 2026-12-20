import { afterAll, describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', 'dist', 'cli.js');
const temps: string[] = [];

afterAll(async () => {
  await Promise.all(temps.map((dir) => rm(dir, { recursive: true, force: true })));
});

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'stellartoml-cli-workspaces-'));
  temps.push(dir);
  return dir;
}

async function write(root: string, path: string, content: string): Promise<string> {
  const full = join(root, path);
  await mkdir(join(full, '..'), { recursive: true });
  await writeFile(full, content);
  return full;
}

const VERSION_ONLY_TOML = readFileSync(join(here, 'fixtures', 'valid.toml'), 'utf8').replace(
  /^VERSION="[^"]*"$/m,
  '',
);

function versionOnlyToml(): string {
  return VERSION_ONLY_TOML;
}

async function cli(
  args: string[],
  cwd?: string,
): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await run('node', [CLI, ...args], {
      env: { ...process.env, NO_COLOR: '1' },
      ...(cwd === undefined ? {} : { cwd }),
    });
    return { code: 0, stdout, stderr };
  } catch (error) {
    const e = error as { code?: number; stdout?: string; stderr?: string };
    return { code: e.code ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

async function workspaceFixture(): Promise<string> {
  const root = await tempDir();
  await write(root, 'package.json', JSON.stringify({ workspaces: ['packages/*'] }));
  await write(root, '.stellartomlrc.json', JSON.stringify({ rules: { 'general/version': 'off' } }));
  await write(root, 'stellar.toml', versionOnlyToml());

  await write(root, 'packages/a/package.json', JSON.stringify({ name: 'pkg-a' }));
  await write(root, 'packages/a/stellar.toml', versionOnlyToml());
  await write(root, 'packages/a/extra.stellar.toml', versionOnlyToml());

  await write(root, 'packages/b/package.json', JSON.stringify({ name: 'pkg-b' }));
  await write(
    root,
    'packages/b/.stellartomlrc.json',
    JSON.stringify({ rules: { 'general/version': 'error' } }),
  );
  await write(root, 'packages/b/stellar.toml', versionOnlyToml());
  return root;
}

describe('cli workspace auto-discovery', () => {
  it('documents --workspaces and --workspace in help output', async () => {
    const { code, stdout } = await cli(['--help']);
    expect(code).toBe(0);
    expect(stdout).toContain('--workspaces');
    expect(stdout).toContain('--workspace <name>');
  });

  it('merges root and package configs, runs in parallel, filters packages, and prints summaries', async () => {
    const root = await workspaceFixture();

    const a = await cli(['--workspaces', '--workspace', 'pkg-a'], root);
    expect(a.code).toBe(0);
    expect(a.stdout).toContain('Workspace Summary (npm)');
    expect(a.stdout).toContain('pkg-a');
    expect(a.stdout).not.toContain('pkg-b');
    expect(a.stdout).toContain('Total: 1 package, 2 toml files');

    const full = await cli([root, '--workspaces'], root);
    expect(full.code).toBe(1);
    expect(full.stdout).toContain('pkg-a');
    expect(full.stdout).toContain('pkg-b');
    expect(full.stdout).toContain('Total: 2 packages, 4 toml files');
    expect(full.stdout).toContain('general/version');

    const b = await cli(['--workspaces', '--workspace', 'pkg-b'], root);
    expect(b.code).toBe(1);
    expect(b.stdout).toContain('general/version');
    expect(b.stdout).toContain('Total: 1 package, 1 toml file');

    const json = await cli(['--workspaces', '--workspace', 'pkg-b', '--format', 'json'], root);
    expect(json.code).toBe(1);
    const parsed = JSON.parse(json.stdout) as {
      diagnostics: { rule: string }[];
    };
    expect(parsed.diagnostics.some((d) => d.rule === 'general/version')).toBe(true);
    expect(json.stdout).not.toContain('Workspace Summary');
  });

  it('reports missing manifests, unmatched package filters, and unsupported interactive fixes', async () => {
    const empty = await tempDir();
    await write(empty, 'stellar.toml', versionOnlyToml());
    const noManifest = await cli(['--workspaces'], empty);
    expect(noManifest.code).toBe(2);
    expect(noManifest.stderr).toContain('No workspace manifest found');

    const root = await workspaceFixture();
    const unmatched = await cli(['--workspaces', '--workspace', 'missing'], root);
    expect(unmatched.code).toBe(2);
    expect(unmatched.stderr).toContain('No workspace matched "missing"');

    const interactive = await cli(['--workspaces', '--fix-interactive'], root);
    expect(interactive.code).toBe(2);
    expect(interactive.stderr).toContain('cannot be combined with --workspaces');
  });

  it('applies --fix to every discovered workspace file', async () => {
    const root = await tempDir();
    await write(root, 'package.json', JSON.stringify({ workspaces: ['packages/*'] }));
    await write(root, 'packages/a/package.json', JSON.stringify({ name: 'pkg-a' }));
    const file = await write(
      root,
      'packages/a/stellar.toml',
      await readFile(join(here, 'fixtures', 'broken.toml'), 'utf8'),
    );

    const before = await readFile(file, 'utf8');
    const result = await cli(['--workspaces', '--fix', '--format', 'json'], root);
    expect(result.code).toBe(1);
    const after = await readFile(file, 'utf8');
    expect(after).not.toBe(before);
    expect(after).toContain('NETWORK_PASSPHRASE="Public Global Stellar Network ; September 2015"');
    const report = JSON.parse(result.stdout) as { diagnostics: { rule: string }[] };
    expect(report.diagnostics.some((d) => d.rule === 'network/passphrase')).toBe(false);
  });
});
