import { afterAll, describe, expect, it } from 'vitest';
import { mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import {
  MonorepoWorkspaceDiscovery,
  TOML_FILE_PATTERNS,
  detectWorkspaceManifest,
  discoverWorkspaces,
  expandWorkspaceGlobs,
  filterWorkspaces,
  findWorkspaceRoot,
  formatWorkspaceSummaryTable,
  getWorkspaceMemberGlobs,
  loadConfigFromDir,
  loadGitignorePatterns,
  mergeConfig,
  parseCargoWorkspace,
  parsePackageJsonWorkspaces,
  parsePnpmWorkspace,
  walkWithSymlinkProtection,
} from '../src/cli/workspaceDiscovery.js';

const temps: string[] = [];

afterAll(async () => {
  await Promise.all(temps.map((dir) => rm(dir, { recursive: true, force: true })));
});

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'stellartoml-workspace-'));
  temps.push(dir);
  return dir;
}

async function write(root: string, path: string, content: string): Promise<string> {
  const full = join(root, path);
  await mkdir(join(full, '..'), { recursive: true });
  await writeFile(full, content);
  return full;
}

async function makeDirLink(target: string, link: string): Promise<boolean> {
  try {
    if (process.platform === 'win32') {
      await symlink(target, link, 'junction');
    } else {
      await symlink(target, link, 'dir');
    }
    return true;
  } catch {
    return false;
  }
}

describe('workspace manifest parsers', () => {
  it('parses pnpm-workspace.yaml package globs and rejects non-package documents', async () => {
    const root = await tempDir();
    await write(root, 'pnpm-workspace.yaml', "packages:\n  - 'packages/*'\n  - '!excluded/**'\n");
    await expect(parsePnpmWorkspace(root)).resolves.toEqual(['packages/*', '!excluded/**']);

    const scalar = await tempDir();
    await write(scalar, 'pnpm-workspace.yaml', '- packages/*\n');
    await expect(parsePnpmWorkspace(scalar)).resolves.toEqual([]);

    const mixed = await tempDir();
    await write(
      mixed,
      'pnpm-workspace.yaml',
      [
        '# leading comment',
        '- ignored-before-packages',
        'other: value',
        'packages:',
        '  - packages/* # main packages',
        "  - ''",
        '  - # only a comment',
        '  - "apps/*"',
        '  - plain',
        "  - 'unterminated",
        '  -',
        '  nested: ignored',
        '',
      ].join('\n'),
    );
    await expect(parsePnpmWorkspace(mixed)).resolves.toEqual([
      'packages/*',
      'apps/*',
      'plain',
      'unterminated',
    ]);

    const inline = await tempDir();
    await write(
      inline,
      'pnpm-workspace.yaml',
      'packages: [packages/*, "apps/*", , ] # trailing comment\n',
    );
    await expect(parsePnpmWorkspace(inline)).resolves.toEqual(['packages/*', 'apps/*']);

    const scalarList = await tempDir();
    await write(scalarList, 'pnpm-workspace.yaml', 'packages: packages/* # single glob\n');
    await expect(parsePnpmWorkspace(scalarList)).resolves.toEqual(['packages/*']);

    const malformed = await tempDir();
    await write(malformed, 'pnpm-workspace.yaml', 'packages: [unclosed\n');
    await expect(parsePnpmWorkspace(malformed)).resolves.toEqual([]);

    const missing = await tempDir();
    await expect(parsePnpmWorkspace(missing)).resolves.toEqual([]);
  });

  it('parses npm workspaces in array and object forms', async () => {
    const arrayRoot = await tempDir();
    await write(
      arrayRoot,
      'package.json',
      JSON.stringify({ workspaces: ['packages/*', 'apps/*'] }),
    );
    await expect(parsePackageJsonWorkspaces(arrayRoot)).resolves.toEqual(['packages/*', 'apps/*']);

    const objectRoot = await tempDir();
    await write(
      objectRoot,
      'package.json',
      JSON.stringify({ workspaces: { packages: ['modules/*', 7] } }),
    );
    await expect(parsePackageJsonWorkspaces(objectRoot)).resolves.toEqual(['modules/*']);

    const noWorkspaces = await tempDir();
    await write(noWorkspaces, 'package.json', JSON.stringify({ name: 'root' }));
    await expect(parsePackageJsonWorkspaces(noWorkspaces)).resolves.toEqual([]);

    const badShape = await tempDir();
    await write(badShape, 'package.json', JSON.stringify({ workspaces: { packages: 'nope' } }));
    await expect(parsePackageJsonWorkspaces(badShape)).resolves.toEqual([]);

    const notObject = await tempDir();
    await write(notObject, 'package.json', '[]');
    await expect(parsePackageJsonWorkspaces(notObject)).resolves.toEqual([]);

    const invalid = await tempDir();
    await write(invalid, 'package.json', 'not json');
    await expect(parsePackageJsonWorkspaces(invalid)).resolves.toEqual([]);

    const missing = await tempDir();
    await expect(parsePackageJsonWorkspaces(missing)).resolves.toEqual([]);
  });

  it('parses Cargo workspace members and ignores missing or malformed manifests', async () => {
    const root = await tempDir();
    await write(root, 'Cargo.toml', '[workspace]\nmembers = ["crates/*", "tools/*"]\n');
    await expect(parseCargoWorkspace(root)).resolves.toEqual(['crates/*', 'tools/*']);

    const noWorkspace = await tempDir();
    await write(noWorkspace, 'Cargo.toml', '[package]\nname = "root"\n');
    await expect(parseCargoWorkspace(noWorkspace)).resolves.toEqual([]);

    const wrongWorkspace = await tempDir();
    await write(wrongWorkspace, 'Cargo.toml', 'workspace = "nope"\n');
    await expect(parseCargoWorkspace(wrongWorkspace)).resolves.toEqual([]);

    const noMembers = await tempDir();
    await write(noMembers, 'Cargo.toml', '[workspace]\nresolver = "2"\n');
    await expect(parseCargoWorkspace(noMembers)).resolves.toEqual([]);

    const malformed = await tempDir();
    await write(malformed, 'Cargo.toml', '[workspace\nmembers = [\n');
    await expect(parseCargoWorkspace(malformed)).resolves.toEqual([]);

    const missing = await tempDir();
    await expect(parseCargoWorkspace(missing)).resolves.toEqual([]);
  });
});

describe('workspace detection and root finding', () => {
  it('detects pnpm, npm, cargo, and none with pnpm precedence', async () => {
    const pnpm = await tempDir();
    await write(pnpm, 'pnpm-workspace.yaml', 'packages: [packages/*]\n');
    await expect(detectWorkspaceManifest(pnpm)).resolves.toBe('pnpm');
    await expect(getWorkspaceMemberGlobs(pnpm)).resolves.toEqual({
      type: 'pnpm',
      globs: ['packages/*'],
    });

    const npm = await tempDir();
    await write(npm, 'package.json', JSON.stringify({ workspaces: ['packages/*'] }));
    await expect(detectWorkspaceManifest(npm)).resolves.toBe('npm');
    await expect(getWorkspaceMemberGlobs(npm)).resolves.toEqual({
      type: 'npm',
      globs: ['packages/*'],
    });

    const cargo = await tempDir();
    await write(cargo, 'Cargo.toml', '[workspace]\nmembers = ["crates/*"]\n');
    await expect(detectWorkspaceManifest(cargo)).resolves.toBe('cargo');
    await expect(getWorkspaceMemberGlobs(cargo)).resolves.toEqual({
      type: 'cargo',
      globs: ['crates/*'],
    });

    const none = await tempDir();
    await expect(detectWorkspaceManifest(none)).resolves.toBe('none');
    await expect(getWorkspaceMemberGlobs(none)).resolves.toEqual({ type: 'none', globs: [] });
  });

  it('finds the nearest workspace root walking upward', async () => {
    const root = await tempDir();
    await write(root, 'package.json', JSON.stringify({ workspaces: ['packages/*'] }));
    const nested = join(root, 'packages', 'a', 'src');
    await mkdir(nested, { recursive: true });

    await expect(findWorkspaceRoot(nested)).resolves.toEqual({ root, manifestType: 'npm' });
    await expect(findWorkspaceRoot(root)).resolves.toEqual({ root, manifestType: 'npm' });

    const noManifest = await tempDir();
    const missing = join(noManifest, 'does-not-exist');
    await expect(findWorkspaceRoot(missing)).resolves.toEqual({
      root: resolve(missing),
      manifestType: 'none',
    });
  });

  it('reads .gitignore patterns, dropping comments and blank lines', async () => {
    const root = await tempDir();
    await expect(loadGitignorePatterns(root)).resolves.toEqual([]);

    await write(root, '.gitignore', '# comment\n\n  ignored/  \n!keep.log\n');
    await expect(loadGitignorePatterns(root)).resolves.toEqual(['ignored/', '!keep.log']);
  });
});

describe('workspace glob expansion', () => {
  it('expands member globs while honoring globstars, negation, and trailing globstar', async () => {
    const root = await tempDir();
    await mkdir(join(root, 'packages', 'pkg-a'), { recursive: true });
    await mkdir(join(root, 'packages', 'pkg-b'), { recursive: true });
    await mkdir(join(root, 'packages', 'excluded'), { recursive: true });
    await mkdir(join(root, 'apps', 'pkg.c'), { recursive: true });
    await mkdir(join(root, 'excluded', 'nested'), { recursive: true });
    await mkdir(join(root, 'deep', 'nest', 'pkg-d'), { recursive: true });

    const dirs = await expandWorkspaceGlobs(root, [
      './packages/pkg-?/',
      'apps/pkg.c',
      '**/pkg-d',
      '!packages/pkg-b',
      '!excluded/**',
      '',
    ]);
    expect(dirs).toEqual([
      join(root, 'apps', 'pkg.c'),
      join(root, 'deep', 'nest', 'pkg-d'),
      join(root, 'packages', 'pkg-a'),
    ]);

    const all = await expandWorkspaceGlobs(root, ['**'], { maxDepth: 1 });
    expect(all).toContain(join(root, 'apps'));
    expect(all).not.toContain(join(root, 'deep', 'nest', 'pkg-d'));

    await expect(expandWorkspaceGlobs(root, ['!only-excluded'])).resolves.toEqual([]);
  });

  it('respects .gitignore unless disabled', async () => {
    const root = await tempDir();
    await write(root, '.gitignore', '# skip generated\n\npackages/ignored/\n');
    await mkdir(join(root, 'packages', 'kept'), { recursive: true });
    await mkdir(join(root, 'packages', 'ignored'), { recursive: true });

    await expect(expandWorkspaceGlobs(root, ['packages/*'])).resolves.toEqual([
      join(root, 'packages', 'kept'),
    ]);
    await expect(
      expandWorkspaceGlobs(root, ['packages/*'], { respectGitignore: false }),
    ).resolves.toEqual([join(root, 'packages', 'ignored'), join(root, 'packages', 'kept')]);
  });
});

describe('symlink-safe directory walking', () => {
  it('discovers stellar.toml and *.stellar.toml files while skipping hidden and vendor dirs', async () => {
    const root = await tempDir();
    const expected = [
      await write(root, 'stellar.toml', 'VERSION = "2.7.0"\n'),
      await write(root, 'nested/second.stellar.toml', 'VERSION = "2.7.0"\n'),
      await write(root, 'nested/deep/stellar.toml', 'VERSION = "2.7.0"\n'),
    ];
    await write(root, '.hidden/stellar.toml', 'VERSION = "2.7.0"\n');
    await write(root, 'node_modules/pkg/stellar.toml', 'VERSION = "2.7.0"\n');
    await write(root, '.git/stellar.toml', 'VERSION = "2.7.0"\n');
    await write(root, 'nested/readme.md', 'ignored\n');

    const result = await walkWithSymlinkProtection(root);
    expect(result.files).toEqual(expected.sort());
    expect(result.cycles).toEqual([]);
  });

  it('applies ignore patterns including directory-only and negation rules', async () => {
    const root = await tempDir();
    const keep = await write(root, 'keep.log.stellar.toml', 'VERSION = "2.7.0"\n');
    await write(root, 'drop.log', 'ignored\n');
    await write(root, 'ignored-file', 'ignored\n');
    await write(root, 'ignored/stellar.toml', 'VERSION = "2.7.0"\n');
    await write(root, 'keep/stellar.toml', 'VERSION = "2.7.0"\n');
    await write(root, 'keep.log', 'ignored\n');

    const ignored = await walkWithSymlinkProtection(root, TOML_FILE_PATTERNS, {
      ignorePatterns: ['', '/', '/ignored/', 'ignored-file', '*.log', '!keep.log'],
    });
    expect(ignored.files).not.toContain(join(root, 'ignored', 'stellar.toml'));
    expect(ignored.files).toContain(join(root, 'keep.log.stellar.toml'));
    expect(ignored.files).toContain(join(root, 'keep', 'stellar.toml'));
    expect(ignored.files).not.toContain(join(root, 'keep.log'));
    expect(ignored.files).not.toContain(join(root, 'drop.log'));
    expect(ignored.files).not.toContain(join(root, 'ignored-file'));
    expect(keep).toContain('keep.log.stellar.toml');
  });

  it('honors maxDepth, custom file patterns, and missing paths', async () => {
    const root = await tempDir();
    await write(root, 'stellar.toml', 'VERSION = "2.7.0"\n');
    await write(root, 'nested/stellar.toml', 'VERSION = "2.7.0"\n');

    const shallow = await walkWithSymlinkProtection(root, TOML_FILE_PATTERNS, { maxDepth: 0 });
    expect(shallow.files).toEqual([join(root, 'stellar.toml')]);

    const emptyPatterns = await walkWithSymlinkProtection(root, []);
    expect(emptyPatterns.files).toEqual([]);

    const custom = await walkWithSymlinkProtection(root, ['*.toml']);
    expect(custom.files).toContain(join(root, 'nested', 'stellar.toml'));

    await expect(walkWithSymlinkProtection(join(root, 'missing'))).resolves.toEqual({
      files: [],
      cycles: [],
    });
    await expect(walkWithSymlinkProtection(join(root, 'stellar.toml'))).resolves.toEqual({
      files: [],
      cycles: [],
    });
  });

  it('detects symlink loops and skips duplicate symlinked directories', async () => {
    const root = await tempDir();
    await write(root, 'a/stellar.toml', 'VERSION = "2.7.0"\n');
    const linked = await makeDirLink(root, join(root, 'a', 'loop'));
    if (!linked) return;
    await makeDirLink(join(root, 'a'), join(root, 'alias'));

    const result = await walkWithSymlinkProtection(root);
    expect(result.files).toEqual([join(root, 'a', 'stellar.toml')]);
    expect(result.cycles).toEqual([join(root, 'a', 'loop')]);
  });

  it('skips dangling symlinks when the platform permits creating them', async () => {
    const root = await tempDir();
    await write(root, 'stellar.toml', 'VERSION = "2.7.0"\n');
    const target = await tempDir();
    const linked = await makeDirLink(target, join(root, 'dangling'));
    if (!linked) return;
    await rm(target, { recursive: true, force: true });

    const result = await walkWithSymlinkProtection(root);
    expect(result.files).toEqual([join(root, 'stellar.toml')]);
  });
});

describe('hierarchical config loading', () => {
  it('merges root and package configs with package rules winning', async () => {
    await expect(mergeConfig(null, null)).resolves.toEqual({});
    await expect(
      mergeConfig({ strict: true, maxWarnings: 5, rules: { a: 'off' } }, null),
    ).resolves.toEqual({ strict: true, maxWarnings: 5, rules: { a: 'off' } });
    await expect(mergeConfig(null, { rules: { b: 'error' } })).resolves.toEqual({
      rules: { b: 'error' },
    });
    await expect(
      mergeConfig(
        { strict: true, rules: { a: 'off', b: 'warning' } },
        { strict: false, rules: { b: 'error', c: 'info' } },
      ),
    ).resolves.toEqual({
      strict: false,
      rules: { a: 'off', b: 'error', c: 'info' },
    });
    await expect(mergeConfig({ rules: 'not-an-object' }, null)).resolves.toEqual({
      rules: 'not-an-object',
    });
  });

  it('loads config from a directory and returns null for missing or invalid files', async () => {
    const root = await tempDir();
    await expect(loadConfigFromDir(root)).resolves.toBeNull();

    await write(root, '.stellartomlrc.json', JSON.stringify({ strict: true }));
    await expect(loadConfigFromDir(root)).resolves.toEqual({ strict: true });

    const badJson = await tempDir();
    await write(badJson, '.stellartomlrc.json', '{ bad json');
    await expect(loadConfigFromDir(badJson)).resolves.toBeNull();

    const notObject = await tempDir();
    await write(notObject, '.stellartomlrc.json', '[]');
    await expect(loadConfigFromDir(notObject)).resolves.toBeNull();
  });
});

describe('workspace discovery', () => {
  it('discovers npm workspaces, sub-files, root files, excludes negated and gitignored paths, and merges overrides', async () => {
    const root = await tempDir();
    await write(root, 'package.json', JSON.stringify({ workspaces: ['packages/*'] }));
    await write(root, 'stellar.toml', 'VERSION = "2.7.0"\n');
    await write(root, '.gitignore', 'packages/ignored/\n');
    await write(root, '.stellartomlrc.json', JSON.stringify({ strict: true, rules: { a: 'off' } }));
    await write(root, 'packages/web/package.json', JSON.stringify({ name: '@acme/web' }));
    await write(
      root,
      'packages/web/.stellartomlrc.json',
      JSON.stringify({ strict: false, rules: { b: 'error' } }),
    );
    const webMain = await write(root, 'packages/web/stellar.toml', 'VERSION = "2.7.0"\n');
    const webSub = await write(root, 'packages/web/alt.stellar.toml', 'VERSION = "2.7.0"\n');
    const rustMain = await write(root, 'packages/rust/stellar.toml', 'VERSION = "2.7.0"\n');
    await write(root, 'packages/rust/package.json', JSON.stringify({ description: 'no name' }));
    await write(root, 'packages/rust/Cargo.toml', '[package]\nname = "rust-core"\n');
    await write(root, 'packages/dir/stellar.toml', 'VERSION = "2.7.0"\n');
    await write(root, 'packages/dir/package.json', '[]');
    await write(root, 'packages/dir/Cargo.toml', '[package]\nversion = "1.0.0"\n');
    await write(root, 'packages/broken/stellar.toml', 'VERSION = "2.7.0"\n');
    await write(root, 'packages/broken/package.json', 'not json');
    await write(root, 'packages/broken/Cargo.toml', 'not toml');
    await write(root, 'packages/ignored/stellar.toml', 'VERSION = "2.7.0"\n');

    const result = await discoverWorkspaces({ root });
    expect(result.manifestType).toBe('npm');
    expect(result.memberGlobs).toEqual(['packages/*']);
    expect(result.packages.map((pkg) => pkg.name)).toEqual([
      'broken',
      'dir',
      'rust-core',
      '@acme/web',
    ]);
    expect(result.allTomlFiles).toEqual(
      [
        join(root, 'stellar.toml'),
        join(root, 'packages/broken/stellar.toml'),
        join(root, 'packages/dir/stellar.toml'),
        join(root, 'packages/rust/stellar.toml'),
        webMain,
        webSub,
      ].sort(),
    );
    expect(result.allTomlFiles).not.toContain(join(root, 'packages/ignored/stellar.toml'));

    const web = result.packages.find((pkg) => pkg.name === '@acme/web');
    expect(web?.config).toEqual({ strict: false, rules: { a: 'off', b: 'error' } });
    expect(web?.tomlFiles).toEqual([webMain, webSub].sort());
    expect(result.packages.find((pkg) => pkg.name === 'rust-core')?.tomlFiles).toEqual([rustMain]);
  });

  it('discovers pnpm workspaces and excludes negated member patterns', async () => {
    const root = await tempDir();
    await write(
      root,
      'pnpm-workspace.yaml',
      "packages:\n  - 'packages/*'\n  - '!packages/excluded/**'\n",
    );
    await write(root, 'packages/a/package.json', JSON.stringify({ name: 'pkg-a' }));
    await write(root, 'packages/a/stellar.toml', 'VERSION = "2.7.0"\n');
    await write(root, 'packages/excluded/package.json', JSON.stringify({ name: 'pkg-x' }));
    await write(root, 'packages/excluded/stellar.toml', 'VERSION = "2.7.0"\n');

    const result = await discoverWorkspaces({ root });
    expect(result.manifestType).toBe('pnpm');
    expect(result.packages.map((pkg) => pkg.name)).toEqual(['pkg-a']);
    expect(result.allTomlFiles).toEqual([join(root, 'packages/a/stellar.toml')]);
  });

  it('discovers Cargo workspaces', async () => {
    const root = await tempDir();
    await write(root, 'Cargo.toml', '[workspace]\nmembers = ["crates/*"]\n');
    await write(root, 'crates/core/Cargo.toml', '[package]\nname = "core"\n');
    await write(root, 'crates/core/stellar.toml', 'VERSION = "2.7.0"\n');

    const result = await discoverWorkspaces({ root });
    expect(result.manifestType).toBe('cargo');
    expect(result.packages).toHaveLength(1);
    expect(result.packages[0]?.name).toBe('core');
    expect(result.packages[0]?.relativePath).toBe('crates/core');
    expect(result.packages[0]?.root).toBe(root);
  });

  it('handles no manifest, filters packages, maxDepth, gitignore opt-out, and symlink cycles', async () => {
    const empty = await tempDir();
    const rootToml = await write(empty, 'stellar.toml', 'VERSION = "2.7.0"\n');
    const none = await discoverWorkspaces({ root: empty });
    expect(none.manifestType).toBe('none');
    expect(none.packages).toEqual([]);
    expect(none.allTomlFiles).toEqual([rootToml]);

    const root = await tempDir();
    await write(root, 'package.json', JSON.stringify({ workspaces: ['packages/*'] }));
    await write(root, '.gitignore', 'packages/ignored/\n');
    await write(root, 'packages/alpha/package.json', JSON.stringify({ name: 'pkg-alpha' }));
    await write(root, 'packages/alpha/stellar.toml', 'VERSION = "2.7.0"\n');
    const nested = await write(root, 'packages/alpha/nested/stellar.toml', 'VERSION = "2.7.0"\n');
    await write(root, 'packages/alpha/package.json', JSON.stringify({ name: 'pkg-alpha' }));
    await write(root, 'packages/beta/package.json', JSON.stringify({ name: 'pkg-beta' }));
    await write(root, 'packages/beta/stellar.toml', 'VERSION = "2.7.0"\n');
    await write(root, 'packages/ignored/package.json', JSON.stringify({ name: 'pkg-ignored' }));
    await write(root, 'packages/ignored/stellar.toml', 'VERSION = "2.7.0"\n');

    const filtered = await discoverWorkspaces({ root, filter: 'beta' });
    expect(filtered.packages.map((pkg) => pkg.name)).toEqual(['pkg-beta']);
    expect(filtered.allTomlFiles).toEqual([join(root, 'packages/beta/stellar.toml')]);

    const shallow = await discoverWorkspaces({ root, filter: 'pkg-alpha', maxDepth: 0 });
    expect(shallow.packages[0]?.tomlFiles).toEqual([join(root, 'packages/alpha/stellar.toml')]);
    expect(shallow.packages[0]?.tomlFiles).not.toContain(nested);

    const noIgnore = await discoverWorkspaces({ root, respectGitignore: false });
    expect(noIgnore.packages.map((pkg) => pkg.name)).toContain('pkg-ignored');

    const loopRoot = await tempDir();
    await write(loopRoot, 'package.json', JSON.stringify({ workspaces: ['packages/*'] }));
    await write(loopRoot, 'packages/a/package.json', JSON.stringify({ name: 'pkg-a' }));
    await write(loopRoot, 'packages/a/stellar.toml', 'VERSION = "2.7.0"\n');
    const linked = await makeDirLink(loopRoot, join(loopRoot, 'packages', 'a', 'loop'));
    if (linked) {
      const looped = await discoverWorkspaces({ root: loopRoot });
      expect(looped.symlinkCycles).toContain(join(loopRoot, 'packages', 'a', 'loop'));
    }
  });
});

describe('workspace filtering, formatting, and facade', () => {
  const packages = [
    {
      name: 'pkg-a',
      path: '/root/packages/a',
      root: '/root',
      relativePath: 'packages/a',
      tomlFiles: ['/root/packages/a/stellar.toml'],
      config: { rules: {} },
    },
    {
      name: 'pkg-alpha',
      path: '/root/packages/alpha',
      root: '/root',
      relativePath: 'packages/alpha',
      tomlFiles: [],
    },
  ];

  it('filters by exact name, partial name, relative path, empty filter, and no match', () => {
    expect(filterWorkspaces(packages, 'pkg-a').map((pkg) => pkg.name)).toEqual(['pkg-a']);
    expect(filterWorkspaces(packages, 'alpha').map((pkg) => pkg.name)).toEqual(['pkg-alpha']);
    expect(filterWorkspaces(packages, 'packages/alpha').map((pkg) => pkg.name)).toEqual([
      'pkg-alpha',
    ]);
    expect(filterWorkspaces(packages, '   ')).toEqual(packages);
    expect(filterWorkspaces(packages, 'missing')).toEqual([]);
  });

  it('formats summary tables with singular, plural, zero, config, and cycle details', () => {
    const zero = formatWorkspaceSummaryTable({
      root: '/root',
      manifestType: 'none',
      memberGlobs: [],
      packages: [],
      allTomlFiles: [],
      symlinkCycles: [],
    });
    expect(zero).toContain('Workspace Summary (none)');
    expect(zero).toContain('Total: 0 packages, 0 toml files');
    expect(zero).not.toContain('symlink cycle');

    const one = formatWorkspaceSummaryTable({
      root: '/root',
      manifestType: 'npm',
      memberGlobs: ['packages/*'],
      packages: [packages[0]!],
      allTomlFiles: ['/root/packages/a/stellar.toml'],
      symlinkCycles: ['/root/loop'],
    });
    expect(one).toContain('pkg-a');
    expect(one).toContain('Total: 1 package, 1 toml file');
    expect(one).toContain('Warning: 1 symlink cycle(s) detected');
    expect(one).toContain('yes');

    const two = formatWorkspaceSummaryTable({
      root: '/root',
      manifestType: 'npm',
      memberGlobs: ['packages/*'],
      packages,
      allTomlFiles: ['/root/packages/a/stellar.toml'],
      symlinkCycles: [],
    });
    expect(two).toContain('pkg-alpha');
    expect(two).toContain('Total: 2 packages, 1 toml file');
    expect(two).toContain('no');
  });

  it('exposes every discovery stage through MonorepoWorkspaceDiscovery', async () => {
    const root = await tempDir();
    await write(root, 'package.json', JSON.stringify({ workspaces: ['packages/*'] }));
    await write(root, 'packages/a/package.json', JSON.stringify({ name: 'pkg-a' }));
    await write(root, 'packages/a/stellar.toml', 'VERSION = "2.7.0"\n');

    const fromString = new MonorepoWorkspaceDiscovery(root);
    const result = await fromString.discover();
    expect(result.packages[0]?.name).toBe('pkg-a');

    const fromObject = new MonorepoWorkspaceDiscovery({ root });
    expect((await fromObject.discover({ filter: 'pkg-a' })).packages).toHaveLength(1);
    expect((await fromObject.discover({ filter: 'none' })).packages).toEqual([]);

    const facade = fromObject as MonorepoWorkspaceDiscovery;
    await expect(facade.parsePnpmWorkspace(root)).resolves.toEqual([]);
    await expect(facade.parsePackageJsonWorkspaces(root)).resolves.toEqual(['packages/*']);
    await expect(facade.parseCargoWorkspace(root)).resolves.toEqual([]);
    await expect(facade.detectWorkspaceManifest(root)).resolves.toBe('npm');
    await expect(facade.findWorkspaceRoot(join(root, 'packages', 'a'))).resolves.toEqual({
      root,
      manifestType: 'npm',
    });
    await expect(facade.getWorkspaceMemberGlobs(root)).resolves.toEqual({
      type: 'npm',
      globs: ['packages/*'],
    });
    await expect(facade.expandWorkspaceGlobs(root, ['packages/*'])).resolves.toEqual([
      join(root, 'packages', 'a'),
    ]);
    await expect(facade.walkWithSymlinkProtection(join(root, 'packages', 'a'))).resolves.toEqual({
      files: [join(root, 'packages', 'a', 'stellar.toml')],
      cycles: [],
    });
    await expect(
      facade.walkWithSymlinkProtection(join(root, 'packages', 'a'), ['*.toml'], { maxDepth: 0 }),
    ).resolves.toEqual({
      files: [join(root, 'packages', 'a', 'stellar.toml')],
      cycles: [],
    });
    await expect(
      facade.mergeConfig({ rules: { a: 'off' } }, { rules: { a: 'error' } }),
    ).resolves.toEqual({
      rules: { a: 'error' },
    });
    await expect(facade.loadConfigFromDir(root)).resolves.toBeNull();
    expect(facade.filterWorkspaces(packages, 'pkg-a').map((pkg) => pkg.name)).toEqual(['pkg-a']);
    expect(facade.formatSummary(result)).toContain('Workspace Summary');

    const discovered = await fromString.discover({ root });
    expect(discovered.root).toBe(root);
    const single = new MonorepoWorkspaceDiscovery();
    expect((await single.discover(root)).packages[0]?.name).toBe('pkg-a');
    const previousCwd = process.cwd();
    try {
      process.chdir(root);
      const discoveredFromCwd = await discoverWorkspaces();
      expect(await realpath(discoveredFromCwd.root)).toBe(await realpath(root));
    } finally {
      process.chdir(previousCwd);
    }
    expect(basename(result.root)).toBeTruthy();
    await expect(readFile(join(root, 'packages', 'a', 'stellar.toml'), 'utf8')).resolves.toContain(
      'VERSION',
    );
  });
});
