import { afterEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { gzipSync } from 'node:zlib';
import {
  ReproducibleBuildVerifier,
  digestArtifactContent,
  manifestFromTarball,
  normalizeArtifactPath,
  normalizeLineEndings,
  parseReferenceManifest,
  renderReproducibleReport,
  verifyReproducibleBuild,
  type ReferenceManifest,
  type ReproducibleBuildReport,
} from '../src/supply-chain/reproducibleBuildVerifier.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'stellar-repro-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

function textHash(content: string): string {
  return createHash('sha256').update(content.replace(/\r\n?/g, '\n')).digest('hex');
}

function rawHash(content: Uint8Array): string {
  return createHash('sha256').update(content).digest('hex');
}

async function writeTree(root: string, files: Record<string, string | Uint8Array>): Promise<void> {
  for (const [path, content] of Object.entries(files)) {
    const fullPath = join(root, ...path.split('/'));
    await mkdir(dirname(fullPath), { recursive: true });
    await writeFile(fullPath, content);
  }
}

function manifestFor(files: Record<string, string | Uint8Array>): ReferenceManifest {
  return {
    files: Object.entries(files).map(([path, content]) => ({
      path,
      sha256: typeof content === 'string' ? textHash(content) : rawHash(content),
    })),
  };
}

function tarHeader(input: {
  name: string;
  size?: number;
  type?: string;
  prefix?: string;
}): Uint8Array {
  const header = new Uint8Array(512);
  const put = (text: string, offset: number): void => {
    header.set(Buffer.from(text, 'utf8'), offset);
  };
  put(input.name, 0);
  put('0000644\0', 100);
  put('0000000\0', 108);
  put('0000000\0', 116);
  put(`${(input.size ?? 0).toString(8).padStart(11, '0')}\0`, 124);
  put('00000000000\0', 136);
  put('        ', 148);
  put(input.type ?? '0', 156);
  put('ustar\0', 257);
  put('00', 263);
  if (input.prefix !== undefined) put(input.prefix, 345);
  let checksum = 0;
  for (const byte of header) checksum += byte;
  put(`${checksum.toString(8).padStart(6, '0')}\0 `, 148);
  return header;
}

function buildTar(
  entries: Array<{
    name: string;
    content?: string | Uint8Array;
    type?: string;
    prefix?: string;
  }>,
  trailingZeros = true,
): Uint8Array {
  const chunks: Uint8Array[] = [];
  for (const entry of entries) {
    const content =
      entry.content === undefined
        ? new Uint8Array()
        : typeof entry.content === 'string'
          ? new TextEncoder().encode(entry.content)
          : entry.content;
    chunks.push(
      tarHeader({
        name: entry.name,
        size: content.length,
        ...(entry.type !== undefined ? { type: entry.type } : {}),
        ...(entry.prefix !== undefined ? { prefix: entry.prefix } : {}),
      }),
    );
    if (content.length > 0) {
      chunks.push(content);
      const padding = (512 - (content.length % 512)) % 512;
      if (padding > 0) chunks.push(new Uint8Array(padding));
    }
  }
  if (trailingZeros) chunks.push(new Uint8Array(1024));
  return Buffer.concat(chunks);
}

describe('reproducible build helpers', () => {
  it('normalizes POSIX/Windows paths and rejects traversal or absolute paths', () => {
    expect(normalizeArtifactPath('dist\\nested//index.js')).toBe('dist/nested/index.js');
    expect(normalizeArtifactPath('././dist/index.js')).toBe('dist/index.js');
    expect(normalizeArtifactPath('package/dist/index.js', true)).toBe('dist/index.js');
    expect(normalizeArtifactPath('dist/index.js', true)).toBe('dist/index.js');
    expect(normalizeArtifactPath('package', true)).toBeUndefined();
    expect(normalizeArtifactPath('')).toBeUndefined();
    expect(normalizeArtifactPath('   ')).toBeUndefined();
    expect(normalizeArtifactPath('.')).toBeUndefined();
    expect(normalizeArtifactPath('/absolute/index.js')).toBeUndefined();
    expect(normalizeArtifactPath('C:/Users/dev/index.js')).toBeUndefined();
    expect(normalizeArtifactPath('..\\escape\\index.js')).toBeUndefined();
  });

  it('normalizes CRLF, lone CR and trailing CR line endings to LF', () => {
    const input = new TextEncoder().encode('a\r\nb\rc\nd\r');
    expect(new TextDecoder().decode(normalizeLineEndings(input))).toBe('a\nb\nc\nd\n');
    const binary = new Uint8Array([0x61, 0x0d, 0x0a, 0x00, 0x0d, 0x0a]);
    expect(digestArtifactContent(binary)).toBe(rawHash(binary));
    expect(digestArtifactContent(new TextEncoder().encode('a\r\nb\r'))).toBe(textHash('a\nb\n'));
  });

  it('parses array-style and map-style manifests and validates malformed inputs', () => {
    const shaA = 'a'.repeat(64);
    const shaB = 'B'.repeat(64);
    const arrayManifest = parseReferenceManifest(
      JSON.stringify({
        files: [
          { path: 'z\\last.js', sha256: shaA.toUpperCase() },
          { path: './first.js', sha256: shaB },
        ],
      }),
    );
    expect(arrayManifest.files).toEqual([
      { path: 'first.js', sha256: 'b'.repeat(64) },
      { path: 'z/last.js', sha256: shaA },
    ]);

    const mapManifest = parseReferenceManifest({
      files: {
        'package/dist/index.js': shaA,
        'nested/file.js': { sha256: shaB },
      },
    });
    expect(mapManifest.files).toEqual([
      { path: 'dist/index.js', sha256: shaA },
      { path: 'nested/file.js', sha256: 'b'.repeat(64) },
    ]);

    const invalidInputs: Array<[unknown, RegExp]> = [
      ['{', /not valid JSON/],
      ['null', /must be a JSON object/],
      [{ files: 'nope' }, /must be an array or an object/],
      [{ files: [null] }, /entries must be objects/],
      [{ files: [{ path: 42, sha256: shaA }] }, /path must be a string/],
      [{ files: [{ path: '/abs.js', sha256: shaA }] }, /invalid path/],
      [
        {
          files: [
            { path: 'a.js', sha256: shaA },
            { path: './a.js', sha256: shaB },
          ],
        },
        /duplicate path/,
      ],
      [{ files: [{ path: 'a.js', sha256: 'nope' }] }, /invalid SHA-256 digest/],
      [{ files: { 'a.js': { sha256: 42 } } }, /invalid SHA-256 digest/],
    ];
    for (const [input, pattern] of invalidInputs) {
      expect(() => parseReferenceManifest(input)).toThrow(pattern);
    }
  });
});

describe('ReproducibleBuildVerifier parity checks', () => {
  it('accepts an exact reproducible build with normalized paths, line endings and binary files', async () => {
    const root = await makeTempDir();
    const indexJs = 'export const answer = 42;\nconsole.log(answer);\n';
    const nestedJson = '{\n  "ok": true\n}\n';
    const crlfJs = 'const x = 1;\r\nconst y = 2;\r\n';
    const binary = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x00, 0x0d, 0x0a]);
    const cleanMap = JSON.stringify({
      version: 3,
      sourceRoot: 'src',
      sources: ['../src/index.ts', 42],
      sourcesContent: ['export {};\n'],
    });
    await writeTree(root, {
      'index.js': indexJs,
      'nested/data.json': nestedJson,
      'crlf.js': crlfJs,
      'binary.bin': binary,
      'source/clean.js.map': cleanMap,
    });

    const manifest: ReferenceManifest = {
      files: [
        { path: 'index.js', sha256: textHash(indexJs) },
        { path: 'nested\\data.json', sha256: textHash(nestedJson) },
        { path: './crlf.js', sha256: textHash('const x = 1;\nconst y = 2;\n') },
        { path: 'binary.bin', sha256: rawHash(binary) },
        { path: 'source\\clean.js.map', sha256: textHash(cleanMap) },
      ],
    };

    const report = await new ReproducibleBuildVerifier({
      localDir: root,
      manifest,
    }).verify();
    expect(report.ok).toBe(true);
    expect(report.findings).toEqual([]);
    expect(report.files.map((file) => [file.path, file.status])).toEqual([
      ['binary.bin', 'match'],
      ['crlf.js', 'match'],
      ['index.js', 'match'],
      ['nested/data.json', 'match'],
      ['source/clean.js.map', 'match'],
    ]);
    expect(report.summary).toContain('Reproducible build verified: 5 file(s)');
    const rendered = renderReproducibleReport(report);
    expect(rendered).toContain('[match] index.js sha256=');
    expect(rendered).toContain('No reproducibility issues found.');
    expect(rendered).toContain('Result: pass');
  });

  it('detects injected extra files, missing files and modified payload hashes with clear diffs', async () => {
    const root = await makeTempDir();
    const original = 'console.log("original");\n';
    const tampered = 'console.log("tampered");\n';
    const matched = 'export const ok = true;\n';
    const extra = '// injected backdoor\n';
    await writeTree(root, {
      'index.js': tampered,
      'extra.js': extra,
      'matched.js': matched,
    });
    const manifest: ReferenceManifest = {
      files: [
        { path: 'index.js', sha256: textHash(original) },
        { path: 'matched.js', sha256: textHash(matched) },
        { path: 'aaa-missing.js', sha256: textHash('missing\n') },
      ],
    };
    const report = await verifyReproducibleBuild({ localDir: root, manifest });

    expect(report.ok).toBe(false);
    expect(report.files.map((file) => [file.path, file.status])).toEqual([
      ['aaa-missing.js', 'missing'],
      ['extra.js', 'extra'],
      ['index.js', 'mismatch'],
      ['matched.js', 'match'],
    ]);
    const mismatch = report.findings.find(
      (finding) => finding.code === 'reproducible/hash-mismatch',
    );
    expect(mismatch?.file).toBe('index.js');
    expect(mismatch?.expected).toBe(textHash(original));
    expect(mismatch?.actual).toBe(textHash(tampered));
    expect(mismatch?.message).toContain(textHash(original));
    expect(mismatch?.message).toContain(textHash(tampered));

    const extraFinding = report.findings.find(
      (finding) => finding.code === 'reproducible/extra-file',
    );
    expect(extraFinding?.file).toBe('extra.js');
    expect(extraFinding?.actual).toBe(textHash(extra));
    expect(extraFinding?.message).toContain('missing from the reference manifest');

    const missingFinding = report.findings.find(
      (finding) => finding.code === 'reproducible/missing-file',
    );
    expect(missingFinding?.file).toBe('aaa-missing.js');
    expect(missingFinding?.expected).toBe(textHash('missing\n'));
    expect(missingFinding?.message).toContain('is missing from the local build');
    expect(report.summary).toContain('3 reproducibility finding(s)');

    const rendered = renderReproducibleReport(report);
    expect(rendered).toContain('[missing] aaa-missing.js expected=');
    expect(rendered).toContain('[extra] extra.js actual=');
    expect(rendered).toContain('[mismatch] index.js expected=');
    expect(rendered).toContain('[match] matched.js sha256=');
    expect(rendered).toContain('[error] reproducible/hash-mismatch (index.js):');
    expect(rendered).toContain('Result: fail');
  });

  it('flags embedded build timestamps and absolute developer paths line by line', async () => {
    const root = await makeTempDir();
    const bundle = [
      'const clean = true;',
      'const buildTimestamp = "2026-12-20T02:19:00.000Z";',
      'const buildTime = 1766197140000;',
      'const winPath = "C:\\Users\\dev\\project\\dist\\index.js";',
      'const posixPath = "/Users/dev/project/src/index.js";',
      'const ciPath = "/home/runner/work/pkg/index.js";',
      'const fileUri = "file:///C:/Users/dev/project/index.js";',
    ].join('\n');
    await writeTree(root, { 'bundle.js': bundle });
    const manifest: ReferenceManifest = {
      files: [{ path: 'bundle.js', sha256: textHash(bundle) }],
    };
    const report = await verifyReproducibleBuild({ localDir: root, manifest });

    expect(report.ok).toBe(false);
    const timestamps = report.findings.filter(
      (finding) => finding.code === 'reproducible/build-timestamp',
    );
    expect(timestamps.map((finding) => finding.line)).toEqual([2, 3]);
    expect(timestamps[0]?.file).toBe('bundle.js');
    expect(timestamps[0]?.value).toBe('2026-12-20T02:19:00.000Z');

    const absolutePaths = report.findings.filter(
      (finding) => finding.code === 'reproducible/absolute-path',
    );
    expect(absolutePaths.map((finding) => finding.line)).toEqual([4, 5, 6, 7]);
    expect(absolutePaths[0]?.message).toContain('C:\\Users\\dev\\project\\dist\\index.js');
    expect(absolutePaths[1]?.message).toContain('/Users/dev/project/src/index.js');
    expect(absolutePaths[2]?.message).toContain('/home/runner/work/pkg/index.js');

    const rendered = renderReproducibleReport(report);
    expect(rendered).toContain('[error] reproducible/build-timestamp (bundle.js:2):');
    expect(rendered).toContain('[error] reproducible/absolute-path (bundle.js:4):');
  });

  it('flags volatile source-map paths, sourceRoots and invalid source maps', async () => {
    const root = await makeTempDir();
    const volatileMap = JSON.stringify({
      version: 3,
      sourceRoot: '/home/dev/build',
      sources: [
        'src/clean.ts',
        42,
        '/abs/src/index.ts',
        'C:\\dev\\src\\index.ts',
        'file:///C:/dev/project/src/index.ts',
        'webpack:///Users/dev/project/src/index.ts',
      ],
    });
    const brokenMap = 'not json';
    const arrayMap = '[]';
    const noSourcesMap = JSON.stringify({ version: 3, sourceRoot: 42, sources: 'none' });
    await writeTree(root, {
      'volatile.js.map': volatileMap,
      'broken.js.map': brokenMap,
      'array.js.map': arrayMap,
      'nosources.js.map': noSourcesMap,
    });
    const manifest = manifestFor({
      'volatile.js.map': volatileMap,
      'broken.js.map': brokenMap,
      'array.js.map': arrayMap,
      'nosources.js.map': noSourcesMap,
    });
    const report = await verifyReproducibleBuild({ localDir: root, manifest });

    expect(report.ok).toBe(false);
    const sourceMapFindings = report.findings.filter(
      (finding) => finding.code === 'reproducible/source-map-path',
    );
    expect(sourceMapFindings).toHaveLength(5);
    expect(sourceMapFindings.map((finding) => finding.value)).toEqual([
      '/home/dev/build',
      '/abs/src/index.ts',
      'C:\\dev\\src\\index.ts',
      'file:///C:/dev/project/src/index.ts',
      'webpack:///Users/dev/project/src/index.ts',
    ]);
    const invalidMaps = report.findings.filter(
      (finding) => finding.code === 'reproducible/invalid-source-map',
    );
    expect(invalidMaps.map((finding) => finding.file)).toEqual(['array.js.map', 'broken.js.map']);
    expect(invalidMaps[1]?.message).toContain('not valid JSON');
    expect(report.findings.some((finding) => finding.file === 'nosources.js.map')).toBe(false);
  });
});

describe('ReproducibleBuildVerifier tarball support', () => {
  it('compares local artifacts against an unpacked npm tarball buffer', async () => {
    const root = await makeTempDir();
    const indexJs = 'export const cli = true;\n';
    const deepJs = 'export const deep = 1;\n';
    const crlfJs = 'const a = 1;\r\nconst b = 2;\r\n';
    await writeTree(root, {
      'dist/index.js': indexJs,
      'dist/nested/deep.js': deepJs,
      'dist/crlf.js': 'const a = 1;\nconst b = 2;\n',
    });
    const tar = buildTar([
      { name: 'package/', type: '5' },
      { name: 'package/dist/index.js', content: indexJs },
      {
        name: 'deep.js',
        prefix: 'package/dist/nested',
        content: deepJs,
        type: '\0',
      },
      { name: 'package/dist/crlf.js', content: crlfJs },
    ]);
    const tarball = new Uint8Array(gzipSync(tar));
    const manifest = manifestFromTarball(tarball);
    expect(manifest.files.map((file) => file.path)).toEqual([
      'dist/crlf.js',
      'dist/index.js',
      'dist/nested/deep.js',
    ]);

    const report = await verifyReproducibleBuild({ localDir: root, tarball });
    expect(report.ok).toBe(true);
    expect(report.findings).toEqual([]);
    expect(report.files.every((file) => file.status === 'match')).toBe(true);
  });

  it('handles tarballs without trailing zero blocks and reports tampered files', async () => {
    const root = await makeTempDir();
    await writeTree(root, { 'dist/index.js': 'tampered\n' });
    const tar = buildTar([{ name: 'package/dist/index.js', content: 'original\n' }], false);
    const report = await verifyReproducibleBuild({
      localDir: root,
      tarball: new Uint8Array(gzipSync(tar)),
    });
    expect(report.ok).toBe(false);
    expect(report.findings[0]?.code).toBe('reproducible/hash-mismatch');
    expect(report.files[0]).toMatchObject({
      path: 'dist/index.js',
      status: 'mismatch',
      referenceSha256: textHash('original\n'),
      localSha256: textHash('tampered\n'),
    });
  });

  it('rejects invalid gzip data, truncated archives and traversal paths', async () => {
    const root = await makeTempDir();
    await writeTree(root, { 'dist/index.js': 'clean\n' });

    const badGzip = await verifyReproducibleBuild({
      localDir: root,
      tarball: new Uint8Array([1, 2, 3]),
    });
    expect(badGzip.ok).toBe(false);
    expect(badGzip.findings.map((finding) => finding.code)).toContain(
      'reproducible/tarball-invalid',
    );

    const truncatedHeader = tarHeader({ name: 'package/dist/big.js', size: 1000 });
    const truncated = new Uint8Array(
      gzipSync(Buffer.concat([truncatedHeader, new Uint8Array(10)])),
    );
    const truncatedReport = await verifyReproducibleBuild({ localDir: root, tarball: truncated });
    expect(truncatedReport.findings[0]?.message).toContain('truncated');

    const traversal = new Uint8Array(
      gzipSync(buildTar([{ name: 'package/../evil.js', content: 'boom\n' }], false)),
    );
    const traversalReport = await verifyReproducibleBuild({ localDir: root, tarball: traversal });
    expect(traversalReport.findings[0]?.message).toContain('invalid path');
  });
});

describe('ReproducibleBuildVerifier error handling and rendering', () => {
  it('reports missing references, invalid manifests and unreadable local directories', async () => {
    const root = await makeTempDir();
    await writeTree(root, { 'index.js': 'clean\n' });

    const missing = await verifyReproducibleBuild({ localDir: root });
    expect(missing.ok).toBe(false);
    expect(missing.findings[0]?.code).toBe('reproducible/missing-reference');
    expect(missing.files).toEqual([]);
    expect(renderReproducibleReport(missing)).toContain(
      '[error] reproducible/missing-reference: Provide a reference',
    );

    const invalid = await verifyReproducibleBuild({ localDir: root, manifest: '{bad json' });
    expect(invalid.findings[0]?.code).toBe('reproducible/invalid-manifest');
    expect(invalid.findings[0]?.message).toContain('not valid JSON');

    const unreadable = await verifyReproducibleBuild({
      localDir: join(root, 'does-not-exist'),
      manifest: manifestFor({ 'index.js': 'clean\n' }),
    });
    const codes = unreadable.findings.map((finding) => finding.code);
    expect(codes).toContain('reproducible/local-unreadable');
    expect(codes).toContain('reproducible/missing-file');
    expect(unreadable.ok).toBe(false);

    const tarballWins = await verifyReproducibleBuild({
      localDir: root,
      manifest: manifestFor({ 'index.js': 'clean\n' }),
      tarball: new Uint8Array(
        gzipSync(buildTar([{ name: 'package/index.js', content: 'clean\n' }])),
      ),
    });
    expect(tarballWins.ok).toBe(true);
  });

  it('renders all file statuses and findings with and without file locations', () => {
    const report: ReproducibleBuildReport = {
      ok: false,
      localDir: 'dist',
      files: [
        { path: 'a.js', status: 'match', localSha256: 'aaa', referenceSha256: 'aaa' },
        {
          path: 'b.js',
          status: 'mismatch',
          localSha256: 'bbb',
          referenceSha256: 'ccc',
        },
        { path: 'c.js', status: 'extra', localSha256: 'ddd' },
        { path: 'd.js', status: 'missing', referenceSha256: 'eee' },
      ],
      findings: [
        {
          code: 'reproducible/hash-mismatch',
          severity: 'error',
          message: 'hash mismatch',
          file: 'b.js',
          line: 3,
        },
        {
          code: 'reproducible/missing-reference',
          severity: 'error',
          message: 'no reference',
        },
      ],
      summary: 'failed',
    };
    const rendered = renderReproducibleReport(report);
    expect(rendered).toContain('[match] a.js sha256=aaa');
    expect(rendered).toContain('[mismatch] b.js expected=ccc actual=bbb');
    expect(rendered).toContain('[extra] c.js actual=ddd');
    expect(rendered).toContain('[missing] d.js expected=eee');
    expect(rendered).toContain('(b.js:3)');
    expect(rendered).toContain('[error] reproducible/missing-reference: no reference');
    expect(rendered).toContain('Result: fail');
  });

  it('handles empty passing render reports and non-file findings', () => {
    const passing: ReproducibleBuildReport = {
      ok: true,
      localDir: 'dist',
      files: [],
      findings: [],
      summary: 'ok',
    };
    const rendered = renderReproducibleReport(passing);
    expect(rendered).toContain('Files compared: 0');
    expect(rendered).toContain('No reproducibility issues found.');
    expect(rendered).toContain('Result: pass');
  });
});
