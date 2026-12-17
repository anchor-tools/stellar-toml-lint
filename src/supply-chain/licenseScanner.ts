/**
 * SPDX license-compliance scanner for npm dependency trees.
 *
 * Anchors embed this linter, and third-party rule packs, inside proprietary
 * compliance platforms. One AGPL package four levels down is enough to breach
 * their legal policy, so every installed package is evaluated, not only the
 * direct dependencies.
 *
 * An SPDX expression is a small boolean language, and the two operators pull in
 * opposite directions: `AND` obliges the user to satisfy every license, so the
 * worst verdict wins, while `OR` lets the user choose, so the best one does.
 * That is why `MIT OR GPL-3.0` passes a permissive-only policy.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { printable } from './printable.js';
import { SPDX_EXCEPTIONS, SPDX_LICENSES } from './spdxLicenses.js';

/** A parsed SPDX expression. `and`/`or` are n-ary so long chains stay flat. */
export type SpdxNode =
  | { type: 'license'; id: string; plus: boolean; exception?: string }
  | { type: 'and' | 'or'; children: SpdxNode[] };

/** Raised when a string is not a valid SPDX license expression. */
export class SpdxSyntaxError extends Error {
  constructor(
    message: string,
    /** 0-based offset of the offending token. */
    readonly offset: number,
  ) {
    super(message);
    this.name = 'SpdxSyntaxError';
  }
}

export type LicenseVerdict = 'allow' | 'review' | 'deny';

/** Which licenses are acceptable. Entries are SPDX ids, `ID WITH exception`, or `PREFIX*`. */
export interface LicensePolicy {
  name: string;
  allow: string[];
  review: string[];
  deny: string[];
  /** Verdict for a valid license that no list mentions. */
  unlisted: LicenseVerdict;
  /** Verdict for a missing license or a string that is not SPDX. */
  unknown: LicenseVerdict;
  /** Packages cleared by hand: `name` or `name@version` mapped to the reason. */
  waivers: Record<string, string>;
}

export type LicenseFindingKind =
  'missing-license' | 'unlicensed' | 'invalid-expression' | 'strong-copyleft' | 'policy-violation';

export interface LicenseFinding {
  kind: LicenseFindingKind;
  verdict: 'review' | 'deny';
  package: string;
  version: string;
  /** The declared license, or an empty string when there is none. */
  license: string;
  /** Install location, e.g. `node_modules/a/node_modules/b`. */
  location: string;
  /** Shortest chain of packages that pulls this one in, starting at the root. */
  dependencyPath: string[];
  message: string;
}

export interface LicenseReport {
  policy: string;
  scanned: number;
  findings: LicenseFinding[];
  waived: { package: string; version: string; license: string; reason: string }[];
  /** `false` when any package is denied. */
  ok: boolean;
}

export interface LicenseScanOptions {
  /** Directory holding `package-lock.json` and/or `node_modules`. */
  root: string;
  policy: LicensePolicy;
  /** Skip packages needed only for development. */
  omitDev?: boolean;
}

/** Deeper nesting than any real expression; stops a hostile manifest exhausting the stack. */
const MAX_NESTING = 64;

const PERMISSIVE = [
  '0BSD',
  'AFL-2.1',
  'AFL-3.0',
  'Apache-1.1',
  'Apache-2.0',
  'Artistic-2.0',
  'BlueOak-1.0.0',
  'BSD-1-Clause',
  'BSD-2-Clause',
  'BSD-2-Clause-Patent',
  'BSD-3-Clause',
  'BSD-3-Clause-Clear',
  'BSL-1.0',
  'CC-BY-3.0',
  'CC-BY-4.0',
  'CC0-1.0',
  'ISC',
  'MIT',
  'MIT-0',
  'NCSA',
  'PostgreSQL',
  'PSF-2.0',
  'Python-2.0',
  'Unicode-3.0',
  'Unicode-DFS-2016',
  'Unlicense',
  'UPL-1.0',
  'W3C',
  'WTFPL',
  'X11',
  'Zlib',
];
const WEAK_COPYLEFT = ['CDDL-1.0', 'CDDL-1.1', 'CPL-1.0', 'EPL-1.0', 'EPL-2.0', 'MPL-*'];
const RESTRICTED = [
  'AGPL-*',
  'GPL-*',
  'LGPL-*',
  'SSPL-1.0',
  'OSL-*',
  'EUPL-*',
  'BUSL-1.1',
  'Elastic-2.0',
  'CC-BY-NC-*',
  'CC-BY-SA-*',
  'CC-BY-ND-*',
];

/** Built-in policies, selected by name on the command line. */
export const LICENSE_POLICIES: Readonly<Record<string, LicensePolicy>> = {
  /** Attribution-style licenses only; every form of copyleft is refused. */
  permissive: {
    name: 'permissive',
    allow: PERMISSIVE,
    review: [],
    deny: [...RESTRICTED, ...WEAK_COPYLEFT],
    unlisted: 'review',
    unknown: 'deny',
    waivers: {},
  },
  /**
   * Follows the ASF third-party policy: category A is allowed, weak copyleft
   * (category B) needs a look at how it is shipped, category X is refused.
   */
  'apache2-compatible': {
    name: 'apache2-compatible',
    allow: PERMISSIVE,
    review: [
      ...WEAK_COPYLEFT,
      'GPL-2.0 WITH Classpath-exception-2.0',
      'GPL-3.0 WITH Classpath-exception-2.0',
    ],
    deny: [...RESTRICTED, 'BSD-4-Clause', 'JSON'],
    unlisted: 'review',
    unknown: 'deny',
    waivers: {},
  },
};

const STRONG_COPYLEFT = /^(?:A?GPL|SSPL|OSL|EUPL)-/;
const RANK: Record<LicenseVerdict, number> = { allow: 0, review: 1, deny: 2 };
const VERDICTS = Object.keys(RANK) as LicenseVerdict[];

/**
 * Parses an SPDX license expression by recursive descent.
 *
 * Precedence, tightest first: `+`, `WITH`, `AND`, `OR`.
 */
export function parseSpdxExpression(source: string): SpdxNode {
  const tokens = [...source.matchAll(/[()]|[^\s()]+/g)].map((match) => ({
    text: match[0],
    offset: match.index,
  }));
  let position = 0;

  const peek = (): string | undefined => tokens[position]?.text;
  const fail = (message: string): never => {
    throw new SpdxSyntaxError(message, tokens[position]?.offset ?? source.length);
  };
  // SPDX accepts operators in all-uppercase or all-lowercase, never mixed.
  const take = (operator: string): boolean => {
    const token = peek();
    if (token !== operator && token !== operator.toLowerCase()) return false;
    position++;
    return true;
  };

  const chain = (type: 'and' | 'or', operand: () => SpdxNode): SpdxNode => {
    const children = [operand()];
    while (take(type.toUpperCase())) children.push(operand());
    return children.length === 1 ? (children[0] as SpdxNode) : { type, children };
  };

  const license = (): SpdxNode => {
    const token = peek();
    if (token === undefined || /^(?:\)|and|or|with)$/i.test(token)) {
      return fail(`Expected a license identifier but found ${token ?? 'the end of the input'}`);
    }
    const plus = token.endsWith('+');
    const name = plus ? token.slice(0, -1) : token;
    const isReference = /^(?:DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+$/.test(name);
    const id = isReference ? name : SPDX_LICENSES.get(name.toLowerCase());
    if (id === undefined) return fail(`"${token}" is not an SPDX license identifier`);
    position++;
    if (!take('WITH')) return { type: 'license', id, plus };

    const exceptionToken = peek();
    const exception = SPDX_EXCEPTIONS.get((exceptionToken ?? '').toLowerCase());
    if (exception === undefined) {
      return fail(`"${exceptionToken ?? ''}" is not an SPDX license exception`);
    }
    position++;
    return { type: 'license', id, plus, exception };
  };

  const expression = (depth: number): SpdxNode => {
    if (depth > MAX_NESTING) return fail(`Expression nests deeper than ${MAX_NESTING} levels`);
    const primary = (): SpdxNode => {
      if (!take('(')) return license();
      const inner = expression(depth + 1);
      if (!take(')')) return fail('Expected ")"');
      return inner;
    };
    return chain('or', () => chain('and', primary));
  };

  const tree = expression(0);
  if (position < tokens.length) return fail(`Unexpected "${peek()}"`);
  return tree;
}

/**
 * Spellings under which a policy may list a license, most specific first.
 *
 * `GPL-3.0`, `GPL-3.0+` and `GPL-3.0-or-later` name one family, so a bare id in
 * a policy covers every variant while a suffixed one covers only itself.
 */
function spellings(id: string, plus: boolean): string[] {
  const family = id.replace(/(?:-only|-or-later)$/, '');
  // The deprecated bare `GPL-3.0` means `GPL-3.0-only`.
  const exact = SPDX_LICENSES.has(`${id}-only`.toLowerCase()) ? `${id}-only` : id;
  return [...new Set([plus ? `${family}-or-later` : exact, family])];
}

function matches(entry: string, name: string): boolean {
  const pattern = entry.toLowerCase();
  const value = name.toLowerCase();
  if (!pattern.endsWith('*')) return value === pattern;
  // `GPL-*` speaks about licenses. Letting it match `GPL-2.0 WITH x` as well
  // would outrank an entry written for that exact exception.
  return !value.includes(' with ') && value.startsWith(pattern.slice(0, -1));
}

/** Verdict for one license; the strictest list wins among equally specific entries. */
function licenseVerdict(
  node: Extract<SpdxNode, { type: 'license' }>,
  policy: LicensePolicy,
): LicenseVerdict {
  const names = spellings(node.id, node.plus);
  const { exception } = node;
  // An exception only ever adds permissions, so without an entry of its own the
  // license is judged as if the exception were absent.
  const candidates =
    exception === undefined
      ? names
      : [...names.map((name) => `${name} WITH ${exception}`), ...names];
  for (const name of candidates) {
    for (const verdict of ['deny', 'review', 'allow'] as const) {
      if (policy[verdict].some((entry) => matches(entry, name))) return verdict;
    }
  }
  return policy.unlisted;
}

/** Evaluates an expression: the worst verdict across `AND`, the best across `OR`. */
export function evaluateSpdx(
  node: SpdxNode,
  policy: LicensePolicy,
): { verdict: LicenseVerdict; licenses: string[] } {
  if (node.type === 'license') {
    const suffix = node.exception === undefined ? '' : ` WITH ${node.exception}`;
    return {
      verdict: licenseVerdict(node, policy),
      licenses: [`${node.id}${node.plus ? '+' : ''}${suffix}`],
    };
  }
  const results = node.children.map((child) => evaluateSpdx(child, policy));
  const ranks = results.map((result) => RANK[result.verdict]);
  const rank = node.type === 'and' ? Math.max(...ranks) : Math.min(...ranks);
  const deciding = results.filter((result) => RANK[result.verdict] === rank);
  return {
    verdict: VERDICTS[rank] as LicenseVerdict,
    licenses: deciding.flatMap((result) => result.licenses),
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Reads the license a manifest or lockfile entry declares, as one string.
 *
 * Besides the modern string, npm has shipped `license: { type }` and
 * `licenses: [{ type }]`. The array form always meant "at your choice", so it
 * becomes an `OR`.
 */
export function declaredLicense(manifest: Record<string, unknown>): string {
  const read = (value: unknown): string => {
    if (typeof value === 'string') return value.trim();
    if (isRecord(value)) return read(value.type);
    if (!Array.isArray(value)) return '';
    const names = value.map(read).filter((name) => name !== '');
    return names.length > 1 ? names.map((name) => `(${name})`).join(' OR ') : names.join('');
  };
  return read(manifest.license) || read(manifest.licenses);
}

/** Validates an untrusted policy file. Throws one error that lists every problem. */
export function parseLicensePolicy(input: unknown, name = 'custom'): LicensePolicy {
  if (!isRecord(input)) throw new Error('License policy must be a JSON object');
  const errors: string[] = [];
  const known = ['name', 'allow', 'review', 'deny', 'unlisted', 'unknown', 'waivers'];
  for (const key of Object.keys(input)) {
    if (!known.includes(key)) errors.push(`unknown field "${key}"`);
  }

  const list = (key: 'allow' | 'review' | 'deny'): string[] => {
    const value = input[key] ?? [];
    if (!Array.isArray(value) || value.some((entry) => typeof entry !== 'string')) {
      errors.push(`${key} must be an array of SPDX identifiers`);
      return [];
    }
    const entries = value as string[];
    for (const entry of entries) {
      // A typo in a deny list would otherwise silently permit the license.
      if (entry.endsWith('*')) {
        if (![...SPDX_LICENSES.values()].some((id) => matches(entry, id))) {
          errors.push(`${key}: "${entry}" matches no SPDX license`);
        }
        continue;
      }
      try {
        if (parseSpdxExpression(entry).type !== 'license') {
          errors.push(`${key}: "${entry}" must be a single license, not an expression`);
        }
      } catch (error) {
        errors.push(`${key}: ${(error as Error).message}`);
      }
    }
    // `X+` and `X-or-later` are the same grant; keep the one spelling lookups use.
    return entries.map((entry) => entry.trim().replace(/\+(?=\s|$)/, '-or-later'));
  };
  const verdict = (key: 'unlisted' | 'unknown', fallback: LicenseVerdict): LicenseVerdict => {
    const value = input[key] ?? fallback;
    if (VERDICTS.includes(value as LicenseVerdict)) return value as LicenseVerdict;
    errors.push(`${key} must be one of ${VERDICTS.join(', ')}`);
    return fallback;
  };

  const waivers: Record<string, string> = {};
  if (isRecord(input.waivers ?? {})) {
    for (const [key, reason] of Object.entries(input.waivers ?? {})) {
      if (typeof reason === 'string' && reason.trim() !== '') waivers[key] = reason;
      else errors.push(`waivers["${key}"] must give a reason`);
    }
  } else {
    errors.push('waivers must be an object of package names and reasons');
  }

  const policy: LicensePolicy = {
    name: typeof input.name === 'string' ? input.name : name,
    allow: list('allow'),
    review: list('review'),
    deny: list('deny'),
    unlisted: verdict('unlisted', 'review'),
    unknown: verdict('unknown', 'deny'),
    waivers,
  };
  if (errors.length > 0) throw new Error(`Invalid license policy:\n  - ${errors.join('\n  - ')}`);
  return policy;
}

/** One installed package, or the root project under the empty location. */
interface PackageNode {
  location: string;
  name: string;
  version: string;
  license: string;
  dependencies: string[];
  devDependencies: string[];
  /** Set on a symlink: the location it points at. */
  target?: string;
}

function readJson(path: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new Error(`Could not read ${path}: ${(error as Error).message}`, { cause: error });
  }
  if (!isRecord(value)) throw new Error(`${path} must contain a JSON object`);
  return value;
}

/** `false` for the root project, workspaces, and `file:` links. */
function isInstalled(location: string): boolean {
  return location.includes('node_modules/');
}

function toNode(location: string, meta: Record<string, unknown>): PackageNode {
  const names = (key: string): string[] => Object.keys(isRecord(meta[key]) ? meta[key] : {});
  // The folder name, scope included: `node_modules/a/node_modules/@s/b` is `@s/b`.
  const folder = isInstalled(location)
    ? (location.split('node_modules/').at(-1) as string)
    : basename(location);
  return {
    location,
    name: typeof meta.name === 'string' ? meta.name : folder,
    version: typeof meta.version === 'string' ? meta.version : '',
    license: declaredLicense(meta),
    dependencies: [
      ...names('dependencies'),
      ...names('optionalDependencies'),
      ...names('peerDependencies'),
    ],
    devDependencies: names('devDependencies'),
    ...(meta.link === true && typeof meta.resolved === 'string' ? { target: meta.resolved } : {}),
  };
}

/** Reads the packages a v2/v3 lockfile lists, preferring each installed manifest's license. */
function fromLockfile(root: string, lockPath: string): Map<string, PackageNode> {
  const lock = readJson(lockPath);
  if (!isRecord(lock.packages)) {
    throw new Error(
      `${lockPath} has no "packages" map. Only lockfileVersion 2 and 3 are supported; ` +
        'regenerate it with npm 7 or newer.',
    );
  }
  const nodes = new Map<string, PackageNode>();
  for (const [location, meta] of Object.entries(lock.packages)) {
    if (!isRecord(meta)) continue;
    const node = toNode(location, meta);
    const manifestPath = join(root, location, 'package.json');
    if (location !== '' && node.target === undefined && existsSync(manifestPath)) {
      const manifest = readJson(manifestPath);
      // A different version is a stale install and says nothing about the lock.
      if (manifest.version === meta.version) {
        node.license = declaredLicense(manifest) || node.license;
      }
    }
    nodes.set(location, node);
  }
  return nodes;
}

/** Walks `node_modules` when there is no lockfile. */
function fromNodeModules(root: string): Map<string, PackageNode> {
  const nodes = new Map<string, PackageNode>();
  const rootManifest = join(root, 'package.json');
  nodes.set('', toNode('', existsSync(rootManifest) ? readJson(rootManifest) : {}));

  const walk = (parent: string): void => {
    const modules = parent === '' ? 'node_modules' : `${parent}/node_modules`;
    if (!existsSync(join(root, modules))) return;
    for (const entry of readdirSync(join(root, modules)).sort()) {
      // `.bin`, `.cache` and `.package-lock.json` are not packages.
      if (entry.startsWith('.')) continue;
      const names = entry.startsWith('@')
        ? readdirSync(join(root, modules, entry))
            .sort()
            .map((name) => `${entry}/${name}`)
        : [entry];
      for (const name of names) {
        const location = `${modules}/${name}`;
        const manifest = join(root, location, 'package.json');
        if (!existsSync(manifest)) continue;
        nodes.set(location, toNode(location, readJson(manifest)));
        walk(location);
      }
    }
  };
  walk('');
  return nodes;
}

/** Finds the package `name` resolves to from `from`, as Node does: nearest folder first. */
function resolvePackage(
  nodes: Map<string, PackageNode>,
  from: string,
  name: string,
): PackageNode | undefined {
  for (let base = from; ;) {
    const node = nodes.get(`${base === '' ? '' : `${base}/`}node_modules/${name}`);
    if (node !== undefined) return node.target === undefined ? node : nodes.get(node.target);
    if (base === '') return undefined;
    const cut = base.lastIndexOf('/');
    base = cut < 0 ? '' : base.slice(0, cut);
  }
}

/** Breadth-first walk, so the first path recorded for a package is a shortest one. */
function dependencyPaths(nodes: Map<string, PackageNode>, omitDev: boolean): Map<string, string[]> {
  const root = nodes.get('') ?? toNode('', {});
  const paths = new Map<string, string[]>([['', [root.name || '(root)']]]);
  const queue: PackageNode[] = [root];
  // npm links every workspace, though the root does not list them as dependencies.
  const links = [...nodes.values()]
    .filter((node) => node.target !== undefined)
    .map((node) => node.location.replace(/^node_modules\//, ''));
  for (const node of queue) {
    const path = paths.get(node.location) as string[];
    const dev = omitDev || isInstalled(node.location) ? [] : node.devDependencies;
    const linked = node === root ? links : [];
    for (const name of [...node.dependencies, ...dev, ...linked]) {
      const next = resolvePackage(nodes, node.location, name);
      if (next === undefined || paths.has(next.location)) continue;
      paths.set(next.location, [...path, `${next.name}@${next.version}`]);
      queue.push(next);
    }
  }
  return paths;
}

/** Scans a project's dependency tree against a {@link LicensePolicy}. */
export class LicenseComplianceScanner {
  scan(options: LicenseScanOptions): LicenseReport {
    const { root, policy, omitDev = false } = options;
    const lockPath = join(root, 'package-lock.json');
    if (!existsSync(lockPath) && !existsSync(join(root, 'node_modules'))) {
      throw new Error(`No package-lock.json or node_modules found in ${root}`);
    }
    const nodes = existsSync(lockPath) ? fromLockfile(root, lockPath) : fromNodeModules(root);
    const paths = dependencyPaths(nodes, omitDev);

    const report: LicenseReport = {
      policy: policy.name,
      scanned: 0,
      findings: [],
      waived: [],
      ok: true,
    };
    for (const node of nodes.values()) {
      // The root is the user's own code, and a link is reported at its target.
      if (node.location === '' || node.target !== undefined) continue;
      const path = paths.get(node.location);
      if (omitDev && path === undefined) continue;
      report.scanned++;

      const { name } = node;
      const found = this.evaluate(node.license, policy);
      if (found === undefined) continue;
      const identity = { package: name, version: node.version, license: node.license };
      const reason = waiverFor(policy, name, node.version);
      if (reason !== undefined) {
        report.waived.push({ ...identity, reason });
        continue;
      }
      report.findings.push({
        ...found,
        ...identity,
        location: node.location,
        // Installed but required by nothing: still shipped, so still reported.
        dependencyPath: path ?? ['(extraneous)', `${name}@${node.version}`],
      });
    }
    report.findings.sort((a, b) => RANK[b.verdict] - RANK[a.verdict]);
    report.ok = report.findings.every((finding) => finding.verdict !== 'deny');
    return report;
  }

  /** Judges one declared license. `undefined` means it is allowed. */
  evaluate(
    license: string,
    policy: LicensePolicy,
  ): Pick<LicenseFinding, 'kind' | 'verdict' | 'message'> | undefined {
    const declared = license.trim();
    // npm's own marker for "no rights granted"; unrelated to the Unlicense.
    if (declared.toUpperCase() === 'UNLICENSED') {
      return {
        kind: 'unlicensed',
        verdict: 'deny',
        message: 'is UNLICENSED: the author grants no right to use it',
      };
    }

    let tree: SpdxNode;
    try {
      if (declared === '') throw new SpdxSyntaxError('', 0);
      tree = parseSpdxExpression(declared);
    } catch (error) {
      if (policy.unknown === 'allow') return undefined;
      return declared === ''
        ? { kind: 'missing-license', verdict: policy.unknown, message: 'declares no license' }
        : {
            kind: 'invalid-expression',
            verdict: policy.unknown,
            message: `has a license that is not valid SPDX: ${(error as Error).message}`,
          };
    }

    const { verdict, licenses } = evaluateSpdx(tree, policy);
    if (verdict === 'allow') return undefined;
    const names = [...new Set(licenses)].join(', ');
    return {
      kind: licenses.some((id) => STRONG_COPYLEFT.test(id))
        ? 'strong-copyleft'
        : 'policy-violation',
      verdict,
      message:
        verdict === 'deny'
          ? `uses ${names}, which the ${policy.name} policy denies`
          : `uses ${names}, which the ${policy.name} policy sends to review`,
    };
  }
}

function waiverFor(policy: LicensePolicy, name: string, version: string): string | undefined {
  const key = [`${name}@${version}`, name].find((id) => Object.hasOwn(policy.waivers, id));
  return key === undefined ? undefined : policy.waivers[key];
}

/** Renders a report for the terminal. */
export function renderLicenseReport(report: LicenseReport): string {
  const lines = [`License compliance (${report.policy}): ${report.ok ? 'PASS' : 'FAIL'}`];
  for (const finding of report.findings) {
    lines.push(
      `${finding.verdict.toUpperCase()} [${finding.kind}] ${finding.package}@${finding.version} ${finding.message}`,
      `  path: ${finding.dependencyPath.join(' > ')}`,
      `  at:   ${finding.location}`,
    );
  }
  for (const entry of report.waived) {
    lines.push(`WAIVED ${entry.package}@${entry.version} (${entry.license}): ${entry.reason}`);
  }
  const denied = report.findings.filter((finding) => finding.verdict === 'deny').length;
  lines.push(
    `${report.scanned} packages scanned, ${denied} denied, ` +
      `${report.findings.length - denied} to review, ${report.waived.length} waived`,
  );
  return `${lines.map(printable).join('\n')}\n`;
}
