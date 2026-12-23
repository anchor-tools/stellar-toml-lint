/**
 * Lookalike-domain detector for the URLs a stellar.toml sends people to.
 *
 * Phishing kits copy a real anchor's stellar.toml onto a domain that only looks
 * like the anchor's: one letter off (`stellaar.org`), drawn with lookalike
 * glyphs (`rn` for `m`, Cyrillic `а` for Latin `a`), or with a reassuring word
 * glued on (`stellar-verify.org`). Wallets that trust the file then show the
 * counterfeit as the real thing.
 *
 * Every check runs on the registrable domain (eTLD+1), never the raw host:
 * `api.stellar.org` is the brand itself, while `stellar.org.evil.io` is
 * `evil.io`. Comparing raw hosts gets both of those wrong.
 */
import { domainToASCII, domainToUnicode } from 'node:url';

export interface BrandEntry {
  /** Display name, e.g. `Stellar Development Foundation`. */
  name: string;
  /** Canonical registrable domain, e.g. `stellar.org`. */
  domain: string;
}

export interface BrandCatalog {
  brands: BrandEntry[];
  /** Extra public suffix rules (`co.example`, `*.example`, `!www.example`). */
  publicSuffixes: string[];
}

/**
 * Well-known Stellar ecosystem domains. A catalog file adds to these unless it
 * sets `"includeDefaults": false`.
 */
export const DEFAULT_BRANDS: readonly BrandEntry[] = Object.freeze([
  { name: 'Stellar Development Foundation', domain: 'stellar.org' },
  { name: 'LOBSTR', domain: 'lobstr.co' },
  { name: 'Ultra Stellar', domain: 'ultrastellar.com' },
  { name: 'Circle', domain: 'circle.com' },
  { name: 'StellarExpert', domain: 'stellar.expert' },
  { name: 'Freighter', domain: 'freighter.app' },
  { name: 'StellarX', domain: 'stellarx.com' },
  { name: 'StellarTerm', domain: 'stellarterm.com' },
  { name: 'xBull', domain: 'xbull.app' },
  { name: 'Albedo', domain: 'albedo.link' },
  { name: 'MoneyGram', domain: 'moneygram.com' },
  { name: 'Solar Wallet', domain: 'solarwallet.io' },
]);

/**
 * Public suffixes with more than one label, in Public Suffix List rule syntax.
 *
 * Single-label TLDs need no entry: the PSL's implicit `*` rule covers them.
 * This is the subset of the PSL that matters for anchor URLs: country
 * second-level registries and the shared hosting platforms where anyone can
 * register a subdomain. Without the hosting entries, `attacker.github.io` would
 * collapse into `github.io` and inherit GitHub's reputation.
 */
const PUBLIC_SUFFIX_RULES: readonly string[] = [
  // Country second-level registries.
  ...['co', 'org', 'me', 'ltd', 'plc', 'net', 'ac', 'gov', 'sch', 'nhs', 'police'].map(
    (s) => `${s}.uk`,
  ),
  ...['com', 'net', 'org', 'edu', 'gov', 'asn', 'id'].map((s) => `${s}.au`),
  ...['co', 'net', 'org', 'ac', 'govt', 'geek', 'gen', 'kiwi', 'school'].map((s) => `${s}.nz`),
  ...['co', 'ne', 'or', 'ac', 'go', 'ad', 'ed', 'gr', 'lg'].map((s) => `${s}.jp`),
  ...['co', 'or', 'ne', 'ac', 'go', 're'].map((s) => `${s}.kr`),
  ...['com', 'net', 'org', 'gov', 'edu'].flatMap((s) =>
    [
      'br',
      'cn',
      'mx',
      'ar',
      'co',
      'ng',
      'gh',
      'ph',
      'sg',
      'my',
      'hk',
      'tw',
      'tr',
      'vn',
      'pk',
      'eg',
      'ua',
      'pe',
    ].map((cc) => `${s}.${cc}`),
  ),
  ...['co', 'net', 'org', 'firm', 'gen', 'ind', 'ac', 'edu', 'gov'].map((s) => `${s}.in`),
  ...['co', 'org', 'net', 'gov', 'ac', 'web'].map((s) => `${s}.za`),
  ...['co', 'or', 'ne', 'go', 'ac', 'sc', 'me', 'info'].map((s) => `${s}.ke`),
  ...['co', 'org', 'net', 'ac', 'gov'].map((s) => `${s}.il`),
  ...['co', 'or', 'web', 'ac', 'go', 'net'].map((s) => `${s}.id`),
  ...['co', 'in', 'or', 'ac', 'go', 'net'].map((s) => `${s}.th`),
  ...['gob.mx', 'gob.ar', 'gob.pe', 'name.ng', 'sch.ng', 'mobi.ng', 'idv.hk', 'idv.tw'],
  // Registries that only sell third-level names, and their exceptions.
  ...['bd', 'ck', 'er', 'fk', 'jm', 'kh', 'mm', 'np', 'pg'].map((cc) => `*.${cc}`),
  '!www.ck',
  // Shared hosting: every customer gets their own registrable subdomain.
  'github.io',
  'githubusercontent.com',
  'gitlab.io',
  'pages.dev',
  'workers.dev',
  'vercel.app',
  'netlify.app',
  'herokuapp.com',
  'web.app',
  'firebaseapp.com',
  'appspot.com',
  'azurewebsites.net',
  'cloudfront.net',
  'blogspot.com',
  's3.amazonaws.com',
  'fly.dev',
  'onrender.com',
  'glitch.me',
  'surge.sh',
  'ngrok-free.app',
];

/** Words phishing domains glue to a brand to sound official. */
const COMBO_KEYWORDS: readonly string[] = [
  'support',
  'verify',
  'verification',
  'official',
  'help',
  'helpdesk',
  'login',
  'signin',
  'secure',
  'security',
  'wallet',
  'claim',
  'airdrop',
  'bonus',
  'reward',
  'rewards',
  'kyc',
  'update',
  'recovery',
  'restore',
  'unlock',
  'validate',
  'auth',
  'team',
  'service',
  'connect',
];

/**
 * Latin lookalikes from other scripts, folded to the Latin letter they are
 * drawn like. Only letters that are visually identical in common fonts.
 */
const SCRIPT_CONFUSABLES: Readonly<Record<string, string>> = {
  // Cyrillic
  а: 'a',
  в: 'b',
  с: 'c',
  ԁ: 'd',
  е: 'e',
  һ: 'h',
  і: 'i',
  ј: 'j',
  к: 'k',
  ӏ: 'l',
  м: 'm',
  н: 'h',
  о: 'o',
  р: 'p',
  ԛ: 'q',
  ѕ: 's',
  т: 't',
  у: 'y',
  х: 'x',
  ԝ: 'w',
  // Greek
  α: 'a',
  β: 'b',
  ε: 'e',
  ι: 'i',
  κ: 'k',
  ν: 'v',
  ο: 'o',
  ρ: 'p',
  τ: 't',
  υ: 'u',
  χ: 'x',
};

/** Glyph sequences that read as another letter, folded both ways. */
const SEQUENCE_CONFUSABLES: ReadonlyArray<readonly [RegExp, string]> = [
  [/rn/g, 'm'],
  [/vv/g, 'w'],
  [/cl/g, 'd'],
];

const CHARACTER_CONFUSABLES: Readonly<Record<string, string>> = {
  '0': 'o',
  '1': 'l',
  i: 'l',
  '|': 'l',
};

export type LookalikeSignal =
  'typosquat' | 'homoglyph' | 'punycode' | 'mixed-script' | 'combosquat' | 'org-url-mismatch';

export interface LookalikeFinding {
  severity: 'error' | 'warning';
  /** Where the value sits in stellar.toml, e.g. `DOCUMENTATION.ORG_URL`. */
  field: string;
  /** The URL, email, or domain exactly as written. */
  value: string;
  /** Registrable domain in ASCII (Punycode) form. */
  domain: string;
  /** Decoded form of an internationalized domain. */
  unicode?: string;
  signals: LookalikeSignal[];
  brand?: string;
  brandDomain?: string;
  /** Damerau-Levenshtein distance between `domain` and `brandDomain`. */
  distance?: number;
  /** `1 - distance / longer length`, rounded to three decimals. */
  similarity?: number;
  message: string;
}

export interface LookalikeReport {
  ok: boolean;
  homeDomain?: string;
  catalogSize: number;
  /** URLs, emails, and hosts that were checked. */
  scanned: number;
  /** Distinct registrable domains among them. */
  domains: string[];
  findings: LookalikeFinding[];
}

export interface LookalikeDetectorOptions {
  /** A parsed catalog file, or brand entries. Defaults to {@link DEFAULT_BRANDS}. */
  catalog?: unknown;
  /** Upper bound on the edit distance that counts as a typosquat. Default 2. */
  maxDistance?: number;
}

export interface LookalikeAuditOptions {
  /** The domain the file is served from; falls back to a `HOME_DOMAIN` key. */
  homeDomain?: string;
}

/** A domain match without the location it was found at. */
export type DomainMatch = Omit<LookalikeFinding, 'field' | 'value'>;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * Damerau-Levenshtein distance with unrestricted adjacent transpositions
 * (Lowrance-Wagner). Unlike the restricted variant it is a true metric, so
 * `ca` → `abc` is 2, not 3.
 */
export function damerauLevenshtein(a: string, b: string): number {
  const s = [...a];
  const t = [...b];
  const width = t.length + 2;
  const d = new Array<number>((s.length + 2) * width).fill(0);
  const at = (i: number, j: number): number => d[i * width + j] as number;
  const put = (i: number, j: number, value: number): void => void (d[i * width + j] = value);
  const infinity = s.length + t.length;
  put(0, 0, infinity);
  for (let i = 0; i <= s.length; i++) {
    put(i + 1, 0, infinity);
    put(i + 1, 1, i);
  }
  for (let j = 0; j <= t.length; j++) {
    put(0, j + 1, infinity);
    put(1, j + 1, j);
  }
  const lastRow = new Map<string, number>();
  for (let i = 1; i <= s.length; i++) {
    let lastMatchColumn = 0;
    for (let j = 1; j <= t.length; j++) {
      const row = lastRow.get(t[j - 1] as string) ?? 0;
      const column = lastMatchColumn;
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      if (cost === 0) lastMatchColumn = j;
      put(
        i + 1,
        j + 1,
        Math.min(
          at(i, j) + cost,
          at(i + 1, j) + 1,
          at(i, j + 1) + 1,
          at(row, column) + (i - row - 1) + 1 + (j - column - 1),
        ),
      );
    }
    lastRow.set(s[i - 1] as string, i);
  }
  return at(s.length + 1, t.length + 1);
}

/** `1 - distance / longer length`, rounded to three decimals. */
export function similarityScore(a: string, b: string, distance = damerauLevenshtein(a, b)): number {
  const longest = Math.max([...a].length, [...b].length);
  return longest === 0 ? 1 : Math.round((1 - distance / longest) * 1000) / 1000;
}

/**
 * Folds a domain to the shape a reader sees: accents dropped, lookalike letters
 * from other scripts mapped to Latin, `0`/`1`/`i` folded to `o`/`l`, and glyph
 * sequences (`rn`, `vv`, `cl`) folded to the letter they imitate.
 */
export function visualSkeleton(domain: string): string {
  let folded = [...domain.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase()]
    .map((ch) => CHARACTER_CONFUSABLES[ch] ?? SCRIPT_CONFUSABLES[ch] ?? ch)
    .join('');
  // After the single letters, so `cIock` folds to `clock` and then to `dock`.
  for (const [pattern, replacement] of SEQUENCE_CONFUSABLES) {
    folded = folded.replace(pattern, replacement);
  }
  return folded;
}

const SCRIPTS = ['Latin', 'Cyrillic', 'Greek', 'Armenian', 'Hebrew', 'Arabic', 'Han'] as const;

/** Scripts of the letters in a label; digits and hyphens belong to none. */
export function scriptsOf(text: string): string[] {
  const found = new Set<string>();
  for (const ch of text) {
    if (!/\p{L}/u.test(ch)) continue;
    const script = SCRIPTS.find((name) => new RegExp(`\\p{Script=${name}}`, 'u').test(ch));
    found.add(script ?? 'Other');
  }
  return [...found];
}

/** Public Suffix List rules: normal, wildcard (`*.x`), and exception (`!x`). */
export class PublicSuffixList {
  readonly #rules = new Set<string>();
  readonly #exceptions = new Set<string>();

  constructor(rules: Iterable<string> = PUBLIC_SUFFIX_RULES) {
    for (const rule of rules) this.add(rule);
  }

  add(rule: string): void {
    const clean = rule.trim().toLowerCase().replace(/\.$/, '');
    if (!/^!?(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(clean)) {
      throw new Error(`Invalid public suffix rule "${rule}".`);
    }
    if (clean.startsWith('!')) this.#exceptions.add(clean.slice(1));
    else this.#rules.add(clean);
  }

  /**
   * The registrable domain (eTLD+1) of an ASCII host, or `undefined` for IP
   * addresses, single labels, and bare public suffixes.
   */
  registrableDomain(host: string): string | undefined {
    const labels = host.split('.');
    if (labels.length < 2 || labels.some((label) => label === '')) return undefined;
    if (/^\d+$/.test(labels.at(-1) as string)) return undefined;

    // The longest matching rule wins; an exception rule beats any normal rule
    // and makes its own parent the public suffix.
    let suffixLength = 1;
    for (let i = 0; i < labels.length; i++) {
      const candidate = labels.slice(i).join('.');
      const wildcard = ['*', ...labels.slice(i + 1)].join('.');
      if (this.#exceptions.has(candidate)) {
        suffixLength = labels.length - i - 1;
        break;
      }
      if (this.#rules.has(candidate) || (i + 1 < labels.length && this.#rules.has(wildcard))) {
        suffixLength = Math.max(suffixLength, labels.length - i);
      }
    }
    if (labels.length <= suffixLength) return undefined;
    return labels.slice(-(suffixLength + 1)).join('.');
  }
}

/** Validates a catalog file (or a bare array of brands) into a catalog. */
export function parseBrandCatalog(input: unknown, source = 'catalog'): BrandCatalog {
  const object = Array.isArray(input) ? { brands: input } : input;
  if (!isRecord(object) || !Array.isArray(object.brands)) {
    throw new Error(`${source}: expected { "brands": [{ "name": ..., "domain": ... }] }.`);
  }
  const brands = object.brands.map((entry: unknown, index): BrandEntry => {
    if (!isRecord(entry) || typeof entry.domain !== 'string' || entry.domain.trim() === '') {
      throw new Error(`${source}: brands[${index}] needs a "domain" string.`);
    }
    const domain = normalizeHost(entry.domain);
    if (domain === undefined) {
      throw new Error(`${source}: brands[${index}].domain is not a valid domain.`);
    }
    const name = typeof entry.name === 'string' && entry.name.trim() !== '' ? entry.name : domain;
    return { name, domain };
  });
  const suffixes = object.publicSuffixes ?? [];
  if (!Array.isArray(suffixes) || !suffixes.every((rule) => typeof rule === 'string')) {
    throw new Error(`${source}: "publicSuffixes" must be an array of strings.`);
  }
  const includeDefaults = object.includeDefaults !== false;
  return {
    brands: [...(includeDefaults ? DEFAULT_BRANDS : []), ...brands],
    publicSuffixes: suffixes as string[],
  };
}

/** Lower-case ASCII (Punycode) host, without port, path, or trailing dot. */
export function normalizeHost(value: string): string | undefined {
  const trimmed = value.trim();
  if (trimmed === '' || /\s/.test(trimmed)) return undefined;
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  let host: string;
  try {
    host = new URL(withScheme).hostname;
  } catch {
    return undefined;
  }
  host = domainToASCII(host.replace(/\.$/, ''));
  return host === '' || host.startsWith('[') ? undefined : host;
}

interface Location {
  field: string;
  value: string;
  host: string;
}

const EMAIL = /^[^@\s]+@([^@\s]+)$/;

/** Every URL, email address, and validator `HOST` in the document. */
function collectLocations(doc: unknown, path = ''): Location[] {
  if (Array.isArray(doc)) {
    return doc.flatMap((item, index) => collectLocations(item, `${path}[${index}]`));
  }
  if (isRecord(doc)) {
    return Object.entries(doc).flatMap(([key, value]) => {
      const field = path === '' ? key : `${path}.${key}`;
      if (key === 'HOST' && typeof value === 'string') {
        const host = normalizeHost(value);
        return host === undefined ? [] : [{ field, value, host }];
      }
      return collectLocations(value, field);
    });
  }
  if (typeof doc !== 'string') return [];
  const email = EMAIL.exec(doc.trim());
  const candidate = /^https?:\/\//i.test(doc.trim()) ? doc : email?.[1];
  const host = candidate === undefined ? undefined : normalizeHost(candidate);
  return host === undefined ? [] : [{ field: path, value: doc, host }];
}

interface PreparedBrand extends BrandEntry {
  label: string;
  suffix: string;
  skeleton: string;
}

export class LookalikeDomainDetector {
  readonly catalog: readonly BrandEntry[];
  readonly #psl: PublicSuffixList;
  readonly #brands: PreparedBrand[];
  readonly #brandDomains: Set<string>;
  readonly #maxDistance: number;

  constructor(options: LookalikeDetectorOptions = {}) {
    const parsed =
      options.catalog === undefined
        ? { brands: [...DEFAULT_BRANDS], publicSuffixes: [] }
        : parseBrandCatalog(options.catalog);
    this.#psl = new PublicSuffixList([...PUBLIC_SUFFIX_RULES, ...parsed.publicSuffixes]);
    this.#maxDistance = options.maxDistance ?? 2;
    if (!Number.isInteger(this.#maxDistance) || this.#maxDistance < 0) {
      throw new Error('maxDistance must be a non-negative integer.');
    }
    this.#brands = [];
    const seen = new Set<string>();
    for (const brand of parsed.brands) {
      const domain = this.#psl.registrableDomain(brand.domain);
      if (domain === undefined) {
        throw new Error(`Brand domain "${brand.domain}" has no registrable domain.`);
      }
      if (seen.has(domain)) continue;
      seen.add(domain);
      const label = domain.split('.')[0] as string;
      this.#brands.push({
        name: brand.name,
        domain,
        label,
        suffix: domain.slice(label.length + 1),
        skeleton: visualSkeleton(domainToUnicode(domain)),
      });
    }
    this.catalog = this.#brands.map(({ name, domain }) => ({ name, domain }));
    this.#brandDomains = seen;
  }

  /** Registrable domain (eTLD+1) of a host or URL, in ASCII form. */
  registrableDomain(hostOrUrl: string): string | undefined {
    const host = normalizeHost(hostOrUrl);
    return host === undefined ? undefined : this.#psl.registrableDomain(host);
  }

  /**
   * Edits that still count as a typo of a brand label. Short labels sit one or
   * two edits from many unrelated names, so they get less room.
   */
  #distanceLimit(label: string): number {
    const room = label.length >= 6 ? 2 : label.length >= 3 ? 1 : 0;
    return Math.min(this.#maxDistance, room);
  }

  /** Impersonation signals for one host or URL. Brands and their subdomains yield none. */
  analyzeDomain(hostOrUrl: string): DomainMatch[] {
    const domain = this.registrableDomain(hostOrUrl);
    if (domain === undefined || this.#brandDomains.has(domain)) return [];

    const unicode = domainToUnicode(domain);
    const idn = domain.split('.').some((label) => label.startsWith('xn--'));
    const label = domain.split('.')[0] as string;
    const suffix = domain.slice(label.length + 1);
    const unicodeLabel = unicode.split('.')[0] as string;
    const skeleton = visualSkeleton(unicode);
    const shown = idn ? unicode : domain;
    const matches: DomainMatch[] = [];
    // Lower is closer: lookalike glyphs, then fewer edits, then a reused name.
    const closeness = new Map<DomainMatch, number>();

    for (const brand of this.#brands) {
      const signals: LookalikeSignal[] = [];
      // Distances are measured on what a reader sees, so a Cyrillic `е` in
      // `stеllar.org` is one edit, not the length of its Punycode encoding.
      const distance = damerauLevenshtein(shown, brand.domain);
      const limit = this.#distanceLimit(brand.label);
      // Within the limit on the whole domain, or on the name alone when the
      // suffix differs too (`stellaar.com`).
      const labelDistance =
        suffix === brand.suffix ? distance : damerauLevenshtein(label, brand.label);
      const edits = labelDistance > 0 ? Math.min(distance, labelDistance) : distance;
      const typo = !idn && edits > 0 && edits <= limit;
      if (typo) signals.push('typosquat');
      if (skeleton === brand.skeleton) signals.push('homoglyph');
      // The same name under another suffix (`lobstr.com` for `lobstr.co`) may
      // belong to an unrelated owner, so it only warns.
      const suffixOnly = typo && label === brand.label;

      const tokens = unicodeLabel.split('-');
      const glued = COMBO_KEYWORDS.some(
        (word) => label === `${brand.label}${word}` || label === `${word}${brand.label}`,
      );
      const keyword = tokens.some((token) => COMBO_KEYWORDS.includes(token));
      // The brand's whole domain spelled with hyphens (`lobstr-co.com`).
      const spelled = `-${unicodeLabel}-`.includes(`-${brand.domain.replaceAll('.', '-')}-`);
      const combo = (tokens.length > 1 && tokens.includes(brand.label)) || glued || spelled;
      if (combo) signals.push('combosquat');
      if (signals.length === 0) continue;

      const strong =
        (typo && !suffixOnly) || signals.includes('homoglyph') || glued || keyword || spelled;
      const similarity = similarityScore(shown, brand.domain, distance);
      const target = `${brand.domain} (${brand.name})`;
      const plural = edits === 1 ? '' : 's';
      const what = signals.includes('homoglyph')
        ? `is drawn like ${target}`
        : suffixOnly
          ? `uses the same name as ${target}`
          : typo
            ? edits < distance
              ? `is ${edits} edit${plural} from the name of ${target}`
              : `is ${edits} edit${plural} from ${target}`
            : spelled
              ? `spells out ${target}`
              : `reuses the name of ${target}`;
      const match: DomainMatch = {
        severity: strong ? 'error' : 'warning',
        domain,
        ...(idn ? { unicode } : {}),
        signals,
        brand: brand.name,
        brandDomain: brand.domain,
        distance,
        similarity,
        message: `${shown} ${what}, similarity ${similarity}`,
      };
      matches.push(match);
      closeness.set(match, signals.includes('homoglyph') ? 0 : typo ? edits : 1000);
    }

    // Report only the brand this domain imitates most closely: brands that
    // share a name (`stellar.org`, `stellar.expert`) would otherwise each
    // produce a finding for the same domain. Ties keep catalog order.
    matches.sort(
      (a, b) =>
        Number(b.severity === 'error') - Number(a.severity === 'error') ||
        (closeness.get(a) as number) - (closeness.get(b) as number),
    );
    matches.splice(1);

    if (idn) {
      // Scripts are counted in the name itself: the suffix is always Latin.
      const scripts = scriptsOf(unicodeLabel);
      const mixed = scripts.length > 1;
      const idnSignals: LookalikeSignal[] = mixed ? ['punycode', 'mixed-script'] : ['punycode'];
      for (const match of matches) match.signals.unshift(...idnSignals);
      if (matches.length === 0) {
        matches.push({
          severity: mixed ? 'error' : 'warning',
          domain,
          unicode,
          signals: idnSignals,
          message: mixed
            ? `${unicode} (${domain}) mixes ${scripts.join(' and ')} letters in one name`
            : `${unicode} (${domain}) is an internationalized domain; check it is the one you mean`,
        });
      }
    }
    return matches;
  }

  /** Audits every URL, email, and host in a parsed stellar.toml. */
  audit(doc: unknown, options: LookalikeAuditOptions = {}): LookalikeReport {
    const declared =
      isRecord(doc) && typeof doc.HOME_DOMAIN === 'string' ? doc.HOME_DOMAIN : undefined;
    const homeValue = options.homeDomain ?? declared;
    const homeHost = homeValue === undefined ? undefined : normalizeHost(homeValue);
    if (homeValue !== undefined && homeHost === undefined) {
      throw new Error(`Home domain "${homeValue}" is not a valid domain.`);
    }

    const locations = collectLocations(doc).filter(({ field }) => field !== 'HOME_DOMAIN');
    if (homeHost !== undefined && homeValue !== undefined) {
      locations.push({ field: 'HOME_DOMAIN', value: homeValue, host: homeHost });
    }

    const findings: LookalikeFinding[] = [];
    const domains = new Set<string>();
    for (const location of locations) {
      const domain = this.#psl.registrableDomain(location.host);
      if (domain !== undefined) domains.add(domain);
      for (const match of this.analyzeDomain(location.host)) {
        findings.push({ field: location.field, value: location.value, ...match });
      }
    }

    const mismatch = this.#orgUrlMismatch(doc, homeHost);
    if (mismatch !== undefined) findings.push(mismatch);

    return {
      ok: findings.every((finding) => finding.severity !== 'error'),
      ...(homeHost === undefined ? {} : { homeDomain: homeHost }),
      catalogSize: this.#brands.length,
      scanned: locations.length,
      domains: [...domains].sort(),
      findings,
    };
  }

  /**
   * A file served from one domain whose `ORG_URL` names a protected brand (or a
   * lookalike of one) is claiming to be that brand.
   */
  #orgUrlMismatch(doc: unknown, homeHost: string | undefined): LookalikeFinding | undefined {
    if (!isRecord(doc) || homeHost === undefined) return undefined;
    const documentation = isRecord(doc.DOCUMENTATION) ? doc.DOCUMENTATION : {};
    const field = typeof documentation.ORG_URL === 'string' ? 'DOCUMENTATION.ORG_URL' : 'ORG_URL';
    const orgUrl = field === 'ORG_URL' ? doc.ORG_URL : documentation.ORG_URL;
    if (typeof orgUrl !== 'string') return undefined;

    const orgDomain = this.registrableDomain(orgUrl);
    const homeDomain = this.#psl.registrableDomain(homeHost);
    if (orgDomain === undefined || homeDomain === undefined || orgDomain === homeDomain) {
      return undefined;
    }
    const brand =
      this.#brands.find((entry) => entry.domain === orgDomain) ??
      this.#brands.find((entry) => entry.domain === this.analyzeDomain(orgUrl)[0]?.brandDomain);
    if (brand === undefined || brand.domain === homeDomain) return undefined;

    const distance = damerauLevenshtein(homeDomain, brand.domain);
    const similarity = similarityScore(homeDomain, brand.domain, distance);
    return {
      severity: 'error',
      field,
      value: orgUrl,
      domain: homeDomain,
      signals: ['org-url-mismatch'],
      brand: brand.name,
      brandDomain: brand.domain,
      distance,
      similarity,
      message:
        `ORG_URL claims ${brand.domain} (${brand.name}) but the file is served from ` +
        `${homeDomain}, similarity ${similarity}`,
    };
  }
}

/** Plain-text report for the CLI. */
export function renderLookalikeReport(report: LookalikeReport, source: string): string {
  const lines = [
    `Lookalike domain audit for ${source}`,
    `  scanned: ${report.scanned} URLs and hosts on ${report.domains.length} ` +
      `domain${report.domains.length === 1 ? '' : 's'}, ` +
      `catalog: ${report.catalogSize} brands` +
      (report.homeDomain === undefined ? '' : `, home domain: ${report.homeDomain}`),
  ];
  if (report.findings.length === 0) {
    lines.push('  PASS: no lookalike domains');
  } else {
    const errors = report.findings.filter((finding) => finding.severity === 'error').length;
    lines.push(
      `  ${report.ok ? 'PASS' : 'FAIL'}: ${errors} error(s), ` +
        `${report.findings.length - errors} warning(s)`,
    );
    for (const finding of report.findings) {
      lines.push(
        `  - ${finding.severity} ${finding.field} [${finding.signals.join(', ')}]: ${finding.message}`,
      );
    }
  }
  return `${lines.join('\n')}\n`;
}
