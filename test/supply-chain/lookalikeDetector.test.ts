import { domainToASCII } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  damerauLevenshtein,
  DEFAULT_BRANDS,
  LookalikeDomainDetector,
  normalizeHost,
  parseBrandCatalog,
  PublicSuffixList,
  renderLookalikeReport,
  scriptsOf,
  similarityScore,
  visualSkeleton,
} from '../../src/supply-chain/lookalikeDetector.js';

const detector = new LookalikeDomainDetector();
const only = (host: string) => {
  const matches = detector.analyzeDomain(host);
  expect(matches).toHaveLength(1);
  return matches[0]!;
};

describe('damerauLevenshtein', () => {
  it('counts insertions, deletions, substitutions and adjacent transpositions', () => {
    expect(damerauLevenshtein('stellar.org', 'stellar.org')).toBe(0);
    expect(damerauLevenshtein('', 'abc')).toBe(3);
    expect(damerauLevenshtein('abc', '')).toBe(3);
    expect(damerauLevenshtein('stellaar', 'stellar')).toBe(1);
    expect(damerauLevenshtein('stelar', 'stellar')).toBe(1);
    expect(damerauLevenshtein('stellor', 'stellar')).toBe(1);
    expect(damerauLevenshtein('stelalr', 'stellar')).toBe(1);
  });

  it('is the unrestricted distance, not optimal string alignment', () => {
    // Optimal string alignment gives 3 here; the true distance is 2.
    expect(damerauLevenshtein('ca', 'abc')).toBe(2);
  });

  it('measures code points, not UTF-16 units', () => {
    expect(damerauLevenshtein('stеllar', 'stellar')).toBe(1);
  });
});

describe('similarityScore', () => {
  it('is 1 - distance / longer length, rounded to three decimals', () => {
    expect(similarityScore('stellaar.org', 'stellar.org')).toBe(0.917);
    expect(similarityScore('abc', 'xyz')).toBe(0);
    expect(similarityScore('', '')).toBe(1);
  });
});

describe('visualSkeleton', () => {
  it('folds glyph sequences, digits and lookalike letters', () => {
    expect(visualSkeleton('rnoneygram.com')).toBe(visualSkeleton('moneygram.com'));
    expect(visualSkeleton('vvallet.io')).toBe(visualSkeleton('wallet.io'));
    expect(visualSkeleton('ste11ar.org')).toBe(visualSkeleton('stellar.org'));
    expect(visualSkeleton('stellar.0rg')).toBe(visualSkeleton('stellar.org'));
    expect(visualSkeleton('cIock.io')).toBe(visualSkeleton('dock.io'));
  });

  it('maps Cyrillic and Greek lookalikes and drops accents', () => {
    expect(visualSkeleton('stеllar.org')).toBe(visualSkeleton('stellar.org'));
    expect(visualSkeleton('lοbstr.co')).toBe(visualSkeleton('lobstr.co'));
    expect(visualSkeleton('stellär.org')).toBe(visualSkeleton('stellar.org'));
  });
});

describe('scriptsOf', () => {
  it('names the scripts of the letters and ignores digits and hyphens', () => {
    expect(scriptsOf('stellar-24')).toEqual(['Latin']);
    expect(scriptsOf('stеllar')).toEqual(['Latin', 'Cyrillic']);
    expect(scriptsOf('ไทย')).toEqual(['Other']);
    expect(scriptsOf('123')).toEqual([]);
  });
});

describe('PublicSuffixList', () => {
  const psl = new PublicSuffixList();

  it('finds the registrable domain under single- and multi-label suffixes', () => {
    expect(psl.registrableDomain('api.stellar.org')).toBe('stellar.org');
    expect(psl.registrableDomain('stellar.org')).toBe('stellar.org');
    expect(psl.registrableDomain('a.b.example.co.uk')).toBe('example.co.uk');
    expect(psl.registrableDomain('anchor.com.ng')).toBe('anchor.com.ng');
  });

  it('treats shared hosting suffixes as public', () => {
    expect(psl.registrableDomain('attacker.github.io')).toBe('attacker.github.io');
    expect(psl.registrableDomain('docs.attacker.github.io')).toBe('attacker.github.io');
    expect(psl.registrableDomain('github.io')).toBeUndefined();
  });

  it('applies wildcard and exception rules', () => {
    expect(psl.registrableDomain('shop.bar.ck')).toBe('shop.bar.ck');
    expect(psl.registrableDomain('bar.ck')).toBeUndefined();
    expect(psl.registrableDomain('www.ck')).toBe('www.ck');
    expect(psl.registrableDomain('a.www.ck')).toBe('www.ck');
  });

  it('has no registrable domain for IP addresses, single labels and empty labels', () => {
    expect(psl.registrableDomain('127.0.0.1')).toBeUndefined();
    expect(psl.registrableDomain('localhost')).toBeUndefined();
    expect(psl.registrableDomain('a..org')).toBeUndefined();
    expect(psl.registrableDomain('org')).toBeUndefined();
  });

  it('accepts extra rules and rejects malformed ones', () => {
    const custom = new PublicSuffixList(['anchors.example.']);
    expect(custom.registrableDomain('acme.anchors.example')).toBe('acme.anchors.example');
    expect(() => custom.add('not a rule')).toThrow('Invalid public suffix rule');
  });
});

describe('normalizeHost', () => {
  it('returns the lower-case ASCII host of a URL, email domain or bare host', () => {
    expect(normalizeHost('https://API.Stellar.org:443/path?q=1')).toBe('api.stellar.org');
    expect(normalizeHost('stellar.org.')).toBe('stellar.org');
    expect(normalizeHost('core.stellar.org:11625')).toBe('core.stellar.org');
    expect(normalizeHost('stеllar.org')).toBe(domainToASCII('stеllar.org'));
  });

  it('rejects empty values, whitespace, IPv6 literals and unparsable URLs', () => {
    expect(normalizeHost('')).toBeUndefined();
    expect(normalizeHost('two words.org')).toBeUndefined();
    expect(normalizeHost('http://[::1]:8000')).toBeUndefined();
    expect(normalizeHost('http://')).toBeUndefined();
  });
});

describe('parseBrandCatalog', () => {
  it('adds brands to the defaults unless includeDefaults is false', () => {
    const merged = parseBrandCatalog({ brands: [{ name: 'Acme', domain: 'Acme-Anchor.com' }] });
    expect(merged.brands).toHaveLength(DEFAULT_BRANDS.length + 1);
    expect(merged.brands.at(-1)).toEqual({ name: 'Acme', domain: 'acme-anchor.com' });

    const own = parseBrandCatalog({
      includeDefaults: false,
      brands: [{ domain: 'acme-anchor.com' }],
      publicSuffixes: ['anchors.example'],
    });
    expect(own).toEqual({
      brands: [{ name: 'acme-anchor.com', domain: 'acme-anchor.com' }],
      publicSuffixes: ['anchors.example'],
    });
    expect(parseBrandCatalog([{ name: 'Acme', domain: 'acme.io' }]).brands.at(-1)?.name).toBe(
      'Acme',
    );
  });

  it('explains what is wrong with a malformed catalog', () => {
    expect(() => parseBrandCatalog('nope', 'brands.json')).toThrow('brands.json: expected');
    expect(() => parseBrandCatalog({ brands: [{ name: 'x' }] })).toThrow('brands[0] needs');
    expect(() => parseBrandCatalog({ brands: [{ domain: '  ' }] })).toThrow('brands[0] needs');
    expect(() => parseBrandCatalog({ brands: [{ domain: 'http://' }] })).toThrow(
      'brands[0].domain is not a valid domain',
    );
    expect(() => parseBrandCatalog({ brands: [], publicSuffixes: 'co.uk' })).toThrow(
      '"publicSuffixes" must be an array of strings',
    );
    expect(() => parseBrandCatalog({ brands: [], publicSuffixes: [1] })).toThrow(
      '"publicSuffixes" must be an array of strings',
    );
  });
});

describe('LookalikeDomainDetector options', () => {
  it('validates maxDistance and brand domains', () => {
    expect(() => new LookalikeDomainDetector({ maxDistance: -1 })).toThrow('maxDistance');
    expect(() => new LookalikeDomainDetector({ maxDistance: 1.5 })).toThrow('maxDistance');
    expect(
      () => new LookalikeDomainDetector({ catalog: { brands: [{ domain: 'github.io' }] } }),
    ).toThrow('has no registrable domain');
  });

  it('collapses brands to their registrable domain and drops duplicates', () => {
    const custom = new LookalikeDomainDetector({
      catalog: [{ name: 'SDF docs', domain: 'developers.stellar.org' }],
    });
    expect(custom.catalog).toHaveLength(DEFAULT_BRANDS.length);
    const withSuffix = new LookalikeDomainDetector({
      catalog: {
        brands: [{ name: 'Acme', domain: 'acme.anchors.example' }],
        publicSuffixes: ['anchors.example'],
      },
    });
    expect(withSuffix.catalog.at(-1)).toEqual({ name: 'Acme', domain: 'acme.anchors.example' });
    expect(withSuffix.analyzeDomain('acme.anchors.example')).toEqual([]);
    expect(withSuffix.analyzeDomain('acrne.anchors.example')[0]?.brandDomain).toBe(
      'acme.anchors.example',
    );
  });

  it('gives short brand names less room for typos', () => {
    const short = new LookalikeDomainDetector({
      catalog: { includeDefaults: false, brands: [{ domain: 'xyz.io' }, { domain: 'ab.io' }] },
    });
    expect(short.analyzeDomain('xya.io')[0]?.signals).toEqual(['typosquat']);
    expect(short.analyzeDomain('xab.io')).toEqual([]);
    expect(short.analyzeDomain('ac.io')).toEqual([]);
    expect(new LookalikeDomainDetector({ maxDistance: 0 }).analyzeDomain('stellaar.org')).toEqual(
      [],
    );
  });
});

describe('analyzeDomain', () => {
  it('flags one- and two-edit typosquats with the closest brand and its similarity', () => {
    expect(only('https://stellaar.org/anchor')).toMatchObject({
      severity: 'error',
      signals: ['typosquat'],
      brand: 'Stellar Development Foundation',
      brandDomain: 'stellar.org',
      distance: 1,
      similarity: 0.917,
      message:
        'stellaar.org is 1 edit from stellar.org (Stellar Development Foundation), similarity 0.917',
    });
    expect(only('ultraslellar.com')).toMatchObject({
      brandDomain: 'ultrastellar.com',
      distance: 1,
    });
    expect(only('stelllaar.org').message).toContain('is 2 edits from stellar.org');
    // One edit from the name `stellar` beats two edits from `stellarx.com`.
    expect(only('stellaar.com')).toMatchObject({
      severity: 'error',
      brandDomain: 'stellar.org',
      distance: 4,
      message:
        'stellaar.com is 1 edit from the name of stellar.org (Stellar Development Foundation), ' +
        'similarity 0.667',
    });
  });

  it('only warns for the same name under another suffix', () => {
    expect(only('lobstr.com')).toMatchObject({
      severity: 'warning',
      signals: ['typosquat'],
      brandDomain: 'lobstr.co',
      message: 'lobstr.com uses the same name as lobstr.co (LOBSTR), similarity 0.9',
    });
  });

  it('flags rn/m, 1/l and 0/o homoglyphs', () => {
    expect(only('rnoneygram.com')).toMatchObject({
      severity: 'error',
      signals: ['typosquat', 'homoglyph'],
      brandDomain: 'moneygram.com',
    });
    expect(only('ste11ar.org').message).toContain('is drawn like stellar.org');
    expect(only('stellar.0rg')).toMatchObject({
      severity: 'error',
      signals: ['typosquat', 'homoglyph'],
      brandDomain: 'stellar.org',
    });
    // A typo in the name with a different suffix still names the closest brand.
    expect(only('stel1ar.net')).toMatchObject({
      brandDomain: 'stellar.org',
      signals: ['typosquat'],
    });
  });

  it('flags Punycode lookalikes of a brand as mixed-script homoglyphs', () => {
    const cyrillic = domainToASCII('stеllar.org');
    expect(only(`https://${cyrillic}/`)).toMatchObject({
      severity: 'error',
      domain: cyrillic,
      unicode: 'stеllar.org',
      signals: ['punycode', 'mixed-script', 'homoglyph'],
      brandDomain: 'stellar.org',
      distance: 1,
      similarity: 0.909,
    });
    expect(only(domainToASCII('stellär.org'))).toMatchObject({
      signals: ['punycode', 'homoglyph'],
      brandDomain: 'stellar.org',
    });
  });

  it('alerts on internationalized domains that imitate no brand', () => {
    expect(only(domainToASCII('pаypal.com'))).toMatchObject({
      severity: 'error',
      signals: ['punycode', 'mixed-script'],
      message: expect.stringContaining('mixes Latin and Cyrillic letters'),
    });
    expect(only(domainToASCII('аррӏе.com'))).toMatchObject({
      severity: 'warning',
      signals: ['punycode'],
      message: expect.stringContaining('is an internationalized domain'),
    });
  });

  it('flags combosquatting, as an error when a lure word is attached', () => {
    expect(only('stellar-anchor-verify.org')).toMatchObject({
      severity: 'error',
      signals: ['combosquat'],
      brandDomain: 'stellar.org',
    });
    expect(only('stellarsupport.org')).toMatchObject({
      severity: 'error',
      signals: ['combosquat'],
    });
    expect(only('officiallobstr.com')).toMatchObject({ brandDomain: 'lobstr.co' });
    expect(only('lobstr-co.com')).toMatchObject({
      severity: 'error',
      signals: ['combosquat'],
      message: 'lobstr-co.com spells out lobstr.co (LOBSTR), similarity 0.692',
    });
    expect(only('www-stellar-org.net')).toMatchObject({
      severity: 'error',
      brandDomain: 'stellar.org',
    });
    expect(only('lobstr-wallets.com')).toMatchObject({
      severity: 'warning',
      message: 'lobstr-wallets.com reuses the name of lobstr.co (LOBSTR), similarity 0.5',
    });
  });

  it('never flags the brands themselves or their subdomains', () => {
    for (const host of [
      'stellar.org',
      'api.stellar.org',
      'https://horizon.stellar.org/accounts',
      'www.ultrastellar.com',
      'stellar.expert',
      'example.com',
      'stellar.org.evil.io',
      'attacker.github.io',
      'localhost',
      '10.0.0.1',
      'not a host',
    ]) {
      expect(detector.analyzeDomain(host), host).toEqual([]);
    }
  });
});

describe('audit', () => {
  const toml = {
    ACCOUNTS: ['GABC'],
    TRANSFER_SERVER_SEP0024: 'https://sep24.stellaar.org',
    WEB_AUTH_ENDPOINT: 'https://api.stellar.org/auth',
    DOCUMENTATION: {
      ORG_NAME: 'Fake Anchor',
      ORG_URL: 'https://stellar.org',
      ORG_OFFICIAL_EMAIL: 'support@lobstr-support.com',
      ORG_TWITTER: '@stellarorg',
    },
    CURRENCIES: [{ code: 'USDC', toml: 'https://rnoneygram.com/usdc.toml', decimals: 7 }],
    VALIDATORS: [{ ALIAS: 'sdf1', HOST: 'core-live-a.stellar.org:11625' }],
  };

  it('checks every URL, email and validator host, with the field it came from', () => {
    const report = detector.audit(toml);
    expect(report).toMatchObject({ ok: false, scanned: 6, catalogSize: DEFAULT_BRANDS.length });
    expect(report.domains).toEqual([
      'lobstr-support.com',
      'rnoneygram.com',
      'stellaar.org',
      'stellar.org',
    ]);
    expect(report.findings.map((finding) => [finding.field, finding.brandDomain])).toEqual([
      ['TRANSFER_SERVER_SEP0024', 'stellar.org'],
      ['DOCUMENTATION.ORG_OFFICIAL_EMAIL', 'lobstr.co'],
      ['CURRENCIES[0].toml', 'moneygram.com'],
    ]);
    expect(report.findings[1]?.value).toBe('support@lobstr-support.com');
    expect(report.homeDomain).toBeUndefined();
  });

  it('passes a clean file, including subdomains of a brand', () => {
    const report = detector.audit({
      WEB_AUTH_ENDPOINT: 'https://testanchor.stellar.org/auth',
      DOCUMENTATION: { ORG_URL: 'https://stellar.org' },
      VALIDATORS: [{ HOST: 'not a host' }],
      ARBITRARY: 42,
    });
    expect(report).toMatchObject({ ok: true, findings: [], scanned: 2, domains: ['stellar.org'] });
    expect(detector.audit('not a document')).toMatchObject({ ok: true, scanned: 0 });
  });

  it('flags an ORG_URL that claims a brand the file is not served from', () => {
    const report = detector.audit(toml, { homeDomain: 'https://stellar-help.net/' });
    expect(report.homeDomain).toBe('stellar-help.net');
    expect(report.findings.find((finding) => finding.field === 'HOME_DOMAIN')).toMatchObject({
      signals: ['combosquat'],
      brandDomain: 'stellar.org',
    });
    expect(report.findings.at(-1)).toEqual({
      severity: 'error',
      field: 'DOCUMENTATION.ORG_URL',
      value: 'https://stellar.org',
      domain: 'stellar-help.net',
      signals: ['org-url-mismatch'],
      brand: 'Stellar Development Foundation',
      brandDomain: 'stellar.org',
      distance: 8,
      similarity: 0.5,
      message:
        'ORG_URL claims stellar.org (Stellar Development Foundation) but the file is served ' +
        'from stellar-help.net, similarity 0.5',
    });
  });

  it('reads HOME_DOMAIN and a top-level ORG_URL, and follows lookalike ORG_URLs', () => {
    const report = detector.audit({ HOME_DOMAIN: 'anchor.io', ORG_URL: 'https://stellaar.org' });
    expect(report.homeDomain).toBe('anchor.io');
    expect(report.findings.map((finding) => [finding.field, finding.signals])).toEqual([
      ['ORG_URL', ['typosquat']],
      ['ORG_URL', ['org-url-mismatch']],
    ]);
  });

  it('leaves ORG_URL alone when it matches the home domain or names no brand', () => {
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ DOCUMENTATION: { ORG_URL: 'https://anchor.io' } }, 'www.anchor.io'],
      [{ DOCUMENTATION: { ORG_URL: 'https://example.com' } }, 'anchor.io'],
      [{ DOCUMENTATION: { ORG_URL: 'https://stellaar.org' } }, 'stellar.org'],
      [{ DOCUMENTATION: { ORG_URL: 'https://[::1]/' } }, 'anchor.io'],
      [{ DOCUMENTATION: { ORG_URL: 42 } }, 'anchor.io'],
      [{ DOCUMENTATION: 'not a table', ORG_URL: 'https://stellar.org' }, 'localhost'],
    ];
    for (const [doc, homeDomain] of cases) {
      const findings = detector.audit(doc, { homeDomain }).findings;
      expect(
        findings.some((f) => f.signals.includes('org-url-mismatch')),
        homeDomain,
      ).toBe(false);
    }
  });

  it('rejects a home domain that is not a domain', () => {
    expect(() => detector.audit({}, { homeDomain: 'not a domain' })).toThrow(
      'Home domain "not a domain" is not a valid domain',
    );
  });
});

describe('renderLookalikeReport', () => {
  it('summarizes a clean report', () => {
    const text = renderLookalikeReport(
      detector.audit({ ORG_URL: 'https://stellar.org' }, { homeDomain: 'stellar.org' }),
      'stellar.toml',
    );
    expect(text).toBe(
      'Lookalike domain audit for stellar.toml\n' +
        `  scanned: 2 URLs and hosts on 1 domain, catalog: ${DEFAULT_BRANDS.length} brands, home domain: stellar.org\n` +
        '  PASS: no lookalike domains\n',
    );
  });

  it('lists findings with their severity, field and signals', () => {
    const failing = renderLookalikeReport(detector.audit({ ORG_URL: 'https://stellaar.org' }), 'x');
    expect(failing).toContain('  FAIL: 1 error(s), 0 warning(s)\n');
    expect(failing).toContain('  - error ORG_URL [typosquat]: stellaar.org is 1 edit from');

    const warnings = renderLookalikeReport(detector.audit({ ORG_URL: 'https://lobstr.com' }), 'x');
    expect(warnings).toContain('  PASS: 0 error(s), 1 warning(s)\n');
    expect(warnings).toContain('  scanned: 1 URLs and hosts on 1 domain,');

    const two = renderLookalikeReport(
      detector.audit({ ORG_URL: 'https://stellar.org', SIGNING: 'https://lobstr.co' }),
      'x',
    );
    expect(two).toContain('  scanned: 2 URLs and hosts on 2 domains,');
  });
});
