import { describe, expect, it } from 'vitest';
import {
  StellarCoreConfigAuditor,
  auditStellarCoreConfig,
  redactCoreConfigSecrets,
} from '../src/horizon/stellarCoreConfigAuditor.js';

const NETWORK = 'Public Global Stellar Network ; September 2015';
const VALIDATOR_KEY = 'GDKXE2OZMJIPOSLNA6N6F2BVCI3O777I2OOCENUJRM466I5DZ7FL7WY';
const SECRET = 'SAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
const ARCHIVE = 'https://history.example.com';
const HOST = 'core.example.com:11625';

function alignedCfg(extra = ''): string {
  return `
NETWORK_PASSPHRASE="${NETWORK}"
NODE_SEED="${SECRET}"
NODE_IS_VALIDATOR=true
UNSAFE_QUORUM=false
QUORUM_SET=["$self"]

[HISTORY.example]
get="curl -sf ${ARCHIVE}/{0} -o {1}"
put="cp {0} /var/lib/stellar/history/{1}"

[[HOME_DOMAINS]]
HOME_DOMAIN="example.com"
QUALITY="HIGH"

[[VALIDATORS]]
NAME="example-validator"
HOME_DOMAIN="example.com"
PUBLIC_KEY="${VALIDATOR_KEY}"
ADDRESS="${HOST}"
HISTORY="curl -sf ${ARCHIVE}/{0} -o {1}"
${extra}
`;
}

function alignedToml(extra = ''): string {
  return `
NETWORK_PASSPHRASE="${NETWORK}"
[[VALIDATORS]]
ALIAS="example-validator"
PUBLIC_KEY="${VALIDATOR_KEY}"
HOST="${HOST}"
HOME_DOMAIN="example.com"
HISTORY="${ARCHIVE}/{0}"
[[HOME_DOMAINS]]
HOME_DOMAIN="example.com"
${extra}
`;
}

describe('redactCoreConfigSecrets', () => {
  it('redacts double, single and unquoted NODE_SEED values', () => {
    const source = [
      'NODE_SEED="SDOUBLE"',
      "NODE_SEED='SSINGLE'",
      'SECRET_KEY = SUNQUOTED',
      'OTHER="keep"',
    ].join('\n');
    const result = redactCoreConfigSecrets(source);
    expect(result.redacted).toBe(true);
    expect(result.source).not.toContain('SDOUBLE');
    expect(result.source).not.toContain('SSINGLE');
    expect(result.source).not.toContain('SUNQUOTED');
    expect(result.source).toContain('OTHER="keep"');
    expect(redactCoreConfigSecrets('OTHER="keep"')).toEqual({
      source: 'OTHER="keep"',
      redacted: false,
    });
  });
});

describe('StellarCoreConfigAuditor', () => {
  it('reports an aligned config as clean and never exposes NODE_SEED', () => {
    const report = auditStellarCoreConfig(alignedCfg(), alignedToml());
    expect(report.ok).toBe(true);
    expect(report.findings).toEqual([]);
    expect(report.secretRedacted).toBe(true);
    expect(JSON.stringify(report)).not.toContain(SECRET);
    expect(report.parity).toMatchObject({
      networkPassphrase: { match: true },
      historyGetUrls: {
        cfg: [ARCHIVE],
        toml: [ARCHIVE],
        onlyInCfg: [],
        onlyInToml: [],
      },
      homeDomains: {
        cfg: ['example.com'],
        toml: ['example.com'],
        onlyInCfg: [],
        onlyInToml: [],
      },
    });
    expect(report.parity.validatorBindings[0]).toMatchObject({
      publicKey: VALIDATOR_KEY,
      cfgAlias: 'example-validator',
      tomlAlias: 'example-validator',
      cfgHost: HOST,
      tomlHost: HOST,
      cfgHomeDomain: 'example.com',
      tomlHomeDomain: 'example.com',
      presentInCfg: true,
      presentInToml: true,
    });
  });

  it('accepts an already parsed toml object and has no secret when none exists', () => {
    const cfg = alignedCfg().replace(`NODE_SEED="${SECRET}"\n`, '');
    const report = new StellarCoreConfigAuditor().audit(cfg, {
      NETWORK_PASSPHRASE: NETWORK,
      VALIDATORS: [
        {
          ALIAS: 'example-validator',
          PUBLIC_KEY: VALIDATOR_KEY,
          HOST,
          HOME_DOMAIN: 'example.com',
          HISTORY: `${ARCHIVE}/{0}`,
        },
      ],
      HOME_DOMAINS: [{ HOME_DOMAIN: 'example.com' }],
    });
    expect(report.ok).toBe(true);
    expect(report.secretRedacted).toBe(false);
  });

  it('reports network passphrase drift with a remediation diff', () => {
    const report = auditStellarCoreConfig(
      alignedCfg(),
      alignedToml().replace(NETWORK, 'Test SDF Network ; September 2015'),
    );
    expect(report.findings).toContainEqual(
      expect.objectContaining({
        code: 'corecfg/network-passphrase-mismatch',
        severity: 'error',
        remediation: expect.stringContaining('- NETWORK_PASSPHRASE'),
      }),
    );
    expect(report.parity.networkPassphrase.match).toBe(false);
  });

  it('reports validator missing in toml and validator missing in core cfg', () => {
    const missingInToml = auditStellarCoreConfig(
      alignedCfg(),
      alignedToml().replace(`PUBLIC_KEY="${VALIDATOR_KEY}"`, 'PUBLIC_KEY="GOTHER"'),
    );
    expect(missingInToml.findings.map((f) => f.code)).toEqual(
      expect.arrayContaining([
        'corecfg/validator-missing-in-toml',
        'corecfg/validator-missing-in-core-cfg',
      ]),
    );

    const noValidators = auditStellarCoreConfig(alignedCfg(), `NETWORK_PASSPHRASE="${NETWORK}"\n`);
    expect(noValidators.findings.map((f) => f.code)).toContain('corecfg/validator-missing-in-toml');
    expect(
      noValidators.findings.find((f) => f.code === 'corecfg/validator-missing-in-toml')
        ?.remediation,
    ).toContain('ALIAS="example-validator"');
  });

  it('reports alias, host and HOME_DOMAIN mismatches with diffs', () => {
    const report = auditStellarCoreConfig(
      alignedCfg().replace('ADDRESS="core.example.com:11625"', 'ADDRESS="other.example.com:11625"'),
      alignedToml()
        .replace('ALIAS="example-validator"', 'ALIAS="renamed"')
        .replace('HOME_DOMAIN="example.com"', 'HOME_DOMAIN="other.example.com"'),
    );
    expect(report.findings.map((f) => f.code)).toEqual(
      expect.arrayContaining([
        'corecfg/validator-alias-mismatch',
        'corecfg/validator-host-mismatch',
        'corecfg/validator-home-domain-mismatch',
      ]),
    );
  });

  it('treats host URLs and case differences as equivalent', () => {
    const report = auditStellarCoreConfig(
      alignedCfg(),
      alignedToml().replace(`HOST="${HOST}"`, 'HOST="https://CORE.EXAMPLE.COM:11625/"'),
    );
    expect(report.findings.map((f) => f.code)).not.toContain('corecfg/validator-host-mismatch');
  });

  it('reports archive URL drift with exact remediation lines', () => {
    const report = auditStellarCoreConfig(
      alignedCfg(),
      alignedToml().replace(ARCHIVE, 'https://old-history.example.com'),
    );
    expect(report.parity.historyGetUrls.onlyInCfg).toEqual([ARCHIVE]);
    expect(report.parity.historyGetUrls.onlyInToml).toEqual(['https://old-history.example.com']);
    const finding = report.findings.find((f) => f.code === 'corecfg/history-url-drift');
    expect(finding?.severity).toBe('error');
    expect(finding?.message).toContain('only in cfg');
    expect(finding?.message).toContain('only in toml');
    expect(finding?.remediation).toContain('+ HISTORY =');
    expect(finding?.remediation).toContain('- HISTORY =');
  });

  it('reports HOME_DOMAIN drift in both directions', () => {
    const report = auditStellarCoreConfig(
      alignedCfg(),
      alignedToml().replaceAll('HOME_DOMAIN="example.com"', 'HOME_DOMAIN="other.example.com"'),
    );
    expect(report.findings.map((f) => f.code)).toContain('corecfg/home-domain-drift');
    expect(report.parity.homeDomains.onlyInCfg).toContain('example.com');
  });

  it('does not report history or home-domain drift when toml uses string lists', () => {
    const cfg = `
NETWORK_PASSPHRASE="${NETWORK}"
HISTORY="curl ${ARCHIVE}/{0}"
HOME_DOMAINS=["example.com", "flat.example.com"]
[[VALIDATORS]]
NAME="v"
PUBLIC_KEY="${VALIDATOR_KEY}"
ADDRESS="${HOST}"
HOME_DOMAIN="example.com"
`;
    const toml = `
NETWORK_PASSPHRASE="${NETWORK}"
HISTORY="curl ${ARCHIVE}/{0}"
HOME_DOMAINS=["example.com", "flat.example.com"]
[[VALIDATORS]]
ALIAS="v"
PUBLIC_KEY="${VALIDATOR_KEY}"
HOST="${HOST}"
HOME_DOMAIN="example.com"
`;
    const report = auditStellarCoreConfig(cfg, toml);
    expect(report.findings.map((f) => f.code)).not.toContain('corecfg/history-url-drift');
    expect(report.findings.map((f) => f.code)).not.toContain('corecfg/home-domain-drift');
  });

  it('flags UNSAFE_QUORUM=true in production but not on testnet', () => {
    const prod = auditStellarCoreConfig(
      alignedCfg().replace('UNSAFE_QUORUM=false', 'UNSAFE_QUORUM=true'),
      alignedToml(),
    );
    expect(prod.findings).toContainEqual(
      expect.objectContaining({ code: 'corecfg/unsafe-quorum-production', severity: 'error' }),
    );

    const testnetCfg = alignedCfg()
      .replace('UNSAFE_QUORUM=false', 'UNSAFE_QUORUM=true')
      .replace(
        `NETWORK_PASSPHRASE="${NETWORK}"`,
        'NETWORK_PASSPHRASE="Test SDF Network ; September 2015"',
      );
    const testnetToml = alignedToml().replace(
      `NETWORK_PASSPHRASE="${NETWORK}"`,
      'NETWORK_PASSPHRASE="Test SDF Network ; September 2015"',
    );
    const testnet = auditStellarCoreConfig(testnetCfg, testnetToml);
    expect(testnet.findings.map((f) => f.code)).not.toContain('corecfg/unsafe-quorum-production');

    const forced = auditStellarCoreConfig(testnetCfg, testnetToml, { production: true });
    expect(forced.findings.map((f) => f.code)).toContain('corecfg/unsafe-quorum-production');
  });

  it('flags missing QUORUM_SET and missing HISTORY put for a full validator', () => {
    const cfg = `
NETWORK_PASSPHRASE="${NETWORK}"
NODE_IS_VALIDATOR=true
UNSAFE_QUORUM=true

[HISTORY.example]
get="curl ${ARCHIVE}/{0}"

[[HOME_DOMAINS]]
HOME_DOMAIN="example.com"

[[VALIDATORS]]
NAME="example-validator"
HOME_DOMAIN="example.com"
PUBLIC_KEY="${VALIDATOR_KEY}"
ADDRESS="${HOST}"
`;
    const report = auditStellarCoreConfig(cfg, alignedToml());
    expect(report.findings.map((f) => f.code)).toEqual(
      expect.arrayContaining([
        'corecfg/unsafe-quorum-production',
        'corecfg/validator-missing-quorum-set',
        'corecfg/full-validator-missing-history-put',
      ]),
    );
  });

  it('accepts a QUORUM_SET table and ignores non-validator NODE_IS_VALIDATOR', () => {
    const cfg = `
NETWORK_PASSPHRASE="${NETWORK}"
NODE_IS_VALIDATOR=true
[QUORUM_SET]
PUBLIC_KEY="${VALIDATOR_KEY}"

[HISTORY.example]
get="curl ${ARCHIVE}/{0}"
put="cp {0} {1}"

[[HOME_DOMAINS]]
HOME_DOMAIN="example.com"

[[VALIDATORS]]
NAME="example-validator"
HOME_DOMAIN="example.com"
PUBLIC_KEY="${VALIDATOR_KEY}"
ADDRESS="${HOST}"
`;
    const report = auditStellarCoreConfig(cfg, alignedToml());
    expect(report.ok).toBe(true);

    const nonValidator = auditStellarCoreConfig(
      `NETWORK_PASSPHRASE="${NETWORK}"\nNODE_IS_VALIDATOR=false\n`,
      `NETWORK_PASSPHRASE="${NETWORK}"\n`,
    );
    expect(nonValidator.ok).toBe(true);
  });

  it('handles legacy validator ALIAS/HOST fields, empty quorum and non-table history', () => {
    const cfg = `
NETWORK_PASSPHRASE="${NETWORK}"
NODE_IS_VALIDATOR=true
QUORUM_SET=""
[HISTORY]
not_a_section=1
[[VALIDATORS]]
ALIAS="legacy"
PUBLIC_KEY="${VALIDATOR_KEY}"
HOST="${HOST}"
HOME_DOMAIN="example.com"
`;
    const toml = `
NETWORK_PASSPHRASE="${NETWORK}"
[[VALIDATORS]]
ALIAS="legacy"
PUBLIC_KEY="${VALIDATOR_KEY}"
HOST="${HOST}"
HOME_DOMAIN="example.com"
`;
    const report = auditStellarCoreConfig(cfg, toml);
    expect(report.findings.map((f) => f.code)).toContain('corecfg/validator-missing-quorum-set');
    expect(report.findings.map((f) => f.code)).toContain(
      'corecfg/full-validator-missing-history-put',
    );
  });

  it('ignores malformed validator entries and missing hosts', () => {
    const cfg = `
NETWORK_PASSPHRASE="${NETWORK}"
VALIDATORS=["not-a-table", { PUBLIC_KEY="${VALIDATOR_KEY}" }, { NAME="no-key", ADDRESS="${HOST}", HOME_DOMAIN="example.com" }]
`;
    const toml = `
NETWORK_PASSPHRASE="${NETWORK}"
VALIDATORS=[{ ALIAS="no-key", HOST="${HOST}" }]
`;
    const report = auditStellarCoreConfig(cfg, toml);
    expect(
      report.parity.validatorBindings.find((v) => v.publicKey === VALIDATOR_KEY),
    ).toMatchObject({ presentInCfg: true, presentInToml: false });
    expect(report.parity.validatorBindings).toHaveLength(1);
  });

  it('redacts nested NODE_SEED keys in toml parse and nested arrays', () => {
    const cfg = `
NETWORK_PASSPHRASE="${NETWORK}"
[[ITEMS]]
NODE_SEED="nested-secret"
`;
    const toml = `
NETWORK_PASSPHRASE="${NETWORK}"
HISTORY="${ARCHIVE}/{0}"
`;
    const report = auditStellarCoreConfig(cfg, toml);
    expect(report.secretRedacted).toBe(true);
    expect(JSON.stringify(report)).not.toContain('nested-secret');
  });

  it('throws sanitized parse errors for invalid toml and cfg', () => {
    expect(() => auditStellarCoreConfig('NODE_SEED="SXX"\nnot toml ===', alignedToml())).toThrow(
      'Could not parse stellar-core.cfg',
    );
    expect(() => auditStellarCoreConfig(alignedCfg(), 'bad ===')).toThrow(
      'Could not parse stellar.toml',
    );
  });
});
