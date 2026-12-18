import { describe, expect, it } from 'vitest';
import {
  approximateGlob,
  globMatches,
  parseAzureExpression,
  parseCel,
} from '../../src/supply-chain/oidcConditions.js';
import {
  decodeTokenClaims,
  normalizeTrustPolicy,
  OidcWorkloadValidator,
  parsePolicySource,
  renderOidcReport,
} from '../../src/supply-chain/oidcWorkloadValidator.js';

const validator = new OidcWorkloadValidator();
const HOST = 'token.actions.githubusercontent.com';
const ISSUER = `https://${HOST}`;

type Tests = Record<string, unknown>;
/** AWS policy; condition keys without a colon are prefixed with the GitHub host. */
function aws(condition: Record<string, Tests>, extra: object = {}): object {
  const prefixed = Object.fromEntries(
    Object.entries(condition).map(([operator, tests]) => [
      operator,
      Object.fromEntries(
        Object.entries(tests).map(([key, value]) => [
          key.includes(':') ? key : `${HOST}:${key}`,
          value,
        ]),
      ),
    ]),
  );
  return {
    Version: '2012-10-17',
    Statement: [
      {
        Effect: 'Allow',
        Principal: { Federated: `arn:aws:iam::123456789012:oidc-provider/${HOST}` },
        Action: 'sts:AssumeRoleWithWebIdentity',
        Condition: prefixed,
        ...extra,
      },
    ],
  };
}
const aud = { aud: 'sts.amazonaws.com' };
const sub = (value: unknown, operator = 'StringLike'): object =>
  operator === 'StringEquals'
    ? aws({ StringEquals: { ...aud, sub: value } })
    : aws({ StringEquals: aud, [operator]: { sub: value } });
const gcp = (attributeCondition?: string, extra: object = {}): object => ({
  name: 'projects/1/locations/global/workloadIdentityPools/p/providers/github',
  attributeMapping: {
    'google.subject': 'assertion.sub',
    'attribute.repository': "assertion['repository']",
    'attribute.joined': 'assertion.a + assertion.b',
  },
  ...(attributeCondition === undefined ? {} : { attributeCondition }),
  oidc: { issuerUri: ISSUER, allowedAudiences: ['deploy'] },
  ...extra,
});
const azure = (extra: object = {}): object => ({
  name: 'gh',
  issuer: ISSUER,
  subject: 'repo:org/app:environment:production',
  audiences: ['api://AzureADTokenExchange'],
  ...extra,
});
const rules = (policy: unknown): string[] =>
  validator
    .audit(policy)
    .findings.map(({ rule, severity }) => `${severity[0]}:${rule.replace('oidc/', '')}`);

describe('audit: AWS', () => {
  it('accepts a production environment lock with no findings', () => {
    const report = validator.audit(sub('repo:org/app:environment:production', 'StringEquals'));
    expect(report).toMatchObject({ ok: true, findings: [] });
    expect(renderOidcReport(report)).toContain('No misconfigurations found');
  });

  it('passes a refs/heads/main lock but asks for an environment', () => {
    const policy = sub('repo:org/app:ref:refs/heads/main', 'StringEquals');
    expect(rules(policy)).toEqual(['w:missing-environment']);
    expect(validator.audit(policy).ok).toBe(true);
    expect(
      rules(aws({ StringEquals: { ...aud, repository: 'org/app', ref: 'refs/heads/main' } })),
    ).toEqual(['w:missing-environment']);
  });

  it.each<[string, string, string[]]>([
    [
      'any repository of an organization',
      'repo:org/*:*',
      [
        'e:arbitrary-repository',
        'e:pull-request-subject',
        'e:unlocked-ref',
        'w:missing-environment',
      ],
    ],
    [
      'everything',
      '*',
      [
        'e:arbitrary-repository',
        'e:pull-request-subject',
        'e:unlocked-ref',
        'w:missing-environment',
      ],
    ],
    [
      'an organization name prefix',
      'repo:org*:ref:refs/heads/main',
      ['e:arbitrary-repository', 'w:missing-environment'],
    ],
    [
      'a repository name prefix',
      'repo:org/app*:ref:refs/heads/main',
      ['e:arbitrary-repository', 'w:missing-environment'],
    ],
    [
      'any context of one repository',
      'repo:org/app:*',
      ['e:pull-request-subject', 'e:unlocked-ref', 'w:missing-environment'],
    ],
    [
      'pull requests',
      'repo:org/app:pull_request',
      ['e:pull-request-subject', 'w:missing-environment'],
    ],
    ['any branch', 'repo:org/app:ref:refs/heads/*', ['e:unlocked-ref', 'w:missing-environment']],
    [
      'a branch pattern',
      'repo:org/app:ref:refs/heads/release/*',
      ['w:wildcard-ref', 'w:missing-environment'],
    ],
    ['any environment', 'repo:org/app:environment:*', ['e:wildcard-environment']],
  ])('flags %s', (_name, value, expected) => {
    expect(rules(sub(value))).toEqual(expected);
  });

  it('judges a list of subjects by its weakest member', () => {
    expect(rules(sub(['repo:org/app:ref:refs/heads/main', 'repo:org/app:pull_request']))).toEqual([
      'e:pull-request-subject',
      'w:missing-environment',
    ]);
  });

  it('stays quiet when another condition closes the hole', () => {
    expect(
      rules(
        aws({
          StringLike: { sub: 'repo:org/*' },
          StringEquals: { ...aud, repository: 'org/app', environment: 'production' },
        }),
      ),
    ).toEqual([]);
    expect(
      rules(aws({ StringEquals: { ...aud, repository_id: '42', environment: 'production' } })),
    ).toEqual([]);
  });

  it('downgrades a hole that only a reviewed reusable workflow can reach', () => {
    const job_workflow_ref = 'org/ci/.github/workflows/deploy.yml@refs/heads/main';
    const policy = aws({
      StringLike: { sub: 'repo:org/*' },
      StringEquals: { ...aud, job_workflow_ref },
    });
    expect(validator.audit(policy).ok).toBe(true);
    expect(rules(policy)).toContain('w:arbitrary-repository');
  });

  it('flags missing and wildcard audiences and a missing subject', () => {
    expect(rules(aws({ StringEquals: { sub: 'repo:org/app:environment:production' } }))).toEqual([
      'e:missing-audience',
    ]);
    const open = aws({
      StringLike: { aud: '*' },
      StringEquals: { sub: 'repo:org/app:environment:production' },
    });
    expect(validator.audit(open).findings[0]?.message).toContain('accepts any audience');
    expect(rules(aws({ StringEquals: aud }))).toContain('e:missing-subject');
    expect(rules(aws({}, { Condition: undefined }))).toContain('e:missing-subject');
  });

  it('treats conditions that pass vacuously as absent', () => {
    // The key names another provider, so the token never carries it.
    const policy = aws({
      StringEquals: aud,
      'ForAllValues:StringEquals': { 'gitlab.com:sub': 'repo:org/app:environment:production' },
    });
    expect(rules(policy)).toContain('e:arbitrary-repository');
    const ifExists = aws({
      StringEquals: { ...aud, sub: 'repo:org/app:ref:refs/heads/main' },
      StringEqualsIfExists: { environment: 'production' },
    });
    expect(rules(ifExists)).toEqual(['w:missing-environment']);
  });

  it('notes a literal wildcard and conditions it cannot analyze', () => {
    expect(rules(sub('repo:org/app:*', 'StringEquals'))).toEqual(['w:literal-wildcard']);
    const policy = aws({
      StringEquals: { ...aud, sub: 'repo:org/app:environment:production' },
      IpAddress: { 'aws:SourceIp': '10.0.0.0/8' },
      StringLike: { 'sts:RoleSessionName': 'x' },
    });
    expect(rules(policy)).toEqual(['w:unsupported-condition', 'w:unsupported-condition']);
    expect(normalizeTrustPolicy(aws({}, { Condition: { Bool: 'corrupt' } }))).toMatchObject([
      { conditions: [], unsupported: [] },
    ]);
  });

  it('flags principals that do not pin an issuer', () => {
    const condition = { StringEquals: { ...aud, sub: 'repo:org/app:environment:production' } };
    for (const Principal of [
      '*',
      { Federated: '*' },
      { Federated: 'arn:aws:iam::1:oidc-provider/*' },
    ]) {
      expect(rules(aws(condition, { Principal }))).toEqual(['e:unpinned-issuer']);
    }
  });

  it('honours Deny statements and ignores unrelated ones', () => {
    const allow = (aws({ StringEquals: aud, StringLike: { sub: 'repo:org/app:*' } }) as any)
      .Statement[0];
    const deny = (condition: Record<string, Tests>, extra = {}) =>
      (aws(condition, { Effect: 'Deny', ...extra }) as any).Statement[0];
    const guard = deny({ StringNotLike: { sub: 'repo:org/app:environment:production' } });
    const other = { Effect: 'Allow', Principal: { Service: 'ec2' }, Action: ['sts:AssumeRole'] };
    expect(rules({ Statement: [allow, guard, other, 'corrupt'] })).toEqual([]);
    expect(rules({ Statement: [allow, deny({ IpAddress: { 'aws:SourceIp': 'x' } })] })).toContain(
      'e:unlocked-ref',
    );
    expect(() => validator.audit({ Statement: [guard] })).toThrow('grants no access');
    expect(() => validator.audit({ Statement: [other] })).toThrow('grants no access');
  });

  it('understands NotAction and action wildcards', () => {
    const condition = { StringEquals: { ...aud, sub: 'repo:org/app:environment:production' } };
    const grants = (extra: object) => normalizeTrustPolicy(aws(condition, extra)).length;
    expect(grants({ Action: 'STS:assumerole*' })).toBe(1);
    expect(grants({ Action: undefined, NotAction: 'sts:TagSession' })).toBe(1);
    expect(grants({ Action: undefined, NotAction: 'sts:*' })).toBe(0);
  });
});

describe('audit: GCP', () => {
  it.each<[string, string | undefined, string[]]>([
    [
      'no condition',
      undefined,
      ['e:missing-subject', 'e:pull-request-subject', 'e:unlocked-ref', 'w:missing-environment'],
    ],
    [
      'a blank condition',
      ' ',
      ['e:missing-subject', 'e:pull-request-subject', 'e:unlocked-ref', 'w:missing-environment'],
    ],
    [
      'owner only',
      "assertion.repository_owner == 'org'",
      [
        'e:arbitrary-repository',
        'e:pull-request-subject',
        'e:unlocked-ref',
        'w:missing-environment',
      ],
    ],
    [
      'repository and ref',
      "attribute.repository == 'org/app' && assertion.ref == 'refs/heads/main'",
      ['w:missing-environment'],
    ],
    [
      'subject in a list',
      "google.subject in ['repo:org/app:environment:production', 'repo:org/app:environment:staging']",
      [],
    ],
    [
      'an unanchored regex',
      "assertion.repository.matches('org/app$') && assertion.environment == 'production'",
      ['e:arbitrary-repository'],
    ],
    [
      'an anchored regex',
      "assertion.repository.matches('^org/app$') && assertion['environment'] == 'production'",
      [],
    ],
    [
      'one weak alternative',
      "assertion.sub == 'repo:org/app:environment:production' || assertion.sub == 'repo:org/app:pull_request'",
      ['e:pull-request-subject', 'w:missing-environment'],
    ],
    [
      'a negated alternative',
      "!(assertion.repository != 'org/app' || assertion.environment != 'production')",
      [],
    ],
  ])('%s', (_name, condition, expected) => {
    expect(rules(gcp(condition))).toEqual(expected);
  });

  it('uses the provider name when no audience is listed', () => {
    const condition = "assertion.sub == 'repo:org/app:environment:production'";
    const policy = gcp(condition, { oidc: { issuerUri: ISSUER } });
    expect(rules(policy)).toEqual([]);
    const claims = {
      iss: ISSUER,
      exp: 2e9,
      sub: 'repo:org/app:environment:production',
      aud: `https://iam.googleapis.com/${(policy as any).name}`,
    };
    expect(validator.evaluateToken(policy, claims, new Date(0)).accepted).toBe(true);
    expect(rules({ attributeMapping: {}, oidc: 'corrupt' })).toContain('e:unpinned-issuer');
    expect(rules({ oidc: { issuerUri: ISSUER } })).toContain('e:missing-subject');
  });

  it('stops short when it cannot read the whole condition', () => {
    for (const condition of [
      'attribute.joined == "x"',
      'has(assertion.sub)',
      "assertion.sub == 'a' &",
      "assertion.sub.matches('(a+)+')",
    ]) {
      expect(rules(gcp(condition))).toEqual(['w:unsupported-condition']);
    }
  });
});

describe('audit: Azure and other issuers', () => {
  it('accepts an exact credential, bare, in an ARM resource, or in a list', () => {
    expect(rules(azure())).toEqual([]);
    expect(rules({ name: 'x', properties: azure({ name: undefined }) })).toEqual([]);
    expect(validator.audit({ value: [azure(), azure({ name: 'b' })] }).grants).toMatchObject([
      { id: '[0].gh' },
      { id: '[1].b' },
    ]);
    expect(normalizeTrustPolicy({ audiences: [] })[0]?.id).toBe('federatedCredential');
  });

  it('flags incomplete credentials', () => {
    expect(rules(azure({ audiences: undefined }))).toEqual(['e:missing-audience']);
    expect(rules(azure({ issuer: undefined }))).toEqual(['e:unpinned-issuer']);
    expect(rules(azure({ issuer: '' }))).toEqual(['e:unpinned-issuer']);
    expect(rules(azure({ issuer: `http://${HOST}` }))).toEqual(['e:insecure-issuer']);
    expect(rules(azure({ subject: 'repo:org/*' }))).toEqual(['w:literal-wildcard']);
  });

  it('reads flexible matching expressions', () => {
    const flexible = (value: unknown) =>
      rules(azure({ subject: undefined, claimsMatchingExpression: value }));
    expect(
      flexible({
        value: "claims['sub'] matches 'repo:org/app:*' and claims['environment'] eq 'production'",
      }),
    ).toEqual([]);
    expect(flexible("claims['sub'] matches 'repo:org/app:ref:refs/heads/*'")).toContain(
      'e:unlocked-ref',
    );
    expect(flexible('nonsense')).toEqual(['w:unsupported-condition']);
  });

  it('audits GitHub Enterprise Server like GitHub', () => {
    const issuer = 'https://ghe.example/_services/token';
    expect(rules(azure({ issuer, subject: 'repo:org/app:pull_request' }))).toContain(
      'e:pull-request-subject',
    );
  });

  it('audits GitLab, hosted or self-managed', () => {
    const gitlab = (condition: string, issuerUri: string) =>
      rules(gcp(condition, { oidc: { issuerUri, allowedAudiences: ['x'] } }));
    const path = 'project_path:group/sub/app:ref_type:branch:ref:';
    expect(gitlab(`assertion.sub == '${path}main'`, 'https://git.corp.example')).toEqual([
      'w:missing-environment',
    ]);
    expect(
      gitlab(
        `assertion.sub == '${path}main' && assertion.environment == 'production'`,
        'https://gitlab.com',
      ),
    ).toEqual([]);
    expect(gitlab(`assertion.sub.startsWith('${path}')`, 'https://gitlab.com')).toEqual([
      'e:unlocked-ref',
      'w:missing-environment',
    ]);
    expect(gitlab("assertion.namespace_path == 'group'", 'https://gitlab.com')).toContain(
      'e:arbitrary-repository',
    );
  });

  it('only asks other issuers to identify the workload', () => {
    const other = (condition?: string) =>
      rules(
        gcp(condition, { oidc: { issuerUri: 'https://oidc.example', allowedAudiences: ['x'] } }),
      );
    expect(other()).toEqual(['e:missing-subject']);
    expect(other("assertion.sub.startsWith('')")).toEqual(['e:missing-subject']);
    expect(other("assertion.sub != 'bad'")).toEqual(['e:missing-subject']);
    expect(other("assertion.sub == 'deployer'")).toEqual([]);
    expect(other("assertion.email == 'ci@corp.example'")).toEqual([]);
    expect(other("assertion.sub.startsWith('system:')")).toEqual(['w:wildcard-subject']);
  });

  it('rejects documents that are not trust policies', () => {
    for (const document of [null, 'x', {}, { value: 'x' }]) {
      expect(() => validator.audit(document)).toThrow('Unrecognized trust policy');
    }
    const wrapped = { Role: { AssumeRolePolicyDocument: sub('repo:org/app:*') } };
    expect(rules(wrapped)).toContain('e:unlocked-ref');
  });
});

describe('evaluateToken', () => {
  const now = new Date('2026-12-01T00:00:00Z');
  const seconds = now.getTime() / 1000;
  const claims = {
    iss: ISSUER,
    aud: 'sts.amazonaws.com',
    sub: 'repo:org/app:ref:refs/heads/main',
    repository: 'org/app',
    ref: 'refs/heads/main',
    exp: seconds + 300,
    iat: seconds - 10,
    nbf: seconds - 10,
  };
  const policy = sub('repo:org/app:ref:refs/heads/main', 'StringEquals');
  const evaluate = (change: object, document: unknown = policy) =>
    validator.evaluateToken(document, { ...claims, ...change }, now);
  const failed = (change: object, document?: unknown): string[] =>
    evaluate(change, document)
      .checks.filter(({ ok }) => !ok)
      .map(({ claim }) => claim);

  it('accepts a matching token', () => {
    expect(evaluate({})).toMatchObject({ accepted: true, grant: 'Statement[0]' });
    expect(failed({ aud: ['other', 'sts.amazonaws.com'] })).toEqual([]);
  });

  it.each([
    ['expired', { exp: seconds }, ['exp']],
    ['no expiry', { exp: undefined }, ['exp']],
    ['not yet valid', { nbf: seconds + 60 }, ['nbf']],
    ['issued in the future', { iat: seconds + 60 }, ['iat']],
    ['another issuer', { iss: 'https://evil.example' }, ['iss']],
    ['another audience', { aud: 'x' }, ['aud']],
    ['a pull request', { sub: 'repo:org/app:pull_request' }, ['sub']],
    ['a repository that contradicts sub', { repository: 'evil/app' }, ['repository']],
    ['a ref that contradicts sub', { ref: 'refs/heads/dev' }, ['ref']],
    ['no subject', { sub: undefined }, ['sub']],
  ])('rejects %s', (_name, change, expected) => {
    expect(failed(change)).toEqual(expected);
    expect(evaluate(change).accepted).toBe(false);
  });

  it('checks environment, workflow and immutable subjects', () => {
    const job_workflow_ref = 'org/ci/.github/workflows/deploy.yml@refs/heads/main';
    const strict = aws({
      StringLike: { sub: 'repo:org@1/app@2:*' },
      StringEquals: { ...aud, environment: 'production', job_workflow_ref },
    });
    const token = { sub: 'repo:org@1/app@2:environment:production', environment: 'production' };
    expect(failed({ ...token, job_workflow_ref }, strict)).toEqual([]);
    expect(failed(token, strict)).toEqual(['job_workflow_ref']);
    expect(failed({ ...token, environment: 'dev', job_workflow_ref }, strict)).toEqual([
      'environment',
      'environment',
    ]);
  });

  it('reports the closest grant, applies Deny, and fails closed on unread conditions', () => {
    const [allow] = (policy as any).Statement;
    const [far] = (sub('repo:org/other:x', 'StringEquals') as any).Statement;
    const [deny] = (aws({ StringLike: { ref: 'refs/heads/*' } }, { Effect: 'Deny' }) as any)
      .Statement;
    expect(evaluate({}, { Statement: [far, allow] }).grant).toBe('Statement[1]');
    expect(failed({}, { Statement: [allow, deny] })).toEqual(['Statement[1]']);
    expect(failed({ ref: undefined }, { Statement: [allow, deny] })).toEqual([]);
    const anyone = { ...deny, Principal: '*' };
    expect(failed({}, { Statement: [allow, anyone] })).toEqual(['Statement[1]']);
    expect(evaluate({}, { Statement: [deny] })).toMatchObject({ accepted: false });
    expect(evaluate({}, { Statement: [deny] }).grant).toBeUndefined();
    const ip = aws({ StringEquals: aud, IpAddress: { 'aws:SourceIp': 'x' } });
    expect(failed({}, ip)).toEqual(['IpAddress aws:SourceIp']);
    expect(failed({}, azure({ issuer: undefined, subject: claims.sub }))).toContain('iss');
  });

  it('applies AWS set operators to a multi-valued audience', () => {
    const all = aws({ 'ForAllValues:StringEquals': aud });
    expect(failed({ aud: ['sts.amazonaws.com'] }, all)).toEqual([]);
    expect(failed({ aud: ['sts.amazonaws.com', 'x'] }, all)).toEqual(['aud']);
    const not = evaluate({ ref: 'x', sub: 'y' }, aws({ StringNotEquals: { ref: 'x' } }));
    expect(not.checks.at(-1)).toEqual({
      claim: 'ref',
      ok: false,
      expected: 'ref not equals "x"',
      actual: 'x',
    });
  });

  it('renders the evaluation', () => {
    const report = validator.audit(policy);
    expect(renderOidcReport(report, evaluate({}))).toContain(
      'Token: ACCEPTED by Statement[0] (signature not verified)',
    );
    const text = renderOidcReport(
      validator.audit(sub('repo:org/app:*')),
      evaluate({ aud: ['x'], exp: undefined }),
    );
    expect(text).toContain('FAIL aud: ["x"] (expected aud equals "sts.amazonaws.com")');
    expect(text).toContain('FAIL exp: (missing)');
    expect(text).toContain('error oidc/unlocked-ref at Statement[0]');
    const none = validator.evaluateToken({ Statement: [] }, claims);
    expect(renderOidcReport(report, none)).toContain('Token: REJECTED (signature');
  });
});

describe('decodeTokenClaims', () => {
  const part = (value: unknown): string =>
    Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');

  it('reads a JWT or a claims object', () => {
    const jwt = `${part({ alg: 'RS256' })}.${part({ sub: 'x' })}.sig\n`;
    expect(decodeTokenClaims(jwt)).toEqual({ sub: 'x' });
    expect(decodeTokenClaims('{"sub":"x"}')).toEqual({ sub: 'x' });
  });

  it('never repeats the token in an error', () => {
    const secret = 'SuperSecretValue';
    for (const token of [
      secret,
      `${secret}.${secret}.${secret}`,
      `${part({ alg: 'RS256' })}.${part(secret)}.${secret}`,
      `${part({ alg: 'RS256' })}.${part([secret])}.${secret}`,
      `${part({ alg: 'none' })}.${part({ sub: secret })}.`,
      `${part({ alg: 'HS256' })}.${part({ sub: secret })}.x`,
      `${part({})}.${part({ sub: secret })}.x`,
      `{"sub":${secret}`,
    ]) {
      let text = '';
      try {
        decodeTokenClaims(token);
      } catch (error) {
        text = `${(error as Error).stack}${String((error as Error).cause)}`;
      }
      expect(text).toMatch(/not a well-formed|unsigned/);
      expect(text).not.toContain(secret);
      expect(text).not.toContain(part(secret));
    }
  });
});

describe('parsePolicySource', () => {
  it('reads JSON and YAML', () => {
    expect(parsePolicySource('{"a":1}')).toEqual([{ a: 1 }]);
    const yaml = [
      'Statement:',
      '- Effect: Allow',
      '  Principal:',
      `    Federated: arn:aws:iam::1:oidc-provider/${HOST}`,
      '  Action: sts:AssumeRoleWithWebIdentity',
      '  Condition:',
      '    StringEquals:',
      `      ${HOST}:aud: sts.amazonaws.com`,
      `      ${HOST}:sub: repo:org/app:environment:production`,
    ].join('\n');
    expect(rules(parsePolicySource(yaml)[0])).toEqual([]);
  });

  it('does not quote the source in an error', () => {
    expect(() => parsePolicySource('eyJhbGciOi.secret')).toThrow(
      'The trust policy is not valid JSON or YAML (line 1)',
    );
    expect(() => parsePolicySource('{eyJhbGciOi')).toThrow(/^The trust policy is not valid JSON$/);
  });
});

describe('condition parsing', () => {
  const claim = (reference: string): string | undefined =>
    /^assertion\.(\w+)$/.exec(reference)?.[1];
  const cel = (source: string) => parseCel(source, claim);

  it.each([
    "assertion.a == 'x' assertion.b",
    'assertion.a ==',
    'assertion.a == assertion.b',
    'assertion.a',
    "assertion.a.size('x')",
    "assertion.a.toString('x')",
    'assertion.a in assertion.b',
    "assertion.a in ['x'",
    "assertion.a.startsWith('x'",
    "(assertion.a == 'x'",
    "'x' > assertion.a",
    "'x' assertion.a",
    "== 'x'",
    '',
    'assertion.',
    "unknown.a == 'x'",
    "assertion.a.matches('[')",
    `assertion.a.matches('${'a*'.repeat(9)}')`,
    `${'('.repeat(200)}`,
    `${'!'.repeat(200)}true`,
    Array(300).fill("assertion.a == 'x'").join(' || '),
    Array(9).fill("(assertion.a == 'x' || assertion.b == 'y')").join(' && '),
  ])('rejects %j', (source) => {
    expect(() => cel(source)).toThrow();
  });

  it('reads literals on the left, constants, raw strings and methods', () => {
    expect(cel("'x' == assertion.a && 'y' != assertion.b && 'z' in assertion.c")).toMatchObject([
      [
        { claim: 'a', negate: false },
        { claim: 'b', negate: true },
        { claim: 'c', negate: false },
      ],
    ]);
    expect(cel('true')).toEqual([[]]);
    expect(cel('!true || false')).toEqual([]);
    expect(cel("!(assertion.a == 'x' && assertion.b == 'y')")).toHaveLength(2);
    expect(cel(`assertion.a.matches(r"^a\\.b$")`)[0]?.[0]?.matchers).toEqual([
      { op: 'regex', value: '^a\\.b$' },
    ]);
    expect(cel("assertion.a.endsWith('it\\'s') || assertion.a.contains('b')")).toMatchObject([
      [{ matchers: [{ op: 'suffix', value: "it's" }] }],
      [{ matchers: [{ op: 'contains' }] }],
    ]);
  });

  it('reads hostile strings in linear time', () => {
    for (const source of [`'${"\\'".repeat(100_000)}`, `'x${'\t'.repeat(100_000)}`, "'\\"]) {
      expect(() => cel(source)).toThrow('unterminated string');
    }
    expect(() => parseAzureExpression('\t'.repeat(100_000))).toThrow('unrecognized');
  });

  it('matches globs in linear time', () => {
    expect(globMatches('a*b?d', 'axxbcd')).toBe(true);
    expect(globMatches('a*', 'b')).toBe(false);
    expect(globMatches('ab', 'a')).toBe(false);
    expect(globMatches('a', 'ab')).toBe(false);
    expect(globMatches('a**', 'a')).toBe(true);
    const start = performance.now();
    expect(globMatches(`${'a*'.repeat(30)}b`, 'a'.repeat(5_000))).toBe(false);
    expect(performance.now() - start).toBeLessThan(2_000);
  });

  it('evaluates and renders every matcher kind', () => {
    const condition =
      "assertion.sub.endsWith(':ref:refs/heads/main') && assertion.sub.contains('org/app') && assertion.sub.startsWith('repo:org/app:')";
    expect(rules(gcp(condition))).toEqual(['w:missing-environment']);
    expect(approximateGlob({ op: 'suffix', value: 'x' })).toBe('*x');
    expect(approximateGlob({ op: 'contains', value: 'x' })).toBe('*x*');
    expect(approximateGlob({ op: 'regex', value: '^repo:org/[^/]+:a\\.b.*$' })).toBe(
      'repo:org/*:a.b*',
    );
    expect(
      rules(
        aws({
          StringEqualsIgnoreCase: { ...aud, sub: 'REPO:Org/App:environment:production' },
          StringNotEqualsIgnoreCase: { actor: 'mallory' },
        }),
      ),
    ).toEqual([]);
    for (const bad of [
      '',
      "claims['a'] ne 'b'",
      "claims['a'] eq 'b' or claims['c'] eq 'd'",
      "claims['a'] eq 'b' and",
    ]) {
      expect(() => parseAzureExpression(bad)).toThrow('unrecognized');
    }
  });
});
