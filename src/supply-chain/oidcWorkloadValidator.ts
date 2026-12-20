/**
 * OIDC workload-identity trust policy auditor.
 *
 * Keyless CI exchanges a short-lived OIDC token for cloud credentials, so the
 * trust policy is the only thing deciding which workflow may overwrite the
 * production `stellar.toml`. Rather than pattern-match on suspicious strings,
 * this audit builds the tokens an attacker could obtain (from another
 * repository, a pull request, an unreviewed branch) and asks whether the policy
 * would admit them. That catches a lax regex, a one-sided `||` and a wildcard
 * `sub` alike, and it stays quiet when a second condition closes the hole.
 *
 * Follows https://docs.github.com/actions/security-for-github-actions/security-hardening-your-deployments.
 */
import { parseYamlDocuments } from '../gitops/yaml.js';
import {
  approximateGlob,
  conditionHolds,
  describeCondition,
  parseAzureExpression,
  parseCel,
  type ClaimCondition,
  type Claims,
  type Matcher,
} from './oidcConditions.js';
import { printable } from './printable.js';

export type CloudProvider = 'aws' | 'gcp' | 'azure';

/** One way a token can be admitted: the issuer and every condition must match. */
export interface TrustGrant {
  /** Where the grant comes from, e.g. `Statement[0]`. */
  id: string;
  provider: CloudProvider;
  effect: 'allow' | 'deny';
  /** Exact issuer URL, or `undefined` when the policy does not pin one. */
  issuer: string | undefined;
  conditions: ClaimCondition[];
  /** Conditions that a token alone cannot decide, such as `aws:SourceIp`. */
  unsupported: string[];
}

export type OidcRule =
  | 'oidc/unpinned-issuer'
  | 'oidc/insecure-issuer'
  | 'oidc/missing-audience'
  | 'oidc/missing-subject'
  | 'oidc/wildcard-subject'
  | 'oidc/arbitrary-repository'
  | 'oidc/pull-request-subject'
  | 'oidc/unlocked-ref'
  | 'oidc/wildcard-ref'
  | 'oidc/wildcard-environment'
  | 'oidc/missing-environment'
  | 'oidc/literal-wildcard'
  | 'oidc/unsupported-condition';

export interface OidcFinding {
  rule: OidcRule;
  severity: 'error' | 'warning';
  /** The {@link TrustGrant.id} at fault. */
  path: string;
  message: string;
  suggestion: string;
}

export interface OidcPolicyReport {
  grants: TrustGrant[];
  findings: OidcFinding[];
  /** `false` when any finding is an error. */
  ok: boolean;
}

export interface TokenCheck {
  claim: string;
  ok: boolean;
  expected: string;
  actual: string;
}

export interface TokenReport {
  /** `true` when the policy would admit a token with these claims. */
  accepted: boolean;
  /** The grant that admitted the token, or the one that came closest. */
  grant?: string;
  checks: TokenCheck[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function toArray(value: unknown): unknown[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

function strings(value: unknown): string[] {
  return toArray(value).map(String);
}

/** Parses a policy file. Errors never quote the source, which may be a misplaced token. */
export function parsePolicySource(source: string): unknown[] {
  if (/^\s*[[{]/.test(source)) {
    try {
      return [JSON.parse(source) as unknown];
    } catch {
      throw new Error('The trust policy is not valid JSON');
    }
  }
  const { documents, errors } = parseYamlDocuments(source);
  const [error] = errors;
  if (error !== undefined) {
    throw new Error(`The trust policy is not valid JSON or YAML (line ${error.line})`);
  }
  return documents.map((document) => document.value);
}

/** Reduces AWS, GCP and Azure trust documents to {@link TrustGrant}s. */
export function normalizeTrustPolicy(document: unknown, prefix = ''): TrustGrant[] {
  if (Array.isArray(document)) {
    return document.flatMap((item, index) => normalizeTrustPolicy(item, `${prefix}[${index}]`));
  }
  if (isRecord(document)) {
    // Wrappers used by `aws iam get-role`, CloudFormation, and the list commands.
    for (const key of [
      'Role',
      'AssumeRolePolicyDocument',
      'workloadIdentityPoolProviders',
      'value',
    ]) {
      if (typeof document[key] === 'object' && document[key] !== null) {
        return normalizeTrustPolicy(document[key], prefix);
      }
    }
    const at = (id: string): string => (prefix === '' ? id : `${prefix}.${id}`);
    if (document.Statement !== undefined) {
      return toArray(document.Statement).flatMap((statement, index) =>
        isRecord(statement) ? awsGrants(statement, at(`Statement[${index}]`)) : [],
      );
    }
    const azure = isRecord(document.properties) ? document.properties : document;
    if (azure.issuer !== undefined || azure.audiences !== undefined) {
      return [azureGrant(azure, at(String(document.name ?? 'federatedCredential')))];
    }
    if (document.oidc !== undefined || document.attributeMapping !== undefined) {
      return gcpGrants(document, at(String(document.name ?? 'provider').replace(/^.*\//, '')));
    }
  }
  throw new Error(
    'Unrecognized trust policy. Expected an AWS role trust policy, a GCP workload identity ' +
      'pool provider, or an Azure federated identity credential.',
  );
}

/** What each AWS string operator means; `undefined` operators are not claim tests. */
const AWS_OPERATORS: Record<string, { op: Matcher['op']; negate?: true; ignoreCase?: true }> = {
  stringequals: { op: 'equals' },
  stringlike: { op: 'glob' },
  stringequalsignorecase: { op: 'equals', ignoreCase: true },
  stringnotequals: { op: 'equals', negate: true },
  stringnotlike: { op: 'glob', negate: true },
  stringnotequalsignorecase: { op: 'equals', negate: true, ignoreCase: true },
};

function awsGrants(statement: Record<string, unknown>, id: string): TrustGrant[] {
  const matchesAction = (actions: unknown): boolean =>
    strings(actions).some((action) =>
      conditionHolds(
        {
          claim: 'action',
          matchers: [{ op: 'glob', value: action }],
          negate: false,
          whenMissing: false,
          ignoreCase: true,
        },
        { action: 'sts:AssumeRoleWithWebIdentity' },
      ),
    );
  const applies =
    statement.Action === undefined
      ? !matchesAction(statement.NotAction)
      : matchesAction(statement.Action);
  if (!applies) return [];

  const principal = isRecord(statement.Principal)
    ? strings(statement.Principal.Federated)
    : // `"Principal": "*"`, or NotPrincipal, which admits everyone but a few.
      ['*'];
  return principal.map((federated): TrustGrant => {
    const provider = /^(?:arn:[^*]*:oidc-provider\/)?([^*:]+)$/.exec(federated)?.[1];
    const conditions: ClaimCondition[] = [];
    const unsupported: string[] = [];

    for (const [operator, tests] of Object.entries(statement.Condition ?? {})) {
      const [, quantifier, name, ifExists] =
        /^(?:(ForAllValues|ForAnyValue):)?(.*?)(IfExists)?$/i.exec(operator) as unknown as [
          string,
          string | undefined,
          string,
          string | undefined,
        ];
      const known = Object.hasOwn(AWS_OPERATORS, name.toLowerCase())
        ? AWS_OPERATORS[name.toLowerCase()]
        : undefined;
      for (const [key, value] of Object.entries(isRecord(tests) ? tests : {})) {
        const colon = key.lastIndexOf(':');
        const host = key.slice(0, colon);
        if (known === undefined || /^(?:aws|sts)$/i.test(host)) {
          unsupported.push(`${operator} ${key}`);
          continue;
        }
        const every = quantifier?.toLowerCase() === 'forallvalues';
        const negate = known.negate === true;
        conditions.push({
          // A key for another provider is never present in this token, so keep it
          // whole: it then names no claim and the condition sees a missing value.
          claim: provider === undefined || host === provider ? key.slice(colon + 1) : key,
          matchers: strings(value).map((text) => ({ op: known.op, value: text })),
          negate,
          // ForAllValues and IfExists pass vacuously when the key is absent.
          whenMissing: negate || every || ifExists !== undefined,
          every,
          ...(known.ignoreCase ? { ignoreCase: true } : {}),
        });
      }
    }
    return {
      id,
      provider: 'aws',
      effect: statement.Effect === 'Deny' ? 'deny' : 'allow',
      issuer: provider === undefined ? undefined : `https://${provider}`,
      conditions,
      unsupported,
    };
  });
}

function exactly(claim: string, values: string[]): ClaimCondition {
  return {
    claim,
    matchers: values.map((value) => ({ op: 'equals', value })),
    negate: false,
    whenMissing: false,
  };
}

function azureGrant(credential: Record<string, unknown>, id: string): TrustGrant {
  const conditions: ClaimCondition[] = [];
  const unsupported: string[] = [];
  const audiences = strings(credential.audiences);
  if (audiences.length > 0) conditions.push(exactly('aud', audiences));
  if (typeof credential.subject === 'string') {
    conditions.push(exactly('sub', [credential.subject]));
  }
  const expression = credential.claimsMatchingExpression;
  const source = isRecord(expression) ? expression.value : expression;
  if (typeof source === 'string') {
    try {
      conditions.push(...parseAzureExpression(source));
    } catch (error) {
      unsupported.push(`claimsMatchingExpression: ${(error as Error).message}`);
    }
  }
  return {
    id,
    provider: 'azure',
    effect: 'allow',
    issuer: typeof credential.issuer === 'string' ? credential.issuer : undefined,
    conditions,
    unsupported,
  };
}

function gcpGrants(provider: Record<string, unknown>, id: string): TrustGrant[] {
  const oidc = isRecord(provider.oidc) ? provider.oidc : {};
  const mapping = isRecord(provider.attributeMapping) ? provider.attributeMapping : {};
  const audiences = strings(oidc.allowedAudiences);
  const base = {
    id,
    provider: 'gcp' as const,
    effect: 'allow' as const,
    issuer: typeof oidc.issuerUri === 'string' ? oidc.issuerUri : undefined,
  };
  // With no list, GCP requires the provider's own resource name as the audience.
  const audience: ClaimCondition =
    audiences.length > 0
      ? exactly('aud', audiences)
      : {
          ...exactly('aud', []),
          matchers: ['https:', ''].map((scheme) => ({
            op: 'glob',
            value: `${scheme}//iam.googleapis.com/${String(provider.name ?? 'projects/*/providers/*')}`,
          })),
        };

  const resolve = (reference: string): string | undefined => {
    const target = /^assertion\./.test(reference)
      ? reference
      : String(mapping[reference] ?? '').replace(/\['([^']+)'\]$/, '.$1');
    return /^assertion\.([^.()[\]\s]+)$/.exec(target)?.[1];
  };
  const condition = provider.attributeCondition;
  if (typeof condition !== 'string' || condition.trim() === '') {
    return [{ ...base, conditions: [audience], unsupported: [] }];
  }
  try {
    return parseCel(condition, resolve).map((conditions) => ({
      ...base,
      conditions: [audience, ...conditions],
      unsupported: [],
    }));
  } catch (error) {
    const unsupported = [`attributeCondition: ${(error as Error).message}`];
    return [{ ...base, conditions: [audience], unsupported }];
  }
}

const PROBE = 'attacker-probe';
/** Claims that say what a token is for, not who it was issued to. */
const NON_IDENTITY_CLAIMS = ['aud', 'iss', 'amr'];

/** How a CI platform spells repositories and refs in its tokens. */
interface Platform {
  name: string;
  subjectPrefix: string;
  /** Subject suffixes that an ordinary workflow can obtain. */
  contexts: string[];
  /** Claims fixed by the repository that the job runs in. */
  repository(owner: string, repo: string): Claims;
  /** Claims of a job on an unreviewed branch, optionally naming an environment. */
  branch(environment: string | undefined): { context: string; claims: Claims };
  /** Claims of a pull-request job, where they differ from a branch job. */
  pullRequest?: { context: string; claims: Claims };
}

const GITHUB: Platform = {
  name: 'GitHub',
  subjectPrefix: 'repo:',
  contexts: ['ref:refs/heads/main', 'pull_request', 'environment:production'],
  repository: (owner, repo) => ({
    repository: `${owner}/${repo}`,
    repository_owner: owner,
    workflow_ref: `${owner}/${repo}/.github/workflows/${PROBE}.yml@refs/heads/${PROBE}`,
  }),
  branch: (environment) => ({
    context: environment === undefined ? `ref:refs/heads/${PROBE}` : `environment:${environment}`,
    claims: { ref: `refs/heads/${PROBE}`, ref_type: 'branch', ref_protected: 'false', environment },
  }),
  pullRequest: {
    context: 'pull_request',
    claims: {
      ref: 'refs/pull/1/merge',
      event_name: 'pull_request',
      ref_protected: 'false',
      environment: undefined,
    },
  },
};

const GITLAB: Platform = {
  name: 'GitLab',
  subjectPrefix: 'project_path:',
  contexts: ['ref_type:branch:ref:main'],
  repository: (owner, repo) => ({ project_path: `${owner}/${repo}`, namespace_path: owner }),
  branch: (environment) => ({
    context: `ref_type:branch:ref:${PROBE}`,
    claims: { ref: PROBE, ref_type: 'branch', ref_protected: 'false', environment },
  }),
};

/** Numeric ids no real account has; a policy that pins ids rejects them. */
const FOREIGN_REPOSITORY_IDS: Claims = { repository_id: '0', project_id: '0' };
const FOREIGN_OWNER_IDS: Claims = {
  repository_owner_id: '0',
  namespace_id: '0',
  enterprise: PROBE,
  enterprise_id: '0',
};

/** Matchers of the conditions that require something of `claim`. */
function positiveMatchers(grant: TrustGrant, claim: string): Matcher[] {
  return grant.conditions
    .filter((condition) => condition.claim === claim && !condition.negate)
    .flatMap((condition) => condition.matchers);
}

function platformOf(grant: TrustGrant): Platform | undefined {
  if (grant.issuer !== undefined && URL.canParse(grant.issuer)) {
    const { hostname, pathname } = new URL(grant.issuer);
    // GitHub Enterprise Server issues from `https://<host>/_services/token`.
    if (hostname === 'token.actions.githubusercontent.com' || pathname === '/_services/token') {
      return GITHUB;
    }
    if (hostname === 'gitlab.com') return GITLAB;
  }
  // Self-managed GitLab, and policies with no usable issuer.
  const subjects = positiveMatchers(grant, 'sub').map(({ value }) => value.replace(/^\^/, ''));
  return [GITHUB, GITLAB].find((platform) =>
    subjects.some((subject) => subject.startsWith(platform.subjectPrefix)),
  );
}

/** Repositories the policy appears to be written for, with wildcards filled in. */
function intendedRepositories(grant: TrustGrant, platform: Platform): [string, string][] {
  const paths = [
    ...positiveMatchers(grant, 'sub')
      .map(approximateGlob)
      .filter((subject) => subject.startsWith(platform.subjectPrefix))
      .map((subject) => subject.slice(platform.subjectPrefix.length).replace(/:.*$/, '')),
    ...['repository', 'project_path'].flatMap((claim) =>
      positiveMatchers(grant, claim).map(approximateGlob),
    ),
    ...['repository_owner', 'namespace_path'].flatMap((claim) =>
      positiveMatchers(grant, claim).map((matcher) => `${approximateGlob(matcher)}/probe`),
    ),
  ];
  const repositories = paths.map((path): [string, string] => {
    const filled = path.replace(/[*?]+/g, 'probe');
    const slash = filled.lastIndexOf('/');
    return slash < 0 ? [filled, 'probe'] : [filled.slice(0, slash), filled.slice(slash + 1)];
  });
  return repositories.length > 0 ? repositories : [['probe-owner', 'probe']];
}

export class OidcWorkloadValidator {
  /** Audits a parsed trust policy for grants that admit untrusted workloads. */
  audit(document: unknown): OidcPolicyReport {
    const grants = normalizeTrustPolicy(document);
    const denies = grants.filter((grant) => grant.effect === 'deny');
    const allows = grants.filter((grant) => grant.effect === 'allow');
    if (allows.length === 0) {
      throw new Error('The policy grants no access to any OIDC web identity');
    }
    const found = allows.flatMap((grant) => this.auditGrant(grant, denies));
    // Alternatives of one CEL expression can repeat a finding word for word.
    const findings = [
      ...new Map(found.map((finding) => [JSON.stringify(finding), finding])).values(),
    ];
    return { grants, findings, ok: findings.every((finding) => finding.severity !== 'error') };
  }

  private auditGrant(grant: TrustGrant, denies: TrustGrant[]): OidcFinding[] {
    const findings: OidcFinding[] = [];
    const add = (
      rule: OidcRule,
      severity: OidcFinding['severity'],
      message: string,
      suggestion: string,
    ): void => void findings.push({ rule, severity, path: grant.id, message, suggestion });
    const admits = (claims: Claims): boolean => couldAdmit(grant, denies, claims);

    if (grant.issuer === undefined || grant.issuer === '' || grant.issuer.includes('*')) {
      add(
        'oidc/unpinned-issuer',
        'error',
        'No single token issuer is pinned, so tokens from any identity provider may be accepted',
        'Name one issuer, e.g. https://token.actions.githubusercontent.com.',
      );
    } else if (!grant.issuer.startsWith('https://')) {
      add(
        'oidc/insecure-issuer',
        'error',
        `Issuer ${grant.issuer} is not an https:// URL, so its signing keys can be replaced in transit`,
        'Use the https:// issuer URL.',
      );
    }

    if (admits({ aud: PROBE })) {
      const present = positiveMatchers(grant, 'aud').length > 0;
      add(
        'oidc/missing-audience',
        'error',
        present
          ? 'The aud condition accepts any audience'
          : 'No aud condition, so a token minted for another service can be replayed here',
        'Require the exact audience, e.g. sts.amazonaws.com or api://AzureADTokenExchange.',
      );
    }

    for (const condition of grant.conditions) {
      const literal = condition.matchers.find(
        ({ op, value }) => op === 'equals' && value.includes('*'),
      );
      if (literal === undefined) continue;
      add(
        'oidc/literal-wildcard',
        'warning',
        `${condition.claim} is compared exactly with "${literal.value}", where * is an ordinary character`,
        'Write the full value, or use a pattern operator such as StringLike if one is intended.',
      );
    }
    for (const text of grant.unsupported) {
      add(
        'oidc/unsupported-condition',
        'warning',
        `Not analyzed: ${text}`,
        'Review this condition by hand, or rewrite it as plain claim comparisons.',
      );
    }
    // With part of the expression unread, every probe would be a guess.
    if (grant.provider !== 'aws' && grant.unsupported.length > 0) return findings;

    const platform = platformOf(grant);
    if (platform === undefined) this.auditGenericSubject(grant, add);
    else this.auditCiSubject(grant, platform, admits, add);
    return findings;
  }

  /** Issuers with no known subject format: only check that something identifies the caller. */
  private auditGenericSubject(
    grant: TrustGrant,
    add: (rule: OidcRule, severity: 'error' | 'warning', message: string, fix: string) => void,
  ): void {
    const identity = grant.conditions.filter(
      (condition) => !condition.negate && !NON_IDENTITY_CLAIMS.includes(condition.claim),
    );
    const open = (matcher: Matcher): boolean => /^\**$/.test(approximateGlob(matcher));
    if (identity.every((condition) => condition.matchers.some(open))) {
      add(
        'oidc/missing-subject',
        'error',
        'Nothing identifies the workload, so every identity of this issuer is trusted',
        'Add an exact condition on the sub claim.',
      );
      return;
    }
    const wildcard = positiveMatchers(grant, 'sub').find(
      (matcher) => matcher.op !== 'equals' && approximateGlob(matcher).includes('*'),
    );
    if (wildcard !== undefined) {
      add(
        'oidc/wildcard-subject',
        'warning',
        `The sub condition is a pattern (${approximateGlob(wildcard)}) and may match more than one workload`,
        'Use an exact sub value.',
      );
    }
  }

  private auditCiSubject(
    grant: TrustGrant,
    platform: Platform,
    admits: (claims: Claims) => boolean,
    add: (rule: OidcRule, severity: 'error' | 'warning', message: string, fix: string) => void,
  ): void {
    const repositories = intendedRepositories(grant, platform);
    const subjects = positiveMatchers(grant, 'sub').map(approximateGlob);
    const contexts = [
      ...platform.contexts,
      ...subjects.flatMap((subject) =>
        (subject.match(/(?:ref_type:|ref:|environment:|pull_request).*$/) ?? []).map((context) =>
          context.replace(/[*?]+/g, 'main'),
        ),
      ),
    ];
    const token = (owner: string, repo: string, context: string, claims: Claims): Claims => ({
      ...platform.repository(owner, repo),
      ...claims,
      sub: `${platform.subjectPrefix}${owner}/${repo}:${context}`,
    });

    /**
     * Severity of a hole, or `undefined` when no probe gets through. Pinning
     * `job_workflow_ref` means only a reviewed workflow can run, yet others can
     * still call it with their own inputs, so it softens the finding.
     */
    const severity = (probes: Claims[]): 'error' | 'warning' | undefined => {
      const admitted = probes.filter(admits);
      if (admitted.length === 0) return undefined;
      const workflow = `${PROBE}/${PROBE}/.github/workflows/${PROBE}.yml@refs/heads/${PROBE}`;
      return admitted.some((claims) => admits({ ...claims, job_workflow_ref: workflow }))
        ? 'error'
        : 'warning';
    };

    const foreign = severity(
      repositories.flatMap(([owner, repo]) =>
        [PROBE, `${owner}-${PROBE}`, `${PROBE}-${owner}`].flatMap((other) =>
          contexts.map((context) =>
            token(other, repo, context, { ...FOREIGN_REPOSITORY_IDS, ...FOREIGN_OWNER_IDS }),
          ),
        ),
      ),
    );
    const sibling = severity(
      repositories.flatMap(([owner, repo]) =>
        [PROBE, `${repo}-${PROBE}`].flatMap((other) =>
          contexts.map((context) => token(owner, other, context, FOREIGN_REPOSITORY_IDS)),
        ),
      ),
    );
    const own = (job: { context: string; claims: Claims }): Claims[] =>
      repositories.map(([owner, repo]) => token(owner, repo, job.context, job.claims));
    const shown = subjects.length > 0 ? ` (sub: ${subjects.join(', ')})` : '';

    if (foreign !== undefined) {
      const identified = grant.conditions.some(
        ({ claim, negate }) => !negate && !NON_IDENTITY_CLAIMS.includes(claim),
      );
      add(
        identified ? 'oidc/arbitrary-repository' : 'oidc/missing-subject',
        foreign,
        `Any ${platform.name} repository, including one an attacker creates, can obtain credentials${shown}`,
        `Pin the repository, e.g. sub = ${platform.subjectPrefix}<owner>/<repo>:${platform.contexts[0]}.`,
      );
    } else if (sibling !== undefined) {
      add(
        'oidc/arbitrary-repository',
        sibling,
        `Every repository under the same owner can obtain credentials, not only the deployment one${shown}`,
        'Name the deployment repository in full, without a wildcard.',
      );
    }

    const pull =
      platform.pullRequest === undefined ? undefined : severity(own(platform.pullRequest));
    if (pull !== undefined) {
      add(
        'oidc/pull-request-subject',
        pull,
        `Pull request workflows can obtain credentials before review${shown}`,
        'Lock the condition to a protected branch or environment.',
      );
    }
    const branch = severity(own(platform.branch(undefined)));
    if (branch !== undefined) {
      add(
        'oidc/unlocked-ref',
        branch,
        `A workflow on any branch can obtain credentials${shown}`,
        'Lock the ref, e.g. refs/heads/main, or require a protected environment.',
      );
    } else if (
      ['sub', 'ref'].some((claim) =>
        positiveMatchers(grant, claim).some(
          (matcher) =>
            matcher.op !== 'equals' && /refs\/(?:heads|tags)\/.*\*/.test(approximateGlob(matcher)),
        ),
      )
    ) {
      add(
        'oidc/wildcard-ref',
        'warning',
        `The ref is a pattern${shown}, so whoever can create a matching branch or tag can deploy`,
        'Name the branch exactly, or protect every ref that matches the pattern.',
      );
    }

    const environment = severity(own(platform.branch(PROBE)));
    if (branch === undefined && environment !== undefined) {
      add(
        'oidc/wildcard-environment',
        environment,
        `Any environment name is accepted${shown}, and a workflow can create one with no protection rules`,
        'Name the protected environment exactly, e.g. environment:production.',
      );
    } else if (
      repositories.some(([owner, repo]) =>
        contexts
          .filter((context) => !context.startsWith('environment:'))
          .some((context) => admits(token(owner, repo, context, { environment: undefined }))),
      )
    ) {
      add(
        'oidc/missing-environment',
        'warning',
        'No deployment environment is required, so its reviewers and branch rules never apply',
        'Deploy from a protected environment and require it in the policy.',
      );
    }
  }

  /**
   * Evaluates token claims against a trust policy, as the cloud would.
   *
   * The signature is not verified: that needs the issuer's keys, and the aim is
   * to test the policy, not to authenticate the token.
   */
  evaluateToken(document: unknown, claims: Claims, now: Date = new Date()): TokenReport {
    const seconds = now.getTime() / 1000;
    const show = (value: unknown): string =>
      value === undefined ? '(missing)' : typeof value === 'string' ? value : JSON.stringify(value);
    const check = (claim: string, ok: boolean, expected: string): TokenCheck => ({
      claim,
      ok,
      expected,
      actual: show(claims[claim]),
    });

    const time = [
      check('exp', typeof claims.exp === 'number' && claims.exp > seconds, 'a time in the future'),
      ...['nbf', 'iat']
        .filter((claim) => claims[claim] !== undefined)
        .map((claim) => check(claim, Number(claims[claim]) <= seconds, 'a time in the past')),
    ];
    const common = [...time, ...consistencyChecks(claims, check)];

    const grants = normalizeTrustPolicy(document);
    const attempts = grants
      .filter((grant) => grant.effect === 'allow')
      .map((grant) => ({
        grant: grant.id,
        checks: [
          check(
            'iss',
            grant.issuer !== undefined && claims.iss === grant.issuer,
            grant.issuer ?? 'a pinned issuer',
          ),
          ...grant.conditions.map((condition) =>
            check(condition.claim, conditionHolds(condition, claims), describeCondition(condition)),
          ),
          // Fail closed: an unreadable condition cannot be shown to hold.
          ...grant.unsupported.map((text) => check(text, false, 'a condition this audit can read')),
        ],
      }));
    const failures = (checks: TokenCheck[]): number => checks.filter(({ ok }) => !ok).length;
    const [best] = attempts.sort((a, b) => failures(a.checks) - failures(b.checks));
    const denied = grants.filter(
      (grant) =>
        grant.effect === 'deny' &&
        (grant.issuer === undefined || grant.issuer === claims.iss) &&
        grant.conditions.every((condition) => conditionHolds(condition, claims)),
    );

    const checks = [
      ...common,
      ...(best?.checks ?? []),
      ...denied.map((grant) => ({
        claim: grant.id,
        ok: false,
        expected: 'no matching Deny statement',
        actual: 'denied',
      })),
    ];
    return {
      accepted: best !== undefined && failures(checks) === 0,
      ...(best === undefined ? {} : { grant: best.grant }),
      checks,
    };
  }
}

/**
 * Could some token carrying `claims` be admitted? Conditions on claims the probe
 * does not mention are assumed to be met, because nothing shows that they block
 * the attacker. A deny only counts when the probe certainly triggers it.
 */
function couldAdmit(grant: TrustGrant, denies: TrustGrant[], claims: Claims): boolean {
  const known = (condition: ClaimCondition): boolean => Object.hasOwn(claims, condition.claim);
  const allowed = grant.conditions.every(
    (condition) => !known(condition) || conditionHolds(condition, claims),
  );
  const denied = denies.some(
    (deny) =>
      (deny.issuer === undefined || deny.issuer === grant.issuer) &&
      deny.unsupported.length === 0 &&
      deny.conditions.every((condition) => known(condition) && conditionHolds(condition, claims)),
  );
  return allowed && !denied;
}

/** A GitHub `sub` repeats other claims; a token where they disagree is not genuine. */
function consistencyChecks(
  claims: Claims,
  check: (claim: string, ok: boolean, expected: string) => TokenCheck,
): TokenCheck[] {
  // The immutable subject format appends numeric ids: `repo:org@1/app@2:...`.
  const subject = String(claims.sub).replace(/@\d+(?=[/:])/g, '');
  const match = /^repo:([^:]+):(?:(ref|environment):(.+))?/.exec(subject);
  if (match === null) return [];
  const expected: [string, string | undefined][] = [['repository', match[1]]];
  if (match[2] !== undefined) expected.push([match[2], match[3]]);
  return expected
    .filter(([claim]) => claims[claim] !== undefined)
    .map(([claim, value]) => check(claim, claims[claim] === value, `${value} (from sub)`));
}

/**
 * Reads the claims of a compact JWT, or of a plain JSON claims object.
 *
 * Errors are fixed strings. `JSON.parse` quotes its input in error messages,
 * and here the input is a live bearer token.
 */
export function decodeTokenClaims(token: string): Claims {
  const text = token.trim();
  const parse = (json: string): Claims => {
    let value: unknown;
    try {
      value = JSON.parse(json);
    } catch {
      value = undefined;
    }
    if (!isRecord(value)) throw new Error('The token is not a well-formed JWT or claims object');
    return value;
  };
  if (text.startsWith('{')) return parse(text);

  const parts = text.split('.');
  if (parts.length !== 3) throw new Error('The token is not a well-formed JWT or claims object');
  const [header, payload] = parts.map((part) => Buffer.from(part, 'base64url').toString('utf8'));
  const { alg } = parse(header as string);
  if (typeof alg !== 'string' || /^(?:none|HS\d+)$/i.test(alg)) {
    throw new Error('The token is unsigned or uses a shared-secret algorithm; no cloud accepts it');
  }
  return parse(payload as string);
}

/** Renders the policy audit, and the token evaluation when there is one. */
export function renderOidcReport(report: OidcPolicyReport, token?: TokenReport): string {
  const lines = [`OIDC trust policy: ${report.ok ? 'PASS' : 'FAIL'}`];
  for (const finding of report.findings) {
    lines.push(
      `${finding.severity} ${finding.rule} at ${finding.path}: ${finding.message}`,
      `  fix: ${finding.suggestion}`,
    );
  }
  if (report.findings.length === 0) lines.push('No misconfigurations found');
  if (token !== undefined) {
    const by = token.grant === undefined ? '' : ` by ${token.grant}`;
    lines.push(`Token: ${token.accepted ? 'ACCEPTED' : 'REJECTED'}${by} (signature not verified)`);
    for (const { claim, ok, expected, actual } of token.checks) {
      lines.push(
        `  ${ok ? 'pass' : 'FAIL'} ${claim}: ${actual}${ok ? '' : ` (expected ${expected})`}`,
      );
    }
  }
  return `${lines.map(printable).join('\n')}\n`;
}
