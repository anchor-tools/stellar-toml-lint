/**
 * The common model behind every cloud's OIDC trust policy.
 *
 * AWS writes conditions as JSON operators, GCP as CEL, Azure as exact fields or
 * a small matching expression. All of them reduce to the same thing: a list of
 * alternatives ("grants"), each a conjunction of tests on token claims. Once a
 * policy is in that form, the same code can both audit it and evaluate a token
 * against it, and the two cannot disagree.
 */

export type Claims = Record<string, unknown>;

export interface Matcher {
  op: 'equals' | 'glob' | 'prefix' | 'suffix' | 'contains' | 'regex';
  value: string;
}

/** One test on one claim: it holds when any matcher accepts the claim. */
export interface ClaimCondition {
  claim: string;
  matchers: Matcher[];
  /** Invert the result. */
  negate: boolean;
  /** Result when the token lacks the claim. */
  whenMissing: boolean;
  /** For a multi-valued claim: must every value match, or just one? */
  every?: boolean;
  ignoreCase?: boolean;
}

/** Raised for CEL this module does not model. */
export class UnsupportedExpressionError extends Error {}

/** More alternatives than any sane policy has; stops exponential expansion. */
const MAX_ALTERNATIVES = 256;
const MAX_NESTING = 64;

/** Linear-time glob match. A regex built from `*a*a*a*b` could backtrack for hours. */
export function globMatches(pattern: string, value: string): boolean {
  let p = 0;
  let v = 0;
  let star = -1;
  let resume = 0;
  while (v < value.length) {
    if (pattern[p] === '*') {
      star = p++;
      resume = v;
    } else if (p < pattern.length && (pattern[p] === '?' || pattern[p] === value[v])) {
      p++;
      v++;
    } else if (star >= 0) {
      p = star + 1;
      v = ++resume;
    } else {
      return false;
    }
  }
  return /^\**$/.test(pattern.slice(p));
}

function matcherAccepts({ op, value }: Matcher, actual: string): boolean {
  switch (op) {
    case 'equals':
      return actual === value;
    case 'glob':
      return globMatches(value, actual);
    case 'prefix':
      return actual.startsWith(value);
    case 'suffix':
      return actual.endsWith(value);
    case 'contains':
      return actual.includes(value);
    case 'regex':
      return new RegExp(value, 'u').test(actual);
  }
}

/** Evaluates one condition against a token's claims. */
export function conditionHolds(condition: ClaimCondition, claims: Claims): boolean {
  const raw = Object.hasOwn(claims, condition.claim) ? claims[condition.claim] : undefined;
  if (raw === undefined || raw === null) return condition.whenMissing;
  const fold = (text: string): string => (condition.ignoreCase ? text.toLowerCase() : text);
  const accepts = (value: unknown): boolean =>
    condition.matchers.some((matcher) =>
      matcherAccepts({ op: matcher.op, value: fold(matcher.value) }, fold(String(value))),
    );
  const values: unknown[] = Array.isArray(raw) ? raw : [raw];
  const matched = condition.every ? values.every(accepts) : values.some(accepts);
  return matched !== condition.negate;
}

/** Shows a condition the way a policy author would read it. */
export function describeCondition(condition: ClaimCondition): string {
  const values = condition.matchers.map(({ op, value }) => `${op} "${value}"`).join(' or ');
  return `${condition.claim} ${condition.negate ? 'not ' : ''}${values}`;
}

type Token = { kind: 'string' | 'word' | 'symbol'; text: string };

/** Splits CEL, or an Azure claims expression, into tokens in a single pass. */
function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  const pattern = /\s+|(r?)(['"])|([A-Za-z_]\w*|\d+)|(&&|\|\||==|!=|[!()[\],.])/gy;
  while (pattern.lastIndex < source.length) {
    const at = pattern.lastIndex;
    const match = pattern.exec(source);
    if (match === null) {
      throw new UnsupportedExpressionError(`unexpected "${source[at]}" at offset ${at}`);
    }
    const [, raw, quote, word, symbol] = match;
    if (quote !== undefined) {
      // Scanned by hand: a regex for escaped strings can backtrack.
      let text = '';
      let end = pattern.lastIndex;
      for (; source[end] !== quote; end++) {
        // A backslash always takes the next character with it. Raw strings
        // (r'...') keep the backslash, which is how regexes are written.
        if (source[end] === '\\') {
          if (raw === 'r') text += '\\';
          end++;
        }
        if (end >= source.length) throw new UnsupportedExpressionError('unterminated string');
        text += source[end];
      }
      pattern.lastIndex = end + 1;
      tokens.push({ kind: 'string', text });
    } else if (word !== undefined) {
      tokens.push({ kind: 'word', text: word });
    } else if (symbol !== undefined) {
      tokens.push({ kind: 'symbol', text: symbol });
    }
  }
  return tokens;
}

/** Alternatives in disjunctive normal form: the outer list is OR, the inner AND. */
type Alternatives = ClaimCondition[][];

function either(left: Alternatives, right: Alternatives): Alternatives {
  const all = [...left, ...right];
  if (all.length > MAX_ALTERNATIVES) throw new UnsupportedExpressionError('too many alternatives');
  return all;
}

function both(left: Alternatives, right: Alternatives): Alternatives {
  if (left.length * right.length > MAX_ALTERNATIVES) {
    throw new UnsupportedExpressionError('too many alternatives');
  }
  return left.flatMap((a) => right.map((b) => [...a, ...b]));
}

const METHODS: Record<string, Matcher['op']> = {
  startsWith: 'prefix',
  endsWith: 'suffix',
  contains: 'contains',
  matches: 'regex',
};

/**
 * Parses the CEL subset used in GCP attribute conditions into alternatives.
 *
 * `resolveClaim` maps a reference such as `assertion.sub` or
 * `attribute.repository` to a token claim, or returns `undefined`.
 */
export function parseCel(
  source: string,
  resolveClaim: (reference: string) => string | undefined,
): Alternatives {
  const tokens = tokenize(source);
  let position = 0;

  const accept = (text: string): boolean => {
    const token = tokens[position];
    if (token === undefined || token.kind === 'string' || token.text !== text) return false;
    position++;
    return true;
  };
  const expect = (text: string): void => {
    if (!accept(text)) throw new UnsupportedExpressionError(`expected "${text}"`);
  };
  const literal = (): string => {
    const token = tokens[position++];
    if (token?.kind !== 'string') throw new UnsupportedExpressionError('expected a string');
    return token.text;
  };
  const list = (): string[] => {
    const values: string[] = [];
    do values.push(literal());
    while (accept(','));
    expect(']');
    return values;
  };
  /** Reads `a.b.c` or `a['b']`, stopping before a method call. */
  const reference = (): string => {
    const first = tokens[position++];
    if (first?.kind !== 'word') throw new UnsupportedExpressionError('expected a claim reference');
    const parts = [first.text];
    for (;;) {
      if (accept('[')) {
        parts.push(literal());
        expect(']');
      } else if (tokens[position]?.text === '.' && tokens[position + 2]?.text !== '(') {
        position++;
        parts.push(tokens[position++]?.text ?? '');
      } else {
        const claim = resolveClaim(parts.join('.'));
        if (claim === undefined) {
          throw new UnsupportedExpressionError(`"${parts.join('.')}" does not map to a claim`);
        }
        return claim;
      }
    }
  };

  // CEL raises an error on a missing claim, which denies access either way.
  const test = (claim: string, matchers: Matcher[], negate: boolean): Alternatives => {
    for (const { op, value } of matchers) if (op === 'regex') assertRegex(value);
    return [[{ claim, matchers, negate, whenMissing: false }]];
  };
  const equals = (value: string): Matcher => ({ op: 'equals', value });

  const comparison = (negate: boolean): Alternatives => {
    if (tokens[position]?.kind === 'string') {
      const value = literal();
      if (accept('==')) return test(reference(), [equals(value)], negate);
      if (accept('!=')) return test(reference(), [equals(value)], !negate);
      expect('in');
      return test(reference(), [equals(value)], negate);
    }
    const claim = reference();
    if (accept('==')) return test(claim, [equals(literal())], negate);
    if (accept('!=')) return test(claim, [equals(literal())], !negate);
    if (accept('in')) {
      expect('[');
      return test(claim, list().map(equals), negate);
    }
    expect('.');
    // `reference` stops at a dot only when a name and `(` follow it.
    const { text: method } = tokens[position++] as Token;
    const op = Object.hasOwn(METHODS, method) ? METHODS[method] : undefined;
    if (op === undefined) throw new UnsupportedExpressionError(`unknown method "${method}"`);
    expect('(');
    const value = literal();
    expect(')');
    return test(claim, [{ op, value }], negate);
  };

  // Negation is pushed down to the comparisons, swapping AND and OR on the way.
  const unary = (negate: boolean, depth: number): Alternatives => {
    if (depth > MAX_NESTING) throw new UnsupportedExpressionError('nested too deeply');
    if (accept('!')) return unary(!negate, depth + 1);
    if (accept('(')) {
      const inner = disjunction(negate, depth + 1);
      expect(')');
      return inner;
    }
    for (const constant of [true, false]) {
      // `true` is one alternative with no conditions; `false` is no alternative.
      if (accept(String(constant))) return constant !== negate ? [[]] : [];
    }
    return comparison(negate);
  };
  const conjunction = (negate: boolean, depth: number): Alternatives => {
    let result = unary(negate, depth);
    while (accept('&&')) result = (negate ? either : both)(result, unary(negate, depth));
    return result;
  };
  const disjunction = (negate: boolean, depth: number): Alternatives => {
    let result = conjunction(negate, depth);
    while (accept('||')) result = (negate ? both : either)(result, conjunction(negate, depth));
    return result;
  };

  const result = disjunction(false, 0);
  if (position < tokens.length) {
    throw new UnsupportedExpressionError(`unexpected "${tokens[position]?.text}"`);
  }
  return result;
}

/**
 * Accepts only patterns that run in linear time here.
 *
 * GCP uses RE2, which cannot backtrack; JavaScript's engine can, and the policy
 * file is untrusted input. Nested or repeated-group quantifiers are the cause.
 */
function assertRegex(pattern: string): void {
  if (/[)][*+{]/.test(pattern) || (pattern.match(/[*+{]/g) ?? []).length > 8) {
    throw new UnsupportedExpressionError('the regular expression is too complex');
  }
  try {
    new RegExp(pattern, 'u');
  } catch {
    throw new UnsupportedExpressionError('the regular expression is invalid');
  }
}

/** Parses Azure's `claims['x'] eq 'y' and claims['z'] matches 'w*'`. */
export function parseAzureExpression(source: string): ClaimCondition[] {
  const tokens = tokenize(source);
  const conditions: ClaimCondition[] = [];
  // Each clause is claims [ 'x' ] eq 'y', six tokens, with `and` in between.
  for (let at = 0; ; at += 7) {
    const clause = tokens.slice(at, at + 6);
    const shape = clause.map(({ kind, text }) => (kind === 'string' ? "''" : text.toLowerCase()));
    const operator = /^claims \[ '' \] (eq|matches) ''$/.exec(shape.join(' '))?.[1];
    const next = tokens[at + 6];
    if (operator === undefined || (next !== undefined && next.text.toLowerCase() !== 'and')) {
      throw new UnsupportedExpressionError('unrecognized claims expression');
    }
    const [, , claim, , , value] = clause as [Token, Token, Token, Token, Token, Token];
    const op = operator === 'eq' ? 'equals' : 'glob';
    conditions.push({
      claim: claim.text,
      matchers: [{ op, value: value.text }],
      negate: false,
      whenMissing: false,
    });
    if (next === undefined) return conditions;
  }
}

/** A glob-like rendering of a matcher, used to read repository names out of it. */
export function approximateGlob({ op, value }: Matcher): string {
  switch (op) {
    case 'prefix':
      return `${value}*`;
    case 'suffix':
      return `*${value}`;
    case 'contains':
      return `*${value}*`;
    case 'regex':
      return value
        .replace(/^\^|\$$/g, '')
        .replace(/(?:\[[^\]]*\]|\\[wSdD]|(?<!\\)\.)[*+]/g, '*')
        .replace(/\\(.)/g, '$1');
    default:
      return value;
  }
}
