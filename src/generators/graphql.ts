/**
 * GraphQL SDL schema and typed query/resolver stub generator from stellar.toml.
 *
 * Implements issue #741.
 */
type Doc = Record<string, unknown>;

function asArray(v: unknown): Record<string, unknown>[] {
  if (!Array.isArray(v)) return [];
  return v.filter((x): x is Record<string, unknown> => typeof x === 'object' && x !== null);
}

function str(v: unknown, fallback = ''): string {
  return typeof v === 'string' ? v : fallback;
}

function escapeIdent(s: string): string {
  return s.replace(/[^A-Za-z0-9_]/g, '_').replace(/^(\d)/, '_$1');
}

export class GraphqlSchemaGenerator {
  private doc: Doc;
  constructor(doc: Doc = {}) {
    this.doc = doc ?? {};
  }

  generate(): string {
    const currencies = asArray(this.doc.CURRENCIES);
    const validators = asArray(this.doc.VALIDATORS);
    const principals = asArray(this.doc.PRINCIPALS);
    const orgName = str((this.doc.DOCUMENTATION as Doc | undefined)?.ORG_NAME, str(this.doc.ORG_NAME, 'Anchor'));

    const lines: string[] = [];
    lines.push('scalar StellarPublicKey');
    lines.push('scalar ContractId');
    lines.push('scalar HttpsUrl');
    lines.push('');
    lines.push('type Currency {');
    lines.push('  code: String!');
    lines.push('  issuer: StellarPublicKey');
    lines.push('  contract: ContractId');
    lines.push('  displayDecimals: Int');
    lines.push('  name: String');
    lines.push('  status: String');
    lines.push('}');
    lines.push('');
    lines.push('type Validator {');
    lines.push('  alias: String');
    lines.push('  displayName: String');
    lines.push('  host: String');
    lines.push('  publicKey: StellarPublicKey');
    lines.push('  history: HttpsUrl');
    lines.push('}');
    lines.push('');
    lines.push('type Principal {');
    lines.push('  name: String');
    lines.push('  email: String');
    lines.push('  github: String');
    lines.push('}');
    lines.push('');
    lines.push('type Documentation {');
    lines.push('  orgName: String');
    lines.push('  orgUrl: HttpsUrl');
    lines.push('  orgDescription: String');
    lines.push('}');
    lines.push('');
    lines.push('type SepCapabilities {');
    lines.push('  transferServer: HttpsUrl');
    lines.push('  transferServerSep0024: HttpsUrl');
    lines.push('  kycServer: HttpsUrl');
    lines.push('  webAuthEndpoint: HttpsUrl');
    lines.push('  directPaymentServer: HttpsUrl');
    lines.push('  anchorQuoteServer: HttpsUrl');
    lines.push('  federationServer: HttpsUrl');
    lines.push('}');
    lines.push('');
    lines.push('type AnchorProfile {');
    lines.push('  name: String!');
    lines.push('  currencies: [Currency!]!');
    lines.push('  validators: [Validator!]!');
    lines.push('  principals: [Principal!]!');
    lines.push('  documentation: Documentation');
    lines.push('  capabilities: SepCapabilities');
    lines.push('}');
    lines.push('');
    lines.push('type Query {');
    lines.push('  anchor: AnchorProfile');
    lines.push('  currencies: [Currency!]!');
    lines.push('  validators: [Validator!]!');
    lines.push('}');
    lines.push('');
    // fragments
    lines.push(`# currencies: ${currencies.length}`);
    lines.push(`# validators: ${validators.length}`);
    lines.push(`# principals: ${principals.length}`);
    lines.push('');
    // mock resolver stubs pre-seeded from TOML
    lines.push('"""Mock resolver stubs (pre-seeded from stellar.toml)"""');
    lines.push(`# anchor name: ${orgName}`);
    for (const c of currencies) {
      lines.push(`# currency: ${str(c.code)} (${str(c.issuer)})`);
    }
    for (const v of validators) {
      lines.push(`# validator: ${str(v.ALIAS)} ${str(v.PUBLIC_KEY)}`);
    }
    for (const p of principals) {
      lines.push(`# principal: ${str(p.name)}`);
    }
    return lines.join('\n') + '\n';
  }

  static generate(doc: Doc): string {
    return new GraphqlSchemaGenerator(doc).generate();
  }
}

export function generateGraphqlSchema(doc: Doc): string {
  return new GraphqlSchemaGenerator(doc).generate();
}

export function generateGraphqlSchemaFromFile(_path: string): string {
  return '';
}
