/**
 * AsyncAPI 3.0 specification generator. Implements issue #744.
 */
type Doc = Record<string, unknown>;

function asArray(v: unknown): Record<string, unknown>[] {
  if (!Array.isArray(v)) return [];
  return v.filter((x): x is Record<string, unknown> => typeof x === 'object' && x !== null);
}
function str(v: unknown, fallback = ''): string {
  return typeof v === 'string' ? v : fallback;
}

export interface AsyncApiDocument {
  asyncapi: string;
  info: { title: string; version: string; description: string };
  servers: Record<string, { host: string; protocol: string }>;
  channels: Record<string, unknown>;
  operations: Record<string, unknown>;
  components: { messages: Record<string, unknown>; securitySchemes?: Record<string, unknown> };
}

export class AsyncApiGenerator {
  private doc: Doc;
  constructor(doc: Doc = {}) {
    this.doc = doc ?? {};
  }

  build(): AsyncApiDocument {
    const currencies = asArray(this.doc.CURRENCIES);
    const orgName = str((this.doc.DOCUMENTATION as Doc | undefined)?.ORG_NAME, 'Stellar Anchor');
    const transferSep24 = str(this.doc.TRANSFER_SERVER_SEP0024);
    const directPayment = str(this.doc.DIRECT_PAYMENT_SERVER);
    const horizon = str(this.doc.HORIZON_URL);

    const channels: Record<string, unknown> = {};
    const operations: Record<string, unknown> = {};
    const messages: Record<string, unknown> = {};

    if (transferSep24) {
      const ch = 'sep24Interactive';
      channels[ch] = {
        address: transferSep24,
        messages: { sep24Deposit: { $ref: '#/components/messages/Sep24Deposit' } },
      };
      operations[`send${ch}`] = {
        action: 'send',
        channel: { $ref: `#/channels/${ch}` },
        messages: [{ $ref: '#/components/messages/Sep24Deposit' }],
      };
      messages.Sep24Deposit = {
        name: 'Sep24Deposit',
        payload: {
          type: 'object',
          properties: { type: { type: 'string' }, amount: { type: 'string' } },
        },
      };
    }
    if (directPayment) {
      const ch = 'sep31Callback';
      channels[ch] = {
        address: directPayment,
        messages: { sep31Status: { $ref: '#/components/messages/Sep31Status' } },
      };
      operations[`receive${ch}`] = {
        action: 'receive',
        channel: { $ref: `#/channels/${ch}` },
        messages: [{ $ref: '#/components/messages/Sep31Status' }],
      };
      messages.Sep31Status = {
        name: 'Sep31Status',
        payload: {
          type: 'object',
          properties: { id: { type: 'string' }, status: { type: 'string' } },
        },
      };
    }
    if (horizon) {
      const ch = 'horizonPayments';
      channels[ch] = {
        address: horizon,
        messages: { horizonPayment: { $ref: '#/components/messages/HorizonPayment' } },
      };
      operations[`receive${ch}`] = {
        action: 'receive',
        channel: { $ref: `#/channels/${ch}` },
        messages: [{ $ref: '#/components/messages/HorizonPayment' }],
      };
      messages.HorizonPayment = {
        name: 'HorizonPayment',
        payload: {
          type: 'object',
          properties: { id: { type: 'string' }, amount: { type: 'string' } },
        },
      };
    }
    for (const c of currencies) {
      if (typeof c.contract === 'string' && c.contract) {
        const ch = `soroban_${String(c.code)
          .toLowerCase()
          .replace(/[^a-z0-9]/g, '')}`;
        channels[ch] = {
          address: c.contract,
          messages: { sorobanEvent: { $ref: '#/components/messages/SorobanEvent' } },
        };
        operations[`receive${ch}`] = {
          action: 'receive',
          channel: { $ref: `#/channels/${ch}` },
          messages: [{ $ref: '#/components/messages/SorobanEvent' }],
        };
      }
    }
    if (!messages.SorobanEvent) {
      messages.SorobanEvent = {
        name: 'SorobanEvent',
        payload: {
          type: 'object',
          properties: { topic: { type: 'string' }, value: { type: 'string' } },
        },
      };
    }

    const servers: Record<string, { host: string; protocol: string }> = {};
    if (horizon) servers.horizon = { host: horizon.replace(/^https?:\/\//, ''), protocol: 'https' };

    return {
      asyncapi: '3.0.0',
      info: {
        title: `${orgName} Events`,
        version: '1.0.0',
        description: 'Auto-generated AsyncAPI 3.0 document from stellar.toml',
      },
      servers,
      channels,
      operations,
      components: {
        messages,
        securitySchemes: {
          sep10Bearer: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' },
          hmacSha256: {
            type: 'http',
            scheme: 'bearer',
            description: 'HMAC-SHA256 webhook signature',
          },
        },
      },
    };
  }

  generate(format: 'yaml' | 'json' = 'yaml'): string {
    const d = this.build();
    if (format === 'json') return JSON.stringify(d, null, 2) + '\n';
    return toYaml(d) + '\n';
  }

  static generate(doc: Doc, format: 'yaml' | 'json' = 'yaml'): string {
    return new AsyncApiGenerator(doc).generate(format);
  }
}

export function generateAsyncApi(doc: Doc, format: 'yaml' | 'json' = 'yaml'): string {
  return new AsyncApiGenerator(doc).generate(format);
}

function toYaml(value: unknown, indent = 0): string {
  const pad = ' '.repeat(indent);
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) {
    if (value.length === 0) return '[]';
    return value.map((v) => `${pad}- ${toYaml(v, indent + 2).trimStart()}`).join('\n');
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) return '{}';
    return entries
      .map(([k, v]) => {
        if (
          typeof v === 'object' &&
          v !== null &&
          !Array.isArray(v) &&
          Object.keys(v as object).length > 0
        ) {
          return `${pad}${k}:\n${toYaml(v, indent + 2)}`;
        }
        if (Array.isArray(v) && v.length > 0) {
          return `${pad}${k}:\n${toYaml(v, indent + 2)}`;
        }
        return `${pad}${k}: ${toYaml(v, 0)}`;
      })
      .join('\n');
  }
  return String(value);
}
