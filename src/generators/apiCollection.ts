import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { parse } from 'smol-toml';

export type CollectionFormat = 'postman' | 'bruno';

export interface ApiCollectionOptions {
  format: CollectionFormat;
  /** Produce deterministic IDs and ordering for reproducible tests */
  deterministic?: boolean;
  /** Optional collection name override */
  name?: string;
}

export interface PostmanVariable {
  key: string;
  value: string;
  type?: string;
}

export interface PostmanEvent {
  listen: 'prerequest' | 'test';
  script: {
    type: 'text/javascript';
    exec: string[];
  };
}

export interface PostmanRequestItem {
  name: string;
  request: {
    method: 'GET' | 'POST' | 'PUT';
    header: { key: string; value: string; type?: string }[];
    url: {
      raw: string;
      host?: string[];
      path?: string[];
      query?: { key: string; value: string }[];
    };
    body?: {
      mode: 'raw';
      raw: string;
      options: { raw: { language: 'json' } };
    };
  };
  event?: PostmanEvent[];
}

export interface PostmanFolderItem {
  name: string;
  item: PostmanRequestItem[];
}

export interface PostmanCollectionV21 {
  info: {
    _postman_id: string;
    name: string;
    description: string;
    schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json';
  };
  variable: PostmanVariable[];
  event: PostmanEvent[];
  item: PostmanFolderItem[];
}

export interface BrunoWorkspace {
  /** Map of relative file paths (e.g. `bruno.json`, `SEP-24/info.bru`) to file contents */
  files: Record<string, string>;
}

interface EndpointSpec {
  name: string;
  method: 'GET' | 'POST' | 'PUT';
  url: string;
  auth?: boolean;
  query?: { key: string; value: string }[];
  jsonBody?: Record<string, unknown>;
}

interface SepFolderSpec {
  folder: string;
  endpoints: EndpointSpec[];
}

function deterministicUuid(seed: string): string {
  const hash = crypto.createHash('sha256').update(seed).digest('hex');
  return `${hash.slice(0, 8)}-${hash.slice(8, 12)}-4${hash.slice(13, 16)}-a${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
}

function stripTrailingSlash(url: string): string {
  return url.replace(/\/+$/, '');
}

function sanitizeFileName(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

function extractCurrencies(doc: Record<string, unknown>): string[] {
  const raw = Array.isArray(doc.CURRENCIES) ? doc.CURRENCIES : [];
  const codes = new Set<string>();
  for (const item of raw) {
    if (typeof item === 'object' && item !== null) {
      const code = (item as Record<string, unknown>).code;
      if (typeof code === 'string' && code.trim().length > 0) {
        codes.add(code.trim());
      }
    }
  }
  return Array.from(codes).sort();
}

function extractBaseUrl(doc: Record<string, unknown>): string {
  const documentation =
    typeof doc.DOCUMENTATION === 'object' && doc.DOCUMENTATION !== null
      ? (doc.DOCUMENTATION as Record<string, unknown>)
      : undefined;
  if (documentation && typeof documentation.ORG_URL === 'string') {
    return stripTrailingSlash(documentation.ORG_URL);
  }
  return 'https://anchor.example.com';
}

function buildSepFolders(doc: Record<string, unknown>, assetCodes: string[]): SepFolderSpec[] {
  const folders: SepFolderSpec[] = [];
  const assets = assetCodes.length > 0 ? assetCodes : ['{{asset_code}}'];

  // SEP-1 stellar.toml
  folders.push({
    folder: 'SEP-1 Stellar Info',
    endpoints: [
      {
        name: 'Get stellar.toml',
        method: 'GET',
        url: '{{base_url}}/.well-known/stellar.toml',
      },
    ],
  });

  // SEP-2 Federation
  if (typeof doc.FEDERATION_SERVER === 'string') {
    const base = stripTrailingSlash(doc.FEDERATION_SERVER);
    folders.push({
      folder: 'SEP-2 Federation',
      endpoints: [
        {
          name: 'Resolve Federation Address',
          method: 'GET',
          url: `${base}`,
          query: [
            { key: 'q', value: 'user*anchor.example.com' },
            { key: 'type', value: 'name' },
          ],
        },
      ],
    });
  }

  // SEP-10 Web Auth
  if (typeof doc.WEB_AUTH_ENDPOINT === 'string') {
    const base = stripTrailingSlash(doc.WEB_AUTH_ENDPOINT);
    folders.push({
      folder: 'SEP-10 Web Authentication',
      endpoints: [
        {
          name: 'Get Challenge Transaction',
          method: 'GET',
          url: base,
          query: [{ key: 'account', value: '{{account_id}}' }],
        },
        {
          name: 'Submit Signed Challenge',
          method: 'POST',
          url: base,
          jsonBody: { transaction: '{{signed_challenge_xdr}}' },
        },
      ],
    });
  }

  // SEP-6 Deposit & Withdrawal
  if (typeof doc.TRANSFER_SERVER === 'string') {
    const base = stripTrailingSlash(doc.TRANSFER_SERVER);
    const endpoints: EndpointSpec[] = [
      { name: 'SEP-6 Info', method: 'GET', url: `${base}/info` },
      { name: 'SEP-6 Transactions', method: 'GET', url: `${base}/transactions`, auth: true },
    ];
    for (const code of assets) {
      endpoints.push({
        name: `SEP-6 Deposit (${code})`,
        method: 'GET',
        url: `${base}/deposit`,
        auth: true,
        query: [
          { key: 'asset_code', value: code },
          { key: 'account', value: '{{account_id}}' },
        ],
      });
      endpoints.push({
        name: `SEP-6 Withdraw (${code})`,
        method: 'GET',
        url: `${base}/withdraw`,
        auth: true,
        query: [
          { key: 'asset_code', value: code },
          { key: 'type', value: 'bank_account' },
        ],
      });
    }
    folders.push({ folder: 'SEP-6 Transfer Server', endpoints });
  }

  // SEP-24 Interactive Deposit & Withdrawal
  if (typeof doc.TRANSFER_SERVER_SEP0024 === 'string') {
    const base = stripTrailingSlash(doc.TRANSFER_SERVER_SEP0024);
    const endpoints: EndpointSpec[] = [
      { name: 'SEP-24 Info', method: 'GET', url: `${base}/info` },
      { name: 'SEP-24 Transactions', method: 'GET', url: `${base}/transactions`, auth: true },
    ];
    for (const code of assets) {
      endpoints.push({
        name: `SEP-24 Interactive Deposit (${code})`,
        method: 'POST',
        url: `${base}/transactions/deposit/interactive`,
        auth: true,
        jsonBody: { asset_code: code, account: '{{account_id}}' },
      });
      endpoints.push({
        name: `SEP-24 Interactive Withdraw (${code})`,
        method: 'POST',
        url: `${base}/transactions/withdraw/interactive`,
        auth: true,
        jsonBody: { asset_code: code, account: '{{account_id}}' },
      });
    }
    folders.push({ folder: 'SEP-24 Interactive', endpoints });
  }

  // SEP-31 Cross-Border Payments
  if (typeof doc.DIRECT_PAYMENT_SERVER === 'string') {
    const base = stripTrailingSlash(doc.DIRECT_PAYMENT_SERVER);
    const endpoints: EndpointSpec[] = [
      { name: 'SEP-31 Info', method: 'GET', url: `${base}/info`, auth: true },
    ];
    for (const code of assets) {
      endpoints.push({
        name: `SEP-31 Create Transaction (${code})`,
        method: 'POST',
        url: `${base}/transactions`,
        auth: true,
        jsonBody: { amount: '100', asset_code: code },
      });
    }
    folders.push({ folder: 'SEP-31 Direct Payment', endpoints });
  }

  // SEP-38 Quotes
  if (typeof doc.ANCHOR_QUOTE_SERVER === 'string') {
    const base = stripTrailingSlash(doc.ANCHOR_QUOTE_SERVER);
    const endpoints: EndpointSpec[] = [{ name: 'SEP-38 Info', method: 'GET', url: `${base}/info` }];
    for (const code of assets) {
      endpoints.push({
        name: `SEP-38 Indicative Prices (${code})`,
        method: 'GET',
        url: `${base}/prices`,
        query: [
          { key: 'sell_asset', value: `stellar:${code}:{{issuer_account}}` },
          { key: 'sell_amount', value: '100' },
        ],
      });
    }
    folders.push({ folder: 'SEP-38 Quotes', endpoints });
  }

  // SEP-12 KYC
  if (typeof doc.KYC_SERVER === 'string') {
    const base = stripTrailingSlash(doc.KYC_SERVER);
    folders.push({
      folder: 'SEP-12 KYC',
      endpoints: [
        {
          name: 'Get Customer KYC Status',
          method: 'GET',
          url: `${base}/customer`,
          auth: true,
          query: [{ key: 'account', value: '{{account_id}}' }],
        },
        {
          name: 'Update Customer KYC Info',
          method: 'PUT',
          url: `${base}/customer`,
          auth: true,
          jsonBody: { account: '{{account_id}}', email_address: 'user@example.com' },
        },
      ],
    });
  }

  return folders;
}

export class ApiCollectionExporter {
  public exportPostmanFromToml(
    tomlSource: string,
    options: Omit<ApiCollectionOptions, 'format'> = {},
  ): PostmanCollectionV21 {
    const doc = parse(tomlSource) as Record<string, unknown>;
    return this.exportPostman(doc, options);
  }

  public exportBrunoFromToml(
    tomlSource: string,
    options: Omit<ApiCollectionOptions, 'format'> = {},
  ): BrunoWorkspace {
    const doc = parse(tomlSource) as Record<string, unknown>;
    return this.exportBruno(doc, options);
  }

  public exportPostman(
    doc: Record<string, unknown>,
    options: Omit<ApiCollectionOptions, 'format'> = {},
  ): PostmanCollectionV21 {
    const assetCodes = extractCurrencies(doc);
    const baseUrl = extractBaseUrl(doc);
    const documentation =
      typeof doc.DOCUMENTATION === 'object' && doc.DOCUMENTATION !== null
        ? (doc.DOCUMENTATION as Record<string, unknown>)
        : undefined;
    const orgName =
      options.name ??
      (documentation && typeof documentation.ORG_NAME === 'string'
        ? documentation.ORG_NAME
        : 'Stellar Anchor API');

    const networkPassphrase =
      typeof doc.NETWORK_PASSPHRASE === 'string'
        ? doc.NETWORK_PASSPHRASE
        : 'Public Global Stellar Network ; September 2015';
    const signingKey =
      typeof doc.SIGNING_KEY === 'string' ? doc.SIGNING_KEY : 'G_PLACEHOLDER_SIGNING_KEY';

    const folders = buildSepFolders(doc, assetCodes);
    const idSeed = `${orgName}:${baseUrl}:${assetCodes.join(',')}`;

    const variables: PostmanVariable[] = [
      { key: 'base_url', value: baseUrl, type: 'string' },
      { key: 'jwt_token', value: 'REPLACE_WITH_SEP10_JWT', type: 'string' },
      { key: 'asset_code', value: assetCodes[0] ?? 'USDC', type: 'string' },
      { key: 'account_id', value: 'G_PLACEHOLDER_ACCOUNT_ID', type: 'string' },
      { key: 'issuer_account', value: 'G_PLACEHOLDER_ISSUER_ID', type: 'string' },
      { key: 'signed_challenge_xdr', value: 'REPLACE_WITH_SIGNED_XDR', type: 'string' },
      { key: 'network_passphrase', value: networkPassphrase, type: 'string' },
      { key: 'signing_key', value: signingKey, type: 'string' },
    ];

    const collectionEvents: PostmanEvent[] = [
      {
        listen: 'prerequest',
        script: {
          type: 'text/javascript',
          exec: [
            '// Ensure placeholder variables are configured before running requests',
            'pm.request.headers.add({ key: "Accept", value: "application/json" });',
          ],
        },
      },
      {
        listen: 'test',
        script: {
          type: 'text/javascript',
          exec: [
            'pm.test("Status code is 200", function () {',
            '  pm.response.to.have.status(200);',
            '});',
          ],
        },
      },
    ];

    const items: PostmanFolderItem[] = folders.map((f) => ({
      name: f.folder,
      item: f.endpoints.map((ep) => this.toPostmanItem(ep)),
    }));

    return {
      info: {
        _postman_id: options.deterministic ? deterministicUuid(idSeed) : crypto.randomUUID(),
        name: orgName,
        description: `Auto-generated Stellar SEP API collection for ${orgName}`,
        schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json',
      },
      variable: variables,
      event: collectionEvents,
      item: items,
    };
  }

  private toPostmanItem(ep: EndpointSpec): PostmanRequestItem {
    const headers: { key: string; value: string; type?: string }[] = [];
    if (ep.auth) {
      headers.push({ key: 'Authorization', value: 'Bearer {{jwt_token}}', type: 'text' });
    }
    if (ep.jsonBody) {
      headers.push({ key: 'Content-Type', value: 'application/json', type: 'text' });
    }

    const querySuffix =
      ep.query && ep.query.length > 0
        ? `?${ep.query.map((q) => `${q.key}=${q.value}`).join('&')}`
        : '';

    const isJsonEndpoint = !ep.url.endsWith('stellar.toml');
    const testExec = isJsonEndpoint
      ? [
          'pm.test("Status code is 200", function () {',
          '  pm.response.to.have.status(200);',
          '});',
          'pm.test("Response is valid JSON", function () {',
          '  pm.response.to.be.json;',
          '});',
        ]
      : [
          'pm.test("Status code is 200", function () {',
          '  pm.response.to.have.status(200);',
          '});',
        ];

    return {
      name: ep.name,
      request: {
        method: ep.method,
        header: headers,
        url: {
          raw: `${ep.url}${querySuffix}`,
          ...(ep.query ? { query: ep.query } : {}),
        },
        ...(ep.jsonBody
          ? {
              body: {
                mode: 'raw' as const,
                raw: JSON.stringify(ep.jsonBody, null, 2),
                options: { raw: { language: 'json' as const } },
              },
            }
          : {}),
      },
      event: [
        {
          listen: 'test',
          script: {
            type: 'text/javascript',
            exec: testExec,
          },
        },
      ],
    };
  }

  public exportBruno(
    doc: Record<string, unknown>,
    options: Omit<ApiCollectionOptions, 'format'> = {},
  ): BrunoWorkspace {
    const assetCodes = extractCurrencies(doc);
    const baseUrl = extractBaseUrl(doc);
    const documentation =
      typeof doc.DOCUMENTATION === 'object' && doc.DOCUMENTATION !== null
        ? (doc.DOCUMENTATION as Record<string, unknown>)
        : undefined;
    const orgName =
      options.name ??
      (documentation && typeof documentation.ORG_NAME === 'string'
        ? documentation.ORG_NAME
        : 'Stellar Anchor API');

    const folders = buildSepFolders(doc, assetCodes);
    const files: Record<string, string> = {};

    files['bruno.json'] = JSON.stringify(
      {
        version: '1',
        name: orgName,
        type: 'collection',
      },
      null,
      2,
    );

    files['environments/default.bru'] = [
      'vars {',
      `  base_url: ${baseUrl}`,
      '  jwt_token: REPLACE_WITH_SEP10_JWT',
      `  asset_code: ${assetCodes[0] ?? 'USDC'}`,
      '  account_id: G_PLACEHOLDER_ACCOUNT_ID',
      '  issuer_account: G_PLACEHOLDER_ISSUER_ID',
      '  signed_challenge_xdr: REPLACE_WITH_SIGNED_XDR',
      '}',
      '',
    ].join('\n');

    let seq = 1;
    for (const folder of folders) {
      const folderDir = sanitizeFileName(folder.folder);
      for (const ep of folder.endpoints) {
        const fileName = `${folderDir}/${sanitizeFileName(ep.name)}.bru`;
        files[fileName] = this.toBrunoFile(ep, seq++);
      }
    }

    return { files };
  }

  private toBrunoFile(ep: EndpointSpec, seq: number): string {
    const methodLower = ep.method.toLowerCase();
    const lines: string[] = [
      'meta {',
      `  name: ${ep.name}`,
      '  type: http',
      `  seq: ${seq}`,
      '}',
      '',
      `${methodLower} {`,
      `  url: ${ep.url}`,
      `  body: ${ep.jsonBody ? 'json' : 'none'}`,
      `  auth: ${ep.auth ? 'bearer' : 'none'}`,
      '}',
    ];

    if (ep.query && ep.query.length > 0) {
      lines.push('', 'params:query {');
      for (const q of ep.query) {
        lines.push(`  ${q.key}: ${q.value}`);
      }
      lines.push('}');
    }

    if (ep.auth) {
      lines.push('', 'auth:bearer {', '  token: {{jwt_token}}', '}');
    }

    if (ep.jsonBody) {
      lines.push('', 'body:json {', JSON.stringify(ep.jsonBody, null, 2), '}');
    }

    lines.push('', 'assert {', '  res.status: eq 200', '}', '');
    return lines.join('\n');
  }

  public writeBrunoWorkspace(workspace: BrunoWorkspace, outDir: string): string[] {
    const written: string[] = [];
    for (const [relPath, content] of Object.entries(workspace.files)) {
      const fullPath = path.join(outDir, relPath);
      fs.mkdirSync(path.dirname(fullPath), { recursive: true });
      fs.writeFileSync(fullPath, content, 'utf8');
      written.push(fullPath);
    }
    return written;
  }
}
