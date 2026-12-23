import type { Asset } from '@stellar/stellar-base';

export const DEFAULT_HORIZON_URL = 'https://horizon.stellar.org';
export const STROOPS = 10_000_000n;
const PAGE_LIMIT = 200;
const TIMEOUT_MS = 15_000;

export interface HorizonOptions {
  horizonUrl?: string;
  fetchImpl?: typeof fetch;
}

export type JsonRecord = Record<string, unknown>;

/** Fetches a Horizon resource; a 404 resolves to undefined, any other failure throws. */
export async function horizonGet(
  path: string,
  options: HorizonOptions,
): Promise<JsonRecord | undefined> {
  let base = options.horizonUrl ?? DEFAULT_HORIZON_URL;
  while (base.endsWith('/')) base = base.slice(0, -1);
  const response = await (options.fetchImpl ?? fetch)(`${base}${path}`, {
    headers: { accept: 'application/json' },
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (response.status === 404) return undefined;
  if (!response.ok) throw new Error(`Horizon ${path} returned HTTP ${response.status}`);
  return (await response.json()) as JsonRecord;
}

export function embeddedRecords(page: JsonRecord | undefined): JsonRecord[] {
  const records = (page?._embedded as JsonRecord | undefined)?.records;
  return Array.isArray(records) ? (records as JsonRecord[]) : [];
}

/**
 * Walks a Horizon collection by paging token. The cursor is rebuilt here rather than following
 * `_links.next`, so a response cannot redirect the crawl to another host.
 */
export async function horizonCollect(
  path: string,
  options: HorizonOptions,
  maxPages: number,
): Promise<{ records: JsonRecord[]; truncated: boolean }> {
  const records: JsonRecord[] = [];
  let cursor = '';
  for (let page = 0; page < maxPages; page++) {
    const separator = path.includes('?') ? '&' : '?';
    const batch = embeddedRecords(
      await horizonGet(`${path}${separator}limit=${PAGE_LIMIT}${cursor}`, options),
    );
    records.push(...batch);
    if (batch.length < PAGE_LIMIT) return { records, truncated: false };
    cursor = `&cursor=${encodeURIComponent(String(batch[batch.length - 1]?.paging_token))}`;
  }
  return { records, truncated: true };
}

/** Parses a non-negative decimal with at most seven places into integer stroops. */
export function decimalToStroops(value: unknown): bigint {
  const match = /^(\d+)(?:\.(\d{1,7}))?$/.exec(String(value));
  if (!match) throw new Error(`Invalid amount "${String(value)}"`);
  return BigInt(match[1] as string) * STROOPS + BigInt((match[2] ?? '').padEnd(7, '0'));
}

export function stroopsToDecimal(value: bigint): string {
  return `${value / STROOPS}.${(value % STROOPS).toString().padStart(7, '0')}`;
}

export function assetKey(asset: Asset): string {
  return asset.isNative() ? 'native' : `${asset.getCode()}:${asset.getIssuer()}`;
}
