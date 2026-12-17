import { StrKey, xdr } from '@stellar/stellar-base';

export interface EventFilter {
  type: 'contract' | 'system';
  contractIds?: string[];
  topics?: string[][];
}
interface WindowInfo {
  oldestLedger: number;
  latestLedger: number;
}
interface Page {
  events: { id: string; ledger: number }[];
  cursor?: string;
  oldestLedgerCloseTime: string;
  latestLedgerCloseTime: string;
}

export class SorobanEventsPaginationVerifier {
  constructor(private readonly url: string) {}
  validate(filter: EventFilter) {
    if (!['contract', 'system'].includes(filter.type)) throw new Error('Invalid event type');
    const { contractIds = [], topics = [] } = filter;
    if (contractIds.length > 5 || contractIds.some((id) => !StrKey.isValidContract(id)))
      throw new Error('Expected up to five contract IDs');
    if (topics.length > 5) throw new Error('Expected up to five topic filters');
    for (const topic of topics) {
      if (!topic.length || topic.length > 4) throw new Error('Expected one to four topic segments');
      for (const [i, segment] of topic.entries()) {
        if (segment === '*' || (segment === '**' && i === topic.length - 1)) continue;
        try {
          const value = xdr.ScVal.fromXDR(segment, 'base64');
          if (value.toXDR('base64') !== segment) throw new Error();
        } catch {
          throw new Error('Invalid ScVal topic segment');
        }
      }
    }
  }
  private async rpc<T>(method: string, params: object): Promise<T> {
    const res = await fetch(this.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) throw new Error('RPC HTTP ' + res.status);
    const data = (await res.json()) as { error?: { code: number; message: string }; result?: T };
    if (data.error) throw new Error(method + ' RPC ' + data.error.code + ': ' + data.error.message);
    if (!data.result) throw new Error('Missing RPC result');
    return data.result;
  }
  async run(filter: EventFilter, startLedger?: number, maxPages = 100) {
    this.validate(filter);
    const { oldestLedger, latestLedger } = await this.rpc<WindowInfo>('getHealth', {});
    const start = startLedger ?? oldestLedger;
    if (
      ![oldestLedger, latestLedger, start].every(Number.isSafeInteger) ||
      start < oldestLedger ||
      start > latestLedger
    )
      throw new Error('Outside retention window ' + oldestLedger + '..' + latestLedger);
    const ids = new Set<string>(),
      cursors = new Set<string>();
    let cursor: string | undefined;
    let last = start;
    let hours = 0;
    for (let page = 1; page <= maxPages; page++) {
      const result: Page = await this.rpc<Page>('getEvents', {
        filters: [filter],
        ...(cursor
          ? { pagination: { cursor, limit: 100 } }
          : { startLedger: start, pagination: { limit: 100 } }),
      });
      if (page === 1) {
        const seconds = Number(result.latestLedgerCloseTime) - Number(result.oldestLedgerCloseTime);
        if (!Number.isFinite(seconds) || seconds < 0)
          throw new Error('Invalid retention timestamps');
        hours = seconds / 3600;
      }
      for (const event of result.events) {
        if (!event.id || ids.has(event.id))
          throw new Error('Duplicate or missing event ID: ' + event.id);
        if (!Number.isSafeInteger(event.ledger) || event.ledger < last)
          throw new Error('Ledger order regression');
        last = event.ledger;
        ids.add(event.id);
      }
      if (!result.events.length)
        return { oldestLedger, latestLedger, hours, pages: page, events: ids.size };
      cursor = result.cursor;
      if (!cursor || cursors.has(cursor)) throw new Error('Missing or repeated pagination cursor');
      cursors.add(cursor);
    }
    throw new Error('Pagination limit reached before completion');
  }
}
