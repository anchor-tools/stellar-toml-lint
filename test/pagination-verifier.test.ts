import { describe, expect, it } from 'vitest';
import {
  PaginationContinuityVerifier,
  auditPagination,
  compareTransactions,
  renderPaginationReport,
  type PaginationAuditReport,
  type PaginationTransaction,
} from '../src/resilience/paginationVerifier.js';

type RawItem = Record<string, unknown>;

function items(count: number, withTimestamps = true): RawItem[] {
  return Array.from({ length: count }, (_, index) => ({
    id: `tx-${index + 1}`,
    ...(withTimestamps
      ? { started_at: `2026-01-01T00:00:${String(index + 1).padStart(2, '0')}Z` }
      : {}),
  }));
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function sepResponse(records: RawItem[], extra: Record<string, unknown> = {}): Response {
  return json({ transactions: records, ...extra });
}

function mockFetch(handler: (url: URL, init?: RequestInit) => Response | Promise<Response>): {
  fetchImpl: typeof fetch;
  calls: URL[];
  requests: Array<{ url: URL; init: RequestInit | undefined }>;
} {
  const calls: URL[] = [];
  const requests: Array<{ url: URL; init: RequestInit | undefined }> = [];
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const raw =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(raw);
    calls.push(url);
    requests.push({ url, init });
    return handler(url, init);
  }) as unknown as typeof fetch;
  return { fetchImpl, calls, requests };
}

function paginate(all: readonly RawItem[], url: URL): RawItem[] {
  const limit = Number(url.searchParams.get('limit') ?? 200);
  const ordered = url.searchParams.get('order') === 'desc' ? [...all].reverse() : [...all];
  const pagingId = url.searchParams.get('paging_id');
  let start = 0;
  if (pagingId !== null) {
    const index = ordered.findIndex((item) => String(item.id) === pagingId);
    start = index >= 0 ? index + 1 : 0;
  }
  return ordered.slice(start, start + limit);
}

describe('pagination comparison helpers', () => {
  const transaction = (id: string, timestamp?: string): PaginationTransaction => ({
    id,
    raw: { id },
    ...(timestamp !== undefined ? { timestamp } : {}),
  });

  it('compares timestamps first and falls back to numeric-aware ids', () => {
    expect(
      compareTransactions(
        transaction('b', '2026-01-01T00:00:01Z'),
        transaction('a', '2026-01-01T00:00:00Z'),
      ),
    ).toBe(1);
    expect(
      compareTransactions(
        transaction('a', '2026-01-01T00:00:00Z'),
        transaction('b', '2026-01-01T00:00:01Z'),
      ),
    ).toBe(-1);
    expect(
      compareTransactions(
        transaction('b', '2026-01-01T00:00:00Z'),
        transaction('a', '2026-01-01T00:00:00Z'),
      ),
    ).toBe(1);
    expect(compareTransactions(transaction('2'), transaction('10'))).toBe(-1);
    expect(compareTransactions(transaction('10'), transaction('2'))).toBe(1);
    expect(compareTransactions(transaction('02'), transaction('2'))).toBe(0);
    expect(compareTransactions(transaction('alpha'), transaction('beta'))).toBe(-1);
    expect(compareTransactions(transaction('beta'), transaction('alpha'))).toBe(1);
    expect(compareTransactions(transaction('same'), transaction('same'))).toBe(0);
  });
});

describe('PaginationContinuityVerifier compliant endpoints', () => {
  it('verifies a SEP-6/24 endpoint across default page sizes and ends on an empty page', async () => {
    const all = items(4);
    const server = mockFetch((url) => sepResponse(paginate(all, url)));
    const report = await auditPagination(
      'https://anchor.test/sep24/transactions',
      server.fetchImpl,
    );

    expect(report.ok).toBe(true);
    expect(report.findings).toEqual([]);
    expect(report.order).toBe('asc');
    expect(report.pageSizes).toEqual([2, 5, 10]);
    expect(report.baseline?.itemCount).toBe(4);
    expect(server.calls[0]?.searchParams.get('limit')).toBe('200');
    expect(server.calls[0]?.searchParams.has('paging_id')).toBe(false);

    const limit2 = report.walks[0]!;
    expect(limit2.termination).toBe('empty-page');
    expect(limit2.itemIds).toEqual(['tx-1', 'tx-2', 'tx-3', 'tx-4']);
    expect(limit2.pages).toHaveLength(3);
    expect(limit2.pages[2]?.items).toEqual([]);

    const limit5 = report.walks[1]!;
    expect(limit5.termination).toBe('short-page');
    expect(limit5.pages).toHaveLength(1);
    expect(report.walks[2]?.termination).toBe('short-page');
    expect(report.summary).toContain('Pagination continuity verified');
  });

  it('sends optional auth/custom headers, honors options.order, and falls back on empty page sizes', async () => {
    const all = items(2);
    const server = mockFetch((url) => sepResponse(paginate(all, url)));
    const verifier = new PaginationContinuityVerifier(server.fetchImpl, {
      url: 'https://anchor.test/sep6/transactions',
      pageSizes: [2],
      order: 'asc',
      timeoutMs: 1000,
      token: 'jwt-token',
      headers: { 'x-custom': 'yes' },
    });
    const report = await verifier.verify();
    expect(report.ok).toBe(true);
    expect(report.walks[0]?.termination).toBe('empty-page');
    expect(server.calls.some((url) => url.searchParams.get('order') === 'asc')).toBe(true);
    for (const request of server.requests) {
      const headers = request.init?.headers as Record<string, string>;
      expect(headers.authorization).toBe('Bearer jwt-token');
      expect(headers['x-custom']).toBe('yes');
      expect(headers.accept).toBe('application/json');
    }

    const fallbackServer = mockFetch((url) => sepResponse(paginate(all, url)));
    const defaults = await auditPagination(
      'https://anchor.test/sep6/transactions',
      fallbackServer.fetchImpl,
      { pageSizes: [] },
    );
    expect(defaults.pageSizes).toEqual([2, 5, 10]);
    expect(defaults.ok).toBe(true);
  });

  it('verifies descending URL order', async () => {
    const all = items(3);
    const server = mockFetch((url) => sepResponse(paginate(all, url)));
    const report = await auditPagination(
      'https://anchor.test/transactions?order=desc',
      server.fetchImpl,
      { pageSizes: [2] },
    );
    expect(report.ok).toBe(true);
    expect(report.order).toBe('desc');
    expect(report.walks[0]?.itemIds).toEqual(['tx-3', 'tx-2', 'tx-1']);
    expect(report.walks[0]?.termination).toBe('short-page');
    expect(server.calls.every((url) => url.searchParams.get('order') === 'desc')).toBe(true);
  });

  it('follows Horizon HAL _links.next cursors and accepts raw array payloads', async () => {
    const all = [
      { id: 'h-1', created_at: '2026-01-01T00:00:01Z' },
      { id: 'h-2', created_at: '2026-01-01T00:00:02Z' },
      { id: 'h-3', created_at: '2026-01-01T00:00:03Z' },
      { id: 'h-4', created_at: '2026-01-01T00:00:04Z' },
    ];
    const horizon = mockFetch((url) => {
      const limit = Number(url.searchParams.get('limit') ?? 200);
      const cursor = url.searchParams.get('cursor');
      let start = 0;
      if (cursor !== null) {
        const index = all.findIndex((item) => item.id === cursor);
        start = index >= 0 ? index + 1 : 0;
      }
      const page = all.slice(start, start + limit);
      const hasMore = start + limit < all.length;
      const last = page[page.length - 1];
      return json({
        _embedded: { records: page },
        _links: hasMore ? { next: { href: `?limit=${limit}&cursor=${last?.id ?? ''}` } } : {},
      });
    });
    const report = await auditPagination(
      'https://anchor.test/horizon/transactions',
      horizon.fetchImpl,
      { pageSizes: [2, 5] },
    );
    expect(report.ok).toBe(true);
    expect(report.walks[0]?.itemIds).toEqual(['h-1', 'h-2', 'h-3', 'h-4']);
    expect(report.walks[0]?.termination).toBe('no-next-link');
    expect(report.walks[1]?.termination).toBe('short-page');

    const rawArray = [{ id: 'a-1', started_at: '2026-01-01T00:00:01Z' }];
    const rawServer = mockFetch(() => json(rawArray));
    const rawReport = await auditPagination(
      'https://anchor.test/raw/transactions',
      rawServer.fetchImpl,
      { pageSizes: [5] },
    );
    expect(rawReport.ok).toBe(true);
    expect(rawReport.baseline?.itemIds).toEqual(['a-1']);
  });

  it('accepts a Horizon payload whose next link has a non-string href', async () => {
    const all = items(2);
    const server = mockFetch(() =>
      json({
        _embedded: { records: all },
        _links: { next: { href: 42 } },
      }),
    );
    const report = await auditPagination(
      'https://anchor.test/horizon/transactions',
      server.fetchImpl,
      { pageSizes: [2] },
    );
    expect(report.ok).toBe(true);
    expect(report.walks[0]?.termination).toBe('no-next-link');
  });

  it('normalizes an item timestamp from fallback fields and handles missing timestamps', async () => {
    const record = {
      id: 'x-1',
      started_at: '',
      created_at: 123,
      updated_at: '2026-01-01T00:00:00Z',
    };
    const server = mockFetch(() => sepResponse([record]));
    const report = await auditPagination('https://anchor.test/transactions', server.fetchImpl, {
      pageSizes: [5],
    });
    expect(report.ok).toBe(true);
    expect(report.walks[0]?.pages[0]?.items[0]?.timestamp).toBe('2026-01-01T00:00:00Z');

    const noTimestamp = mockFetch(() => sepResponse([{ id: 'x-2' }]));
    const noTimestampReport = await auditPagination(
      'https://anchor.test/transactions',
      noTimestamp.fetchImpl,
      { pageSizes: [5] },
    );
    expect(noTimestampReport.ok).toBe(true);
    expect(noTimestampReport.walks[0]?.pages[0]?.items[0]?.timestamp).toBeUndefined();
  });

  it('ignores an empty explicit paging_id and falls back to the last item id', async () => {
    const all = items(3);
    const server = mockFetch((url) => {
      const limit = Number(url.searchParams.get('limit') ?? 200);
      if (limit >= 100) return sepResponse(all);
      const pageNumber = url.searchParams.get('paging_id') === 'tx-2' ? 2 : 1;
      return sepResponse(pageNumber === 1 ? all.slice(0, 2) : all.slice(2), {
        paging_id: '',
      });
    });
    const report = await auditPagination('https://anchor.test/transactions', server.fetchImpl, {
      pageSizes: [2],
    });
    expect(report.ok).toBe(true);
    expect(report.walks[0]?.itemIds).toEqual(['tx-1', 'tx-2', 'tx-3']);
  });
});

describe('PaginationContinuityVerifier defect detection', () => {
  it('pinpoints off-by-one duplicate items on the page where they collide', async () => {
    const all = items(4);
    const server = mockFetch((url) => {
      const limit = Number(url.searchParams.get('limit') ?? 200);
      if (limit >= 100) return sepResponse(all);
      const pagingId = url.searchParams.get('paging_id');
      if (pagingId === null) return sepResponse(all.slice(0, 2));
      const index = all.findIndex((item) => item.id === pagingId);
      return sepResponse(all.slice(index, index + 2));
    });
    const report = await auditPagination('https://anchor.test/transactions', server.fetchImpl, {
      pageSizes: [2],
    });
    expect(report.ok).toBe(false);
    const duplicate = report.findings.find(
      (finding) => finding.code === 'pagination/duplicate-item' && finding.transactionId === 'tx-2',
    );
    expect(duplicate?.pageNumber).toBe(2);
    expect(duplicate?.firstPage).toBe(1);
    expect(duplicate?.message).toContain('Duplicate transaction ID "tx-2" on page 2');
    expect(report.findings.some((finding) => finding.code === 'pagination/count-mismatch')).toBe(
      true,
    );
  });

  it('reports skipped items with the exact page boundary', async () => {
    const all = items(4);
    const server = mockFetch((url) => {
      const limit = Number(url.searchParams.get('limit') ?? 200);
      if (limit >= 100) return sepResponse(all);
      const pagingId = url.searchParams.get('paging_id');
      if (pagingId === null) return sepResponse(all.slice(0, 2));
      return sepResponse([all[3]!]);
    });
    const report = await auditPagination('https://anchor.test/transactions', server.fetchImpl, {
      pageSizes: [2],
    });
    expect(report.ok).toBe(false);
    const missing = report.findings.find((finding) => finding.code === 'pagination/missing-item');
    expect(missing?.transactionId).toBe('tx-3');
    expect(missing?.pageNumber).toBe(2);
    expect(missing?.message).toContain('Skipped transaction ID "tx-3" between page 1 and page 2');
    expect(report.findings.some((finding) => finding.code === 'pagination/count-mismatch')).toBe(
      true,
    );
  });

  it('describes skipped items at the start and end of the collection', async () => {
    const all = items(3);
    const server = mockFetch((url) => {
      const limit = Number(url.searchParams.get('limit') ?? 200);
      if (limit >= 100) return sepResponse(all);
      return sepResponse([all[1]!]);
    });
    const report = await auditPagination('https://anchor.test/transactions', server.fetchImpl, {
      pageSizes: [2],
    });
    const missing = report.findings.filter((finding) => finding.code === 'pagination/missing-item');
    expect(missing.find((finding) => finding.transactionId === 'tx-1')?.message).toContain(
      'before page 1',
    );
    expect(missing.find((finding) => finding.transactionId === 'tx-3')?.message).toContain(
      'after page 1',
    );

    const emptyServer = mockFetch((url) => {
      const limit = Number(url.searchParams.get('limit') ?? 200);
      return sepResponse(limit >= 100 ? items(2) : []);
    });
    const emptyReport = await auditPagination(
      'https://anchor.test/transactions',
      emptyServer.fetchImpl,
      { pageSizes: [2] },
    );
    expect(
      emptyReport.findings.find((finding) => finding.code === 'pagination/missing-item')?.message,
    ).toContain('after page 1');
  });

  it('detects out-of-order items for ascending and descending order', async () => {
    const all = items(4);
    const server = mockFetch((url) => {
      const limit = Number(url.searchParams.get('limit') ?? 200);
      if (limit >= 100) return sepResponse(all);
      const pagingId = url.searchParams.get('paging_id');
      if (pagingId === null) return sepResponse([all[0]!, all[2]!]);
      if (pagingId === 'tx-3') return sepResponse([all[1]!, all[3]!]);
      return sepResponse([]);
    });
    const report = await auditPagination('https://anchor.test/transactions', server.fetchImpl, {
      pageSizes: [2],
    });
    expect(report.ok).toBe(false);
    const violation = report.findings.find(
      (finding) =>
        finding.code === 'pagination/order-violation' && finding.transactionId === 'tx-2',
    );
    expect(violation?.pageNumber).toBe(2);
    expect(violation?.message).toContain('order=asc');

    const descServer = mockFetch((url) => {
      const limit = Number(url.searchParams.get('limit') ?? 200);
      return sepResponse(limit >= 100 ? all.slice(0, 2) : all.slice(0, 2));
    });
    const descReport = await auditPagination(
      'https://anchor.test/transactions',
      descServer.fetchImpl,
      { pageSizes: [2], order: 'desc' },
    );
    const descViolation = descReport.findings.find(
      (finding) => finding.code === 'pagination/order-violation',
    );
    expect(descViolation?.transactionId).toBe('tx-2');
    expect(descViolation?.message).toContain('order=desc');
  });

  it('aborts on identical repeated page content and duplicate items', async () => {
    const all = items(2);
    const server = mockFetch((url) => {
      const limit = Number(url.searchParams.get('limit') ?? 200);
      return sepResponse(limit >= 100 ? all : all);
    });
    const report = await auditPagination('https://anchor.test/transactions', server.fetchImpl, {
      pageSizes: [2],
    });
    expect(report.ok).toBe(false);
    const walk = report.walks[0]!;
    expect(walk.termination).toBe('cursor-loop');
    expect(walk.pages).toHaveLength(2);
    const loop = walk.findings.find((finding) => finding.code === 'pagination/cursor-loop');
    expect(loop?.pageNumber).toBe(2);
    expect(loop?.firstPage).toBe(1);
    expect(loop?.message).toContain('Identical page content repeated on page 2');
  });

  it('aborts when the same paging_id cursor repeats', async () => {
    const all = items(4);
    const server = mockFetch((url) => {
      const limit = Number(url.searchParams.get('limit') ?? 200);
      if (limit >= 100) return sepResponse(all);
      const pagingId = url.searchParams.get('paging_id');
      if (pagingId === null) {
        return sepResponse([all[0]!, all[1]!], { paging_id: 'stuck' });
      }
      return sepResponse([all[2]!, all[3]!], { paging_id: 'stuck' });
    });
    const report = await auditPagination('https://anchor.test/transactions', server.fetchImpl, {
      pageSizes: [2],
    });
    const walk = report.walks[0]!;
    expect(walk.termination).toBe('cursor-loop');
    expect(walk.pages).toHaveLength(2);
    expect(walk.itemIds).toEqual(['tx-1', 'tx-2', 'tx-3', 'tx-4']);
    const loop = walk.findings.find((finding) => finding.code === 'pagination/cursor-loop');
    expect(loop?.cursor).toBe('stuck');
    expect(loop?.pageNumber).toBe(2);
    expect(loop?.message).toContain('cursor "stuck"');
    expect(report.findings.some((finding) => finding.code === 'pagination/count-mismatch')).toBe(
      false,
    );
  });

  it('aborts when a HAL next link points back to an already-requested page URL', async () => {
    const all = items(4);
    const server = mockFetch((url) => {
      const limit = Number(url.searchParams.get('limit') ?? 200);
      if (limit >= 100) return json({ _embedded: { records: all } });
      const cursor = url.searchParams.get('cursor');
      if (cursor === null) {
        return json({
          _embedded: { records: all.slice(0, 2) },
          _links: { next: { href: '?limit=2&cursor=tx-2' } },
        });
      }
      return json({
        _embedded: { records: all.slice(2, 4) },
        _links: { next: { href: '?limit=2' } },
      });
    });
    const report = await auditPagination(
      'https://anchor.test/horizon/transactions',
      server.fetchImpl,
      { pageSizes: [2] },
    );
    const walk = report.walks[0]!;
    expect(walk.termination).toBe('cursor-loop');
    expect(walk.pages).toHaveLength(2);
    expect(walk.findings.some((finding) => finding.code === 'pagination/cursor-loop')).toBe(true);
  });

  it('stops at the hard page cap', async () => {
    const all = items(6);
    const server = mockFetch((url) => sepResponse(paginate(all, url)));
    const report = await auditPagination('https://anchor.test/transactions', server.fetchImpl, {
      pageSizes: [2],
      maxPages: 2,
    });
    const walk = report.walks[0]!;
    expect(walk.termination).toBe('page-cap');
    expect(walk.pages).toHaveLength(2);
    expect(walk.itemIds).toEqual(['tx-1', 'tx-2', 'tx-3', 'tx-4']);
    const cap = walk.findings.find((finding) => finding.code === 'pagination/page-cap');
    expect(cap?.pageNumber).toBe(2);
    expect(cap?.message).toContain('hard cap of 2 page(s)');
    expect(server.calls).toHaveLength(3);
  });
});

describe('PaginationContinuityVerifier error handling', () => {
  it('rejects missing, invalid, and non-HTTP(S) URLs without fetching', async () => {
    let fetched = 0;
    const fetchImpl = (async () => {
      fetched++;
      return json({});
    }) as unknown as typeof fetch;
    const invalid = await auditPagination('not a url', fetchImpl);
    expect(invalid.findings[0]?.code).toBe('pagination/invalid-url');
    expect(invalid.walks).toEqual([]);
    expect(invalid.summary).toContain('valid HTTP(S)');

    const missing = await new PaginationContinuityVerifier(fetchImpl).verify();
    expect(missing.findings[0]?.code).toBe('pagination/invalid-url');

    const ftp = await new PaginationContinuityVerifier(fetchImpl, {
      url: 'ftp://anchor.test/transactions',
      order: 'desc',
      pageSizes: [3],
    }).verify();
    expect(ftp.findings[0]?.message).toContain('Unsupported endpoint protocol "ftp:"');
    expect(ftp.order).toBe('desc');
    expect(ftp.pageSizes).toEqual([3]);
    expect(fetched).toBe(0);
  });

  it('reports baseline transport errors, HTTP errors, malformed JSON, and bad payloads', async () => {
    const unreachable = mockFetch(() => {
      throw new Error('offline');
    });
    const unreachableReport = await auditPagination(
      'https://anchor.test/transactions',
      unreachable.fetchImpl,
    );
    expect(unreachableReport.findings[0]?.code).toBe('pagination/unreachable');
    expect(unreachableReport.findings[0]?.message).toContain('offline');

    const httpError = mockFetch(() => json({ error: 'nope' }, 502));
    const httpReport = await auditPagination(
      'https://anchor.test/transactions',
      httpError.fetchImpl,
    );
    expect(httpReport.findings[0]?.code).toBe('pagination/http-error');
    expect(httpReport.findings[0]?.status).toBe(502);

    const malformed = mockFetch(() => new Response('<html>bad gateway</html>', { status: 200 }));
    const malformedReport = await auditPagination(
      'https://anchor.test/transactions',
      malformed.fetchImpl,
    );
    expect(malformedReport.findings[0]?.code).toBe('pagination/invalid-response');
    expect(malformedReport.findings[0]?.message).toContain('not valid JSON');

    const wrongShape = mockFetch(() => json({ data: [] }));
    const wrongShapeReport = await auditPagination(
      'https://anchor.test/transactions',
      wrongShape.fetchImpl,
    );
    expect(wrongShapeReport.findings[0]?.message).toContain('no transactions/records array');

    const primitive = mockFetch(() => json('not-an-object'));
    const primitiveReport = await auditPagination(
      'https://anchor.test/transactions',
      primitive.fetchImpl,
    );
    expect(primitiveReport.findings[0]?.message).toContain('no transactions/records array');
  });

  it('rejects malformed transaction records and reports walk-stage failures', async () => {
    for (const payload of [
      { transactions: [null] },
      { transactions: [{ id: true }] },
      { transactions: [{ id: '' }] },
    ]) {
      const server = mockFetch(() => json(payload));
      const report = await auditPagination('https://anchor.test/transactions', server.fetchImpl);
      expect(report.findings[0]?.code).toBe('pagination/invalid-response');
      expect(report.findings[0]?.message).toContain('not an object with a non-empty id');
    }

    const all = items(4);
    const walkFailure = mockFetch((url) => {
      const limit = Number(url.searchParams.get('limit') ?? 200);
      if (limit >= 100) return sepResponse(all);
      return json({ error: 'boom' }, 500);
    });
    const report = await auditPagination(
      'https://anchor.test/transactions',
      walkFailure.fetchImpl,
      { pageSizes: [2] },
    );
    const walk = report.walks[0]!;
    expect(walk.termination).toBe('error');
    expect(walk.pages).toHaveLength(0);
    const httpFinding = walk.findings.find((finding) => finding.code === 'pagination/http-error');
    expect(httpFinding?.pageNumber).toBe(1);
    expect(httpFinding?.status).toBe(500);
    const countFinding = walk.findings.find(
      (finding) => finding.code === 'pagination/count-mismatch',
    );
    expect(countFinding?.pageNumber).toBeUndefined();
    expect(walk.findings.some((finding) => finding.code === 'pagination/missing-item')).toBe(true);
  });
});

describe('renderPaginationReport', () => {
  it('renders passing and failing reports with locations and findings', async () => {
    const all = items(2);
    const server = mockFetch((url) => sepResponse(paginate(all, url)));
    const passing = await auditPagination('https://anchor.test/transactions', server.fetchImpl, {
      pageSizes: [2],
    });
    const passingText = renderPaginationReport(passing);
    expect(passingText).toContain('Pagination continuity audit — https://anchor.test/transactions');
    expect(passingText).toContain('baseline: 2 transaction(s)');
    expect(passingText).toContain('No pagination issues found.');
    expect(passingText).toContain('Result: pass');

    const synthetic: PaginationAuditReport = {
      ok: false,
      url: 'https://anchor.test/transactions',
      order: 'asc',
      pageSizes: [2],
      walks: [],
      findings: [
        {
          code: 'pagination/cursor-loop',
          severity: 'error',
          message: 'loop',
          pageSize: 2,
          pageNumber: 3,
          transactionId: 'tx-9',
          cursor: 'tx-8',
        },
        {
          code: 'pagination/invalid-url',
          severity: 'error',
          message: 'bad url',
        },
      ],
      summary: 'failed',
    };
    const failingText = renderPaginationReport(synthetic);
    expect(failingText).toContain('[error] pagination/cursor-loop');
    expect(failingText).toContain('(pageSize=2 page=3 transaction=tx-9 cursor=tx-8)');
    expect(failingText).toContain('[error] pagination/invalid-url: bad url');
    expect(failingText).toContain('Result: fail');
  });
});
