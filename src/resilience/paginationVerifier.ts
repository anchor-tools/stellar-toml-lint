/**
 * Anchor API pagination continuity and cursor-stability verifier.
 *
 * SEP-6, SEP-24, SEP-31 and Horizon endpoints expose paginated transaction
 * histories through `limit`, `paging_id`, `cursor`, `order` and HAL
 * `_links.next` cursors. A one-row `OFFSET` mistake, an unstable sort key on
 * equal timestamps or a broken `paging_id` boundary lets a wallet miss a
 * transaction or loop forever on a repeated page.
 *
 * The verifier walks the same collection several times with small page sizes,
 * compares every walk against one large-page fetch, and checks the invariants
 * that make cursor pagination safe: no duplicate transaction ids, no skipped
 * transactions, monotonic timestamp/id order, stable total counts and a clean
 * termination on an empty page or exhausted link. Every walk has a hard page
 * cap, and repeated cursors or identical page digests abort it before it can
 * spin forever.
 */

import { createHash } from 'node:crypto';
import { errorMessage, fetchWithTimeout, isRecord } from '../protocols/verifierSupport.js';

export type PaginationOrder = 'asc' | 'desc';

export type PaginationFindingCode =
  | 'pagination/invalid-url'
  | 'pagination/unreachable'
  | 'pagination/http-error'
  | 'pagination/invalid-response'
  | 'pagination/duplicate-item'
  | 'pagination/missing-item'
  | 'pagination/count-mismatch'
  | 'pagination/order-violation'
  | 'pagination/cursor-loop'
  | 'pagination/page-cap';

export type PaginationFindingSeverity = 'error' | 'warning' | 'info';

export interface PaginationFinding {
  code: PaginationFindingCode;
  severity: PaginationFindingSeverity;
  message: string;
  pageSize?: number;
  pageNumber?: number;
  transactionId?: string;
  firstPage?: number;
  cursor?: string;
  status?: number;
}

export interface PaginationTransaction {
  id: string;
  timestamp?: string;
  raw: Record<string, unknown>;
}

export interface PaginationPage {
  pageNumber: number;
  url: string;
  items: PaginationTransaction[];
  digest: string;
  nextLink?: string;
  cursor?: string;
}

export type PaginationTermination =
  'empty-page' | 'no-next-link' | 'short-page' | 'page-cap' | 'cursor-loop' | 'error';

export interface PaginationWalk {
  pageSize: number;
  pages: PaginationPage[];
  itemIds: string[];
  termination: PaginationTermination;
  findings: PaginationFinding[];
}

export interface PaginationBaseline {
  url: string;
  itemIds: string[];
  itemCount: number;
  digest: string;
}

export interface PaginationAuditReport {
  ok: boolean;
  url: string;
  order: PaginationOrder;
  pageSizes: number[];
  baseline?: PaginationBaseline;
  walks: PaginationWalk[];
  findings: PaginationFinding[];
  summary: string;
}

export interface PaginationVerifierOptions {
  url?: string;
  /** Page sizes to walk. Defaults to 2, 5 and 10, matching the suggested limits. */
  pageSizes?: readonly number[];
  /** Sort order expected from the endpoint. Defaults to the URL's `order` or `asc`. */
  order?: PaginationOrder;
  /** `limit` for the single-page baseline fetch. Defaults to 200. */
  fullPageLimit?: number;
  /** Hard cap on pages requested per walk. Defaults to 50. */
  maxPages?: number;
  timeoutMs?: number;
  headers?: Record<string, string>;
  /** SEP-10 JWT sent as a Bearer token when the endpoint requires one. */
  token?: string;
}

export const DEFAULT_PAGE_SIZES = [2, 5, 10] as const;
export const DEFAULT_FULL_PAGE_LIMIT = 200;
export const DEFAULT_MAX_PAGES = 50;

interface PageFetchSuccess {
  ok: true;
  items: PaginationTransaction[];
  payload: unknown;
  digest: string;
}

interface PageFetchFailure {
  ok: false;
  finding: PaginationFinding;
}

type PageFetchResult = PageFetchSuccess | PageFetchFailure;

/** Compares two ids, numeric strings by magnitude and everything else lexically. */
function compareIds(left: string, right: string): number {
  if (/^\d+$/.test(left) && /^\d+$/.test(right)) {
    const a = BigInt(left);
    const b = BigInt(right);
    return a < b ? -1 : a > b ? 1 : 0;
  }
  return left < right ? -1 : left > right ? 1 : 0;
}

/** Compares two transactions by timestamp, falling back to the id on ties. */
export function compareTransactions(
  left: PaginationTransaction,
  right: PaginationTransaction,
): number {
  if (left.timestamp !== undefined && right.timestamp !== undefined) {
    if (left.timestamp < right.timestamp) return -1;
    if (left.timestamp > right.timestamp) return 1;
  }
  return compareIds(left.id, right.id);
}

/** Extracts the ordering timestamp from the fields SEP and Horizon use. */
function transactionTimestamp(raw: Record<string, unknown>): string | undefined {
  for (const key of ['started_at', 'created_at', 'updated_at', 'completed_at']) {
    const value = raw[key];
    if (typeof value === 'string' && value.length > 0) return value;
  }
  return undefined;
}

function normalizeRecord(value: unknown): PaginationTransaction | undefined {
  if (!isRecord(value)) return undefined;
  const rawId = value.id;
  if (typeof rawId !== 'string' && typeof rawId !== 'number') return undefined;
  const id = String(rawId);
  if (id.length === 0) return undefined;
  const timestamp = transactionTimestamp(value);
  return timestamp === undefined ? { id, raw: value } : { id, timestamp, raw: value };
}

function parseRecords(payload: unknown): unknown[] | undefined {
  if (Array.isArray(payload)) return payload;
  if (!isRecord(payload)) return undefined;
  if (Array.isArray(payload.transactions)) return payload.transactions;
  if (isRecord(payload._embedded) && Array.isArray(payload._embedded.records)) {
    return payload._embedded.records;
  }
  return undefined;
}

function digestPayload(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

interface NextLink {
  url: string;
  cursor: string;
}

function nextLinkFromPayload(
  payload: unknown,
  currentUrl: string,
  items: readonly PaginationTransaction[],
  pageSize: number,
  order: PaginationOrder,
  includeOrder: boolean,
  isHorizon: boolean,
): NextLink | undefined {
  if (isRecord(payload)) {
    const links = payload._links;
    if (isRecord(links) && isRecord(links.next) && typeof links.next.href === 'string') {
      const resolved = new URL(links.next.href, currentUrl).toString();
      const cursor = new URL(resolved).searchParams.get('cursor') ?? resolved;
      return { url: resolved, cursor };
    }

    const explicitCursor = payload.paging_id;
    if (typeof explicitCursor === 'string' || typeof explicitCursor === 'number') {
      const cursor = String(explicitCursor);
      if (cursor.length > 0) {
        return { url: withQuery(currentUrl, { paging_id: cursor }), cursor };
      }
    }
  }

  if (isHorizon) return undefined;
  if (items.length < pageSize) return undefined;
  const last = items[items.length - 1] as PaginationTransaction;
  const url = new URL(currentUrl);
  url.searchParams.set('paging_id', last.id);
  if (includeOrder) url.searchParams.set('order', order);
  return { url: url.toString(), cursor: last.id };
}

function withQuery(base: string, updates: Record<string, string | undefined>): string {
  const url = new URL(base);
  for (const [key, value] of Object.entries(updates)) {
    if (value === undefined) url.searchParams.delete(key);
    else url.searchParams.set(key, value);
  }
  return url.toString();
}

function skippedBoundary(
  baselineIds: readonly string[],
  missingIndex: number,
  pageByItem: ReadonlyMap<string, number>,
): { pageNumber: number; message: string } {
  let previousPage: number | undefined;
  for (let i = missingIndex - 1; i >= 0; i--) {
    const page = pageByItem.get(baselineIds[i] as string);
    if (page !== undefined) {
      previousPage = page;
      break;
    }
  }
  let nextPage: number | undefined;
  for (let i = missingIndex + 1; i < baselineIds.length; i++) {
    const page = pageByItem.get(baselineIds[i] as string);
    if (page !== undefined) {
      nextPage = page;
      break;
    }
  }
  if (previousPage !== undefined && nextPage !== undefined) {
    return {
      pageNumber: nextPage,
      message: `between page ${previousPage} and page ${nextPage}`,
    };
  }
  if (nextPage !== undefined) {
    return { pageNumber: nextPage, message: `before page ${nextPage}` };
  }
  const fallback = previousPage ?? 1;
  return { pageNumber: fallback, message: `after page ${fallback}` };
}

export class PaginationContinuityVerifier {
  constructor(
    private readonly fetchImpl: typeof fetch = fetch,
    private readonly options: PaginationVerifierOptions = {},
  ) {}

  async verify(url: string = this.options.url ?? ''): Promise<PaginationAuditReport> {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(url);
    } catch {
      return this.invalidUrlReport(url, 'The endpoint URL is not a valid absolute URL.');
    }
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return this.invalidUrlReport(
        url,
        `Unsupported endpoint protocol "${parsedUrl.protocol}"; use http or https.`,
      );
    }

    const urlOrder = parsedUrl.searchParams.get('order');
    const order: PaginationOrder = this.options.order ?? (urlOrder === 'desc' ? 'desc' : 'asc');
    const includeOrder = this.options.order !== undefined || urlOrder !== null;
    const pageSizes = [
      ...new Set(
        this.options.pageSizes !== undefined && this.options.pageSizes.length > 0
          ? this.options.pageSizes
          : DEFAULT_PAGE_SIZES,
      ),
    ];
    const fullPageLimit = this.options.fullPageLimit ?? DEFAULT_FULL_PAGE_LIMIT;
    const maxPages = this.options.maxPages ?? DEFAULT_MAX_PAGES;

    const baseUrl = parsedUrl.toString();
    const baselineUrl = withQuery(baseUrl, {
      limit: String(fullPageLimit),
      paging_id: undefined,
      cursor: undefined,
      ...(includeOrder ? { order } : {}),
    });
    const baselineFetch = await this.fetchPage(baselineUrl, fullPageLimit, 1);
    if (!baselineFetch.ok) {
      return {
        ok: false,
        url: baseUrl,
        order,
        pageSizes,
        walks: [],
        findings: [baselineFetch.finding],
        summary: 'Could not fetch the single-page baseline for comparison.',
      };
    }
    const baseline: PaginationBaseline = {
      url: baselineUrl,
      itemIds: baselineFetch.items.map((item) => item.id),
      itemCount: baselineFetch.items.length,
      digest: baselineFetch.digest,
    };

    const walks: PaginationWalk[] = [];
    const findings: PaginationFinding[] = [];
    for (const pageSize of pageSizes) {
      const walk = await this.walk({
        baseUrl,
        pageSize,
        order,
        includeOrder,
        maxPages,
        baseline,
      });
      walks.push(walk);
      findings.push(...walk.findings);
    }

    const ok = !findings.some((finding) => finding.severity === 'error');
    const summary = ok
      ? `Pagination continuity verified across page sizes ${pageSizes.join(', ')} (${baseline.itemCount} transaction(s)).`
      : `${findings.length} pagination continuity finding(s) detected across page sizes ${pageSizes.join(', ')}.`;
    return {
      ok,
      url: baseUrl,
      order,
      pageSizes,
      baseline,
      walks,
      findings,
      summary,
    };
  }

  private invalidUrlReport(url: string, detail: string): PaginationAuditReport {
    const finding: PaginationFinding = {
      code: 'pagination/invalid-url',
      severity: 'error',
      message: detail,
    };
    return {
      ok: false,
      url,
      order: this.options.order ?? 'asc',
      pageSizes: [...(this.options.pageSizes ?? DEFAULT_PAGE_SIZES)],
      walks: [],
      findings: [finding],
      summary: 'Pagination audit requires a valid HTTP(S) endpoint URL.',
    };
  }

  private async fetchPage(
    url: string,
    pageSize: number,
    pageNumber: number,
  ): Promise<PageFetchResult> {
    const headers: Record<string, string> = {
      accept: 'application/json',
      ...(this.options.token !== undefined
        ? { authorization: `Bearer ${this.options.token}` }
        : {}),
      ...(this.options.headers ?? {}),
    };
    let response: Response;
    try {
      response = await fetchWithTimeout(
        this.fetchImpl,
        url,
        { method: 'GET', headers, redirect: 'follow' },
        this.options.timeoutMs ?? 5000,
      );
    } catch (error) {
      return {
        ok: false,
        finding: {
          code: 'pagination/unreachable',
          severity: 'error',
          message: `Could not fetch ${url}: ${errorMessage(error)}`,
          pageSize,
          pageNumber,
        },
      };
    }
    if (!response.ok) {
      return {
        ok: false,
        finding: {
          code: 'pagination/http-error',
          severity: 'error',
          message: `Request to ${url} returned HTTP ${response.status} on page ${pageNumber}.`,
          pageSize,
          pageNumber,
          status: response.status,
        },
      };
    }
    let payload: unknown;
    try {
      payload = await response.json();
    } catch (error) {
      return {
        ok: false,
        finding: {
          code: 'pagination/invalid-response',
          severity: 'error',
          message: `Response from ${url} was not valid JSON: ${errorMessage(error)}`,
          pageSize,
          pageNumber,
        },
      };
    }
    const records = parseRecords(payload);
    if (records === undefined) {
      return {
        ok: false,
        finding: {
          code: 'pagination/invalid-response',
          severity: 'error',
          message: `Response from ${url} has no transactions/records array.`,
          pageSize,
          pageNumber,
        },
      };
    }
    const items: PaginationTransaction[] = [];
    for (let index = 0; index < records.length; index++) {
      const item = normalizeRecord(records[index]);
      if (item === undefined) {
        return {
          ok: false,
          finding: {
            code: 'pagination/invalid-response',
            severity: 'error',
            message: `Record ${index} on page ${pageNumber} is not an object with a non-empty id.`,
            pageSize,
            pageNumber,
          },
        };
      }
      items.push(item);
    }
    return { ok: true, items, payload, digest: digestPayload(items.map((item) => item.raw)) };
  }

  private async walk(input: {
    baseUrl: string;
    pageSize: number;
    order: PaginationOrder;
    includeOrder: boolean;
    maxPages: number;
    baseline: PaginationBaseline;
  }): Promise<PaginationWalk> {
    const { baseUrl, pageSize, order, includeOrder, maxPages, baseline } = input;
    const findings: PaginationFinding[] = [];
    const pages: PaginationPage[] = [];
    const itemIds: string[] = [];
    const firstPageById = new Map<string, number>();
    const pageByItem = new Map<string, number>();
    const digests = new Map<string, number>();
    const requestedUrls = new Set<string>();
    const seenCursors = new Set<string>();
    let termination: PaginationTermination = 'no-next-link';

    let currentUrl = withQuery(baseUrl, {
      limit: String(pageSize),
      paging_id: undefined,
      cursor: undefined,
      ...(includeOrder ? { order } : {}),
    });
    let previousItem: PaginationTransaction | undefined;
    let horizonDetected = false;

    for (let pageNumber = 1; ; pageNumber++) {
      requestedUrls.add(currentUrl);
      const fetched = await this.fetchPage(currentUrl, pageSize, pageNumber);
      if (!fetched.ok) {
        findings.push(fetched.finding);
        termination = 'error';
        break;
      }
      const { items, payload, digest } = fetched;
      const isHorizonPayload =
        isRecord(payload) && (isRecord(payload._embedded) || isRecord(payload._links));
      if (isHorizonPayload) horizonDetected = true;

      for (const item of items) {
        const firstPage = firstPageById.get(item.id);
        if (firstPage !== undefined) {
          findings.push({
            code: 'pagination/duplicate-item',
            severity: 'error',
            message:
              `Duplicate transaction ID "${item.id}" on page ${pageNumber} ` +
              `(first seen on page ${firstPage}).`,
            pageSize,
            pageNumber,
            transactionId: item.id,
            firstPage,
          });
        } else {
          firstPageById.set(item.id, pageNumber);
          pageByItem.set(item.id, pageNumber);
        }
        itemIds.push(item.id);

        if (previousItem !== undefined) {
          const comparison = compareTransactions(previousItem, item);
          const outOfOrder = order === 'asc' ? comparison > 0 : comparison < 0;
          if (outOfOrder) {
            findings.push({
              code: 'pagination/order-violation',
              severity: 'error',
              message:
                `Transaction ID "${item.id}" on page ${pageNumber} is out of order ` +
                `for order=${order} after "${previousItem.id}".`,
              pageSize,
              pageNumber,
              transactionId: item.id,
            });
          }
        }
        previousItem = item;
      }

      const page: PaginationPage = {
        pageNumber,
        url: currentUrl,
        items,
        digest,
      };
      pages.push(page);

      if (items.length === 0) {
        termination = 'empty-page';
        break;
      }

      const previousDigestPage = digests.get(digest);
      if (previousDigestPage !== undefined) {
        findings.push({
          code: 'pagination/cursor-loop',
          severity: 'error',
          message:
            `Identical page content repeated on page ${pageNumber} ` +
            `(first seen on page ${previousDigestPage}); aborting the walk.`,
          pageSize,
          pageNumber,
          firstPage: previousDigestPage,
        });
        termination = 'cursor-loop';
        break;
      }
      digests.set(digest, pageNumber);

      const next = nextLinkFromPayload(
        payload,
        currentUrl,
        items,
        pageSize,
        order,
        includeOrder,
        horizonDetected,
      );
      if (next === undefined) {
        termination = items.length < pageSize ? 'short-page' : 'no-next-link';
        break;
      }
      page.nextLink = next.url;
      page.cursor = next.cursor;
      if (seenCursors.has(next.cursor) || requestedUrls.has(next.url)) {
        findings.push({
          code: 'pagination/cursor-loop',
          severity: 'error',
          message:
            `Infinite cursor loop detected on page ${pageNumber}: ` +
            `cursor "${next.cursor}" was already requested; aborting the walk.`,
          pageSize,
          pageNumber,
          cursor: next.cursor,
        });
        termination = 'cursor-loop';
        break;
      }
      seenCursors.add(next.cursor);
      if (pageNumber >= maxPages) {
        findings.push({
          code: 'pagination/page-cap',
          severity: 'error',
          message:
            `Pagination walk reached the hard cap of ${maxPages} page(s) ` +
            `with more results still available.`,
          pageSize,
          pageNumber,
        });
        termination = 'page-cap';
        break;
      }
      currentUrl = next.url;
    }

    const itemSet = new Set(itemIds);
    if (itemIds.length !== baseline.itemCount) {
      findings.push({
        code: 'pagination/count-mismatch',
        severity: 'error',
        message:
          `Page-size ${pageSize} walk returned ${itemIds.length} transaction(s) ` +
          `but the single-page fetch returned ${baseline.itemCount}.`,
        pageSize,
        ...(pages.length > 0 ? { pageNumber: pages.length } : {}),
      });
    }
    const baselineIds = baseline.itemIds;
    for (let index = 0; index < baselineIds.length; index++) {
      const id = baselineIds[index] as string;
      if (itemSet.has(id)) continue;
      const boundary = skippedBoundary(baselineIds, index, pageByItem);
      findings.push({
        code: 'pagination/missing-item',
        severity: 'error',
        message: `Skipped transaction ID "${id}" ${boundary.message} for page size ${pageSize}.`,
        pageSize,
        pageNumber: boundary.pageNumber,
        transactionId: id,
      });
    }

    return { pageSize, pages, itemIds, termination, findings };
  }
}

export async function auditPagination(
  url: string,
  fetchImpl: typeof fetch = fetch,
  options: Omit<PaginationVerifierOptions, 'url'> = {},
): Promise<PaginationAuditReport> {
  return new PaginationContinuityVerifier(fetchImpl, { ...options, url }).verify();
}

/** Human-readable rendering for the `audit-pagination` CLI command. */
export function renderPaginationReport(report: PaginationAuditReport): string {
  const lines: string[] = [];
  lines.push(`Pagination continuity audit — ${report.url}`);
  lines.push(`order: ${report.order}; page sizes: ${report.pageSizes.join(', ')}`);
  if (report.baseline !== undefined) {
    lines.push(`baseline: ${report.baseline.itemCount} transaction(s)`);
  }
  for (const walk of report.walks) {
    lines.push(
      `page size ${walk.pageSize}: ${walk.itemIds.length} transaction(s), ` +
        `${walk.pages.length} page(s), termination=${walk.termination}`,
    );
  }
  if (report.findings.length === 0) {
    lines.push('No pagination issues found.');
  } else {
    lines.push(`Findings (${report.findings.length}):`);
    for (const finding of report.findings) {
      const location = [
        finding.pageSize !== undefined ? `pageSize=${finding.pageSize}` : undefined,
        finding.pageNumber !== undefined ? `page=${finding.pageNumber}` : undefined,
        finding.transactionId !== undefined ? `transaction=${finding.transactionId}` : undefined,
        finding.cursor !== undefined ? `cursor=${finding.cursor}` : undefined,
      ]
        .filter((part): part is string => part !== undefined)
        .join(' ');
      lines.push(
        `  [${finding.severity}] ${finding.code}${location.length > 0 ? ` (${location})` : ''}: ${finding.message}`,
      );
    }
  }
  lines.push(`Result: ${report.ok ? 'pass' : 'fail'}`);
  return `${lines.join('\n')}\n`;
}
