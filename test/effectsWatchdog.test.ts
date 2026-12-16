import { describe, expect, it } from 'vitest';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Keypair } from '@stellar/stellar-base';
import {
  FileCursorStore,
  HorizonEffectsWatchdog,
  IncidentWebhookDispatcher,
  MemoryCursorStore,
  classifyEffect,
  collectPrivilegedAccounts,
} from '../src/horizon/effectsWatchdog.js';
import type {
  HorizonEffect,
  HorizonEffectsWatchResult,
  IncidentAlertEvent,
} from '../src/horizon/effectsWatchdog.js';

function effect(
  pagingToken: string,
  type: string,
  extra: Record<string, unknown> = {},
): HorizonEffect {
  return {
    id: `effect-${pagingToken}`,
    paging_token: pagingToken,
    type,
    account: 'GACCOUNT',
    ...extra,
  };
}

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function sseResponse(chunks: string[], status = 200): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
      controller.close();
    },
  });
  return new Response(stream, { status, headers: { 'content-type': 'text/event-stream' } });
}

describe('collectPrivilegedAccounts', () => {
  it('collects SIGNING_KEY, ACCOUNTS, and currency issuers with roles and dedupes', () => {
    const a = Keypair.random().publicKey();
    const b = Keypair.random().publicKey();
    const toml = `SIGNING_KEY="${a}"
ACCOUNTS=["${a}", "${b}", "not-a-key"]
[[CURRENCIES]]
code="USD"
issuer="${b}"
[[CURRENCIES]]
code="XLM"
issuer=123
`;
    const accounts = collectPrivilegedAccounts(toml);
    expect(accounts).toEqual([
      { account: a, roles: ['SIGNING_KEY', 'ACCOUNTS[0]'] },
      { account: b, roles: ['ACCOUNTS[1]', 'CURRENCIES[0].issuer'] },
    ]);
  });

  it('returns an empty list for invalid TOML', () => {
    expect(collectPrivilegedAccounts('broken = [')).toEqual([]);
  });
});

describe('classifyEffect', () => {
  it('classifies critical, high, info, and unknown effects', () => {
    expect(classifyEffect(effect('1', 'signer_created'))).toBe('CRITICAL');
    expect(classifyEffect(effect('1', 'signer_updated'))).toBe('CRITICAL');
    expect(classifyEffect(effect('1', 'signer_removed'))).toBe('CRITICAL');
    expect(classifyEffect(effect('1', 'account_thresholds_updated'))).toBe('CRITICAL');
    expect(classifyEffect(effect('1', 'account_flags_updated'))).toBe('CRITICAL');
    expect(classifyEffect(effect('1', 'account_home_domain_updated'))).toBe('CRITICAL');
    expect(classifyEffect(effect('1', 'account_removed'))).toBe('HIGH');
    expect(classifyEffect(effect('1', 'trustline_flags_updated'))).toBe('HIGH');
    expect(classifyEffect(effect('1', 'data_removed', { name: 'config.memo_required' }))).toBe(
      'HIGH',
    );
    expect(
      classifyEffect(effect('1', 'data_removed', { details: { key: 'config.memo_required' } })),
    ).toBe('HIGH');
    expect(classifyEffect(effect('1', 'data_removed', { data: 'other' }))).toBe('INFO');
    expect(classifyEffect(effect('1', 'trustline_created'))).toBe('INFO');
    expect(classifyEffect(effect('1', 'unknown_effect'))).toBeNull();
  });
});

describe('IncidentWebhookDispatcher', () => {
  const event: IncidentAlertEvent = {
    id: 'e1',
    type: 'horizon.effect',
    severity: 'CRITICAL',
    account: 'GACCOUNT',
    roles: ['SIGNING_KEY'],
    effectType: 'signer_created',
    pagingToken: '1',
    timestamp: '2026-01-01T00:00:00.000Z',
    summary: 'CRITICAL signer_created on GACCOUNT',
    effect: effect('1', 'signer_created'),
  };

  it('POSTs structured JSON to the webhook', async () => {
    let seen: { url: string; body: unknown; headers: unknown } | undefined;
    const dispatcher = new IncidentWebhookDispatcher('https://hooks.example/incident', {
      fetchImpl: (async (url, init) => {
        seen = { url: String(url), body: JSON.parse(String(init?.body)), headers: init?.headers };
        return new Response('ok', { status: 200 });
      }) as typeof fetch,
      headers: { 'x-source': 'test' },
    });
    await dispatcher.dispatch(event);
    expect(seen?.url).toBe('https://hooks.example/incident');
    expect((seen?.body as { id: string }).id).toBe('e1');
    expect(seen?.headers).toMatchObject({ 'x-source': 'test' });
  });

  it('throws when the webhook rejects the event', async () => {
    const dispatcher = new IncidentWebhookDispatcher('https://hooks.example/incident', {
      fetchImpl: (async () => new Response('no', { status: 500 })) as typeof fetch,
    });
    await expect(dispatcher.dispatch(event)).rejects.toThrow('HTTP 500');
    const defaultDispatcher = new IncidentWebhookDispatcher('https://hooks.example/incident');
    expect(defaultDispatcher).toBeInstanceOf(IncidentWebhookDispatcher);
  });
});

describe('cursor stores', () => {
  it('MemoryCursorStore round-trips copies of cursors', async () => {
    const store = new MemoryCursorStore({ a: '1' });
    expect(await store.load()).toEqual({ a: '1' });
    await store.save({ b: '2' });
    expect(await store.load()).toEqual({ b: '2' });
  });

  it('FileCursorStore reads, writes, and validates cursor files', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'cursor-store-test-'));
    try {
      const path = join(dir, 'cursor.json');
      const store = new FileCursorStore(path);
      expect(await store.load()).toEqual({});
      await store.save({ a: '10' });
      expect(await store.load()).toEqual({ a: '10' });

      const arrayPath = join(dir, 'array.json');
      await writeFile(arrayPath, '[]');
      await expect(new FileCursorStore(arrayPath).load()).rejects.toThrow(
        'must contain a JSON object',
      );

      const badValuePath = join(dir, 'bad.json');
      await writeFile(badValuePath, '{"a":1}');
      await expect(new FileCursorStore(badValuePath).load()).rejects.toThrow('non-string cursor');

      const badJsonPath = join(dir, 'broken.json');
      await writeFile(badJsonPath, '{');
      await expect(new FileCursorStore(badJsonPath).load()).rejects.toThrow();

      await expect(new FileCursorStore(dir).load()).rejects.toThrow();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('HorizonEffectsWatchdog', () => {
  it('processes effects with classification, cursors, dispatcher, and onAlert', async () => {
    const account = 'GACCOUNT';
    const store = new MemoryCursorStore();
    const dispatched: IncidentAlertEvent[] = [];
    const observed: IncidentAlertEvent[] = [];
    const watchdog = new HorizonEffectsWatchdog([{ account, roles: ['SIGNING_KEY'] }], {
      cursorStore: store,
      now: () => new Date('2026-01-01T00:00:00.000Z'),
      dispatcher: {
        async dispatch(event) {
          dispatched.push(event);
        },
      },
      onAlert: (event) => {
        observed.push(event);
      },
    });

    const alerts = await watchdog.processEffects(account, [
      effect('10', 'trustline_created', { ledger_attr: 99, created_at: '2026-01-01T00:00:00Z' }),
      effect('10', 'trustline_created'),
      effect('9', 'signer_created'),
      effect('11', 'data_removed', { name: 'config.memo_required' }),
      null as unknown as HorizonEffect,
      { type: 'signer_created' } as unknown as HorizonEffect,
      { paging_token: '12', type: 'signer_updated' },
    ]);

    expect(alerts).toHaveLength(3);
    expect(alerts[0]?.severity).toBe('INFO');
    expect(alerts[0]?.ledger).toBe(99);
    expect(alerts[0]?.occurredAt).toBe('2026-01-01T00:00:00Z');
    expect(alerts[1]?.severity).toBe('HIGH');
    expect(alerts[1]?.summary).toContain('config.memo_required');
    expect(alerts[2]?.id).toBe('GACCOUNT:12');
    expect(alerts[2]?.roles).toEqual(['SIGNING_KEY']);
    expect(dispatched).toHaveLength(3);
    expect(observed).toHaveLength(3);
    expect(watchdog.getCursors()).toEqual({ [account]: '12' });

    // A restarted watchdog with the same cursor store must not duplicate alerts.
    const restarted = new HorizonEffectsWatchdog([{ account, roles: ['SIGNING_KEY'] }], {
      cursorStore: store,
    });
    expect(
      await restarted.processEffects(account, [
        effect('12', 'signer_updated'),
        effect('13', 'trustline_created'),
      ]),
    ).toHaveLength(1);
    expect(restarted.getCursors()).toEqual({ [account]: '13' });

    const unknownAccountAlerts = await restarted.processEffects('GUNKNOWN', [
      effect('1', 'signer_created'),
    ]);
    expect(unknownAccountAlerts[0]?.roles).toEqual([]);
  });

  it('constructs from stellar.toml source text', async () => {
    const account = Keypair.random().publicKey();
    const watchdog = new HorizonEffectsWatchdog(`SIGNING_KEY="${account}"`, {
      cursorStore: new MemoryCursorStore(),
    });
    const result = await watchdog.processEffects(account, [effect('1', 'signer_created')]);
    expect(result[0]?.roles).toEqual(['SIGNING_KEY']);
  });

  it('uses lexical paging-token comparison for non-numeric tokens', async () => {
    const account = 'GACCOUNT';
    const watchdog = new HorizonEffectsWatchdog([{ account, roles: [] }], {
      cursorStore: new MemoryCursorStore({ [account]: 'token-a' }),
    });
    await watchdog.init();
    await watchdog.init();
    const alerts = await watchdog.processEffects(account, [
      effect('token-a', 'signer_created'),
      effect('token-0', 'signer_created'),
      effect('token-b', 'signer_created'),
    ]);
    expect(alerts).toHaveLength(1);
    expect(watchdog.getCursors()).toEqual({ [account]: 'token-b' });
    expect(await watchdog.processEffects(account, [effect('token-b', 'signer_created')])).toEqual(
      [],
    );
  });

  it('polls once and handles cursor query, arrays, malformed payloads, and errors', async () => {
    const a = Keypair.random().publicKey();
    const b = Keypair.random().publicKey();
    const urls: string[] = [];
    const watchdog = new HorizonEffectsWatchdog(
      [
        { account: a, roles: ['SIGNING_KEY'] },
        { account: b, roles: ['SIGNING_KEY'] },
      ],
      {
        horizonUrl: 'https://horizon.test/',
        cursorStore: new MemoryCursorStore({ [a]: '5' }),
        fetchImpl: (async (input) => {
          const url = String(input);
          urls.push(url);
          if (url.includes(a)) {
            return jsonResponse({
              _embedded: {
                records: [effect('6', 'signer_created'), effect('5', 'signer_created')],
              },
            });
          }
          return jsonResponse({ _embedded: {} });
        }) as typeof fetch,
      },
    );

    const result = await watchdog.pollOnce();
    expect(result.ok).toBe(false);
    expect(result.accountsChecked).toBe(2);
    expect(result.alerts).toHaveLength(1);
    expect(result.effectsProcessed).toBe(1);
    expect(result.errors).toHaveLength(1);
    expect(urls[0]).toContain('cursor=5');
    expect(urls[0]).toContain('order=asc');
    expect(urls[0]).toContain('limit=200');

    const arrayWatchdog = new HorizonEffectsWatchdog([{ account: a, roles: [] }], {
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async () => jsonResponse([effect('1', 'signer_created')])) as typeof fetch,
    });
    const arrayResult = await arrayWatchdog.pollOnce();
    expect(arrayResult.ok).toBe(true);
    expect(arrayResult.alerts).toHaveLength(1);

    const httpWatchdog = new HorizonEffectsWatchdog([{ account: a, roles: [] }], {
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async () => new Response('no', { status: 503 })) as typeof fetch,
    });
    const httpResult = await httpWatchdog.pollOnce();
    expect(httpResult.ok).toBe(false);
    expect(httpResult.errors[0]?.message).toContain('HTTP 503');
  });

  it('stops polling when the signal is already aborted', async () => {
    const controller = new AbortController();
    controller.abort();
    const watchdog = new HorizonEffectsWatchdog([{ account: 'GACCOUNT', roles: [] }], {
      horizonUrl: 'https://horizon.test',
      signal: controller.signal,
      fetchImpl: (async () => {
        throw new Error('aborted');
      }) as typeof fetch,
    });
    const result = await watchdog.pollOnce();
    expect(result.ok).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it('streams SSE effects with comments, multi-line data, invalid events, and EOF dispatch', async () => {
    const watchdog = new HorizonEffectsWatchdog([{ account: 'GACCOUNT', roles: ['ACCOUNTS[0]'] }], {
      horizonUrl: 'https://horizon.test',
      cursorStore: new MemoryCursorStore({ GACCOUNT: '2' }),
      fetchImpl: (async (input) => {
        expect(String(input)).toContain('cursor=2');
        expect(String(input)).toContain('/accounts/GACCOUNT/effects');
        return sseResponse([
          ': keepalive\n\n',
          'id: 1\r\nevent: effect\r\ndata: {"paging_token":\n',
          'data: "3","type":"signer_created"}\r\n\r\n',
          'data: not-json\n\n',
          'data: []\n\n',
          'data:{"paging_token":"4","type":"trustline_created"}\n\n',
          'data: {"paging_token":"5","type":"data_removed","key":"config.memo_required"}',
        ]);
      }) as typeof fetch,
    });

    const result = await watchdog.watch();
    expect(result.ok).toBe(true);
    expect(result.accountsChecked).toBe(1);
    expect(result.effectsProcessed).toBe(3);
    expect(result.alerts.map((alert) => alert.pagingToken)).toEqual(['3', '4', '5']);
    expect(result.cursors).toEqual({ GACCOUNT: '5' });
  });

  it('reports SSE HTTP errors, empty bodies, and network errors', async () => {
    const account = 'GACCOUNT';
    const serverError = new HorizonEffectsWatchdog([{ account, roles: [] }], {
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async () => new Response('no', { status: 500 })) as typeof fetch,
    });
    const errorResult = await serverError.watch();
    expect(errorResult.ok).toBe(false);
    expect(errorResult.errors[0]?.message).toContain('HTTP 500');

    const emptyBody = new HorizonEffectsWatchdog([{ account, roles: [] }], {
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async () => new Response(null, { status: 200 })) as typeof fetch,
    });
    const emptyResult = await emptyBody.watch();
    expect(emptyResult.ok).toBe(false);
    expect(emptyResult.errors[0]?.message).toContain('empty SSE body');

    const network = new HorizonEffectsWatchdog([{ account, roles: [] }], {
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async () => {
        throw new Error('socket hang up');
      }) as typeof fetch,
    });
    const networkResult = await network.watch();
    expect(networkResult.ok).toBe(false);
    expect(networkResult.errors[0]?.message).toContain('socket hang up');

    const stringError = new HorizonEffectsWatchdog([{ account, roles: [] }], {
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async () => {
        throw 'raw failure';
      }) as typeof fetch,
    });
    const stringErrorResult = await stringError.watch();
    expect(stringErrorResult.errors[0]?.message).toBe('raw failure');
  });

  it('handles pre-aborted watch signals and aborts during a stream', async () => {
    const account = 'GACCOUNT';
    const preAborted = new AbortController();
    preAborted.abort();
    const abortedWatchdog = new HorizonEffectsWatchdog([{ account, roles: [] }], {
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async () => {
        throw new Error('aborted');
      }) as typeof fetch,
    });
    const abortedResult = await abortedWatchdog.watch(preAborted.signal);
    expect(abortedResult.ok).toBe(true);
    expect(abortedResult.errors).toEqual([]);

    const controller = new AbortController();
    const encoder = new TextEncoder();
    let cancelled = false;
    const stream = new ReadableStream<Uint8Array>({
      start(streamController) {
        streamController.enqueue(
          encoder.encode('data: {"paging_token":"1","type":"signer_created"}\n\n'),
        );
      },
      cancel() {
        cancelled = true;
      },
    });
    const streamingWatchdog = new HorizonEffectsWatchdog([{ account, roles: ['SIGNING_KEY'] }], {
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async () =>
        new Response(stream, {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        })) as typeof fetch,
      onAlert: () => {
        controller.abort();
      },
    });
    const result: HorizonEffectsWatchResult = await streamingWatchdog.watch(controller.signal);
    expect(result.ok).toBe(true);
    expect(result.alerts).toHaveLength(1);
    expect(result.effectsProcessed).toBe(1);
    expect(cancelled).toBe(true);
  });

  it('streams events when the stream reader errors before abort', async () => {
    const encoder = new TextEncoder();
    let sent = false;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (!sent) {
          sent = true;
          controller.enqueue(
            encoder.encode('data: {"paging_token":"1","type":"signer_created"}\n\n'),
          );
        } else {
          controller.error(new Error('stream failed'));
        }
      },
    });
    const watchdog = new HorizonEffectsWatchdog([{ account: 'GACCOUNT', roles: [] }], {
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async () =>
        new Response(stream, {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        })) as typeof fetch,
    });
    const result = await watchdog.watch();
    expect(result.ok).toBe(false);
    expect(result.alerts).toHaveLength(1);
  });
});
