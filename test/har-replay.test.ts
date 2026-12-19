import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  HarReplayEngine,
  HarCacheMissError,
  normalizeHarUrl,
  parseHarArchive,
  redactHeaders,
  REDACTED_VALUE,
} from '../src/network/harReplay.js';

describe('HarReplayEngine', () => {
  let tempDir: string;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), 'har-replay-test-'));
  });

  afterEach(async () => {
    await rm(tempDir, { recursive: true, force: true });
  });

  it('normalizes URLs deterministically (sorted query params, stripped hash)', () => {
    expect(normalizeHarUrl('https://EXAMPLE.COM:443/api?b=2&a=1&a=0#frag')).toBe(
      'https://example.com/api?a=0&a=1&b=2',
    );
  });

  it('redacts Authorization, Cookie, and Set-Cookie headers case-insensitively', () => {
    const redacted = redactHeaders([
      { name: 'Authorization', value: 'Bearer eyJhbGciOiJIUzI1NiJ9.secret' },
      { name: 'cookie', value: 'session=abc123' },
      { name: 'Set-Cookie', value: 'sid=xyz; HttpOnly' },
      { name: 'Content-Type', value: 'application/json' },
    ]);
    expect(redacted).toEqual([
      { name: 'Authorization', value: REDACTED_VALUE },
      { name: 'cookie', value: REDACTED_VALUE },
      { name: 'Set-Cookie', value: REDACTED_VALUE },
      { name: 'Content-Type', value: 'application/json' },
    ]);
  });

  it('records live exchanges to HAR 1.2 with zero unredacted JWTs or cookies and replays losslessly offline', async () => {
    const jwt = 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig';
    const cookieVal = 'session_id=super-secret-cookie';
    const setCookieVal = 'refresh_token=super-secret-refresh; Secure; HttpOnly';

    const mockLiveFetch: typeof fetch = async (input, init) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.includes('/no-content')) {
        return new Response(null, { status: 204, statusText: 'No Content' });
      }
      if (url.includes('/redirect')) {
        return new Response('', {
          status: 302,
          statusText: 'Found',
          headers: { Location: 'https://anchor.example.com/v2' },
        });
      }
      return new Response(JSON.stringify({ ok: true, method: init?.method ?? 'GET' }), {
        status: 200,
        statusText: 'OK',
        headers: {
          'Content-Type': 'application/json',
          'Set-Cookie': setCookieVal,
          'Access-Control-Allow-Origin': '*',
        },
      });
    };

    const recorder = new HarReplayEngine(undefined, {
      creatorName: 'test-suite',
      creatorVersion: '1.0.0',
    });
    const recordingFetch = recorder.createRecordingFetch(mockLiveFetch);

    // String URL + headers + string body
    const res1 = await recordingFetch(
      'https://anchor.example.com/.well-known/stellar.toml?b=2&a=1',
      {
        method: 'POST',
        headers: {
          Authorization: jwt,
          Cookie: cookieVal,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ hello: 'world' }),
      },
    );
    expect(res1.status).toBe(200);
    expect(await res1.json()).toEqual({ ok: true, method: 'POST' });

    // Request object + Uint8Array body
    const reqObj = new Request('https://anchor.example.com/no-content', {
      method: 'DELETE',
      headers: { 'X-Custom': 'yes' },
    });
    const res2 = await recordingFetch(reqObj, {
      body: new TextEncoder().encode('bytes'),
    });
    expect(res2.status).toBe(204);

    // URL object + redirect
    const res3 = await recordingFetch(new URL('https://anchor.example.com/redirect'));
    expect(res3.status).toBe(302);

    const harPath = join(tempDir, 'nested', 'session.har');
    await recorder.saveToFile(harPath);

    const rawHar = await readFile(harPath, 'utf8');
    // Assert zero unredacted Bearer JWTs or cookies appear anywhere in the HAR file
    expect(rawHar).not.toContain('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9');
    expect(rawHar).not.toContain('super-secret-cookie');
    expect(rawHar).not.toContain('super-secret-refresh');
    expect(rawHar).toContain(REDACTED_VALUE);

    const parsed = parseHarArchive(rawHar);
    expect(parsed.log.version).toBe('1.2');
    expect(parsed.log.entries).toHaveLength(3);
    expect(parsed.log.entries[0]!.request.postData?.text).toBe('{"hello":"world"}');
    expect(parsed.log.entries[2]!.response.redirectURL).toBe('https://anchor.example.com/v2');

    // Replay offline from file with reordered query params
    const replayer = await HarReplayEngine.fromFile(harPath);
    expect(replayer.getArchive().log.entries).toHaveLength(3);
    const replayFetch = replayer.createReplayFetch();

    const replay1 = await replayFetch(
      'https://anchor.example.com/.well-known/stellar.toml?a=1&b=2',
      {
        method: 'POST',
      },
    );
    expect(replay1.status).toBe(200);
    expect(replay1.headers.get('access-control-allow-origin')).toBe('*');
    expect(await replay1.json()).toEqual({ ok: true, method: 'POST' });

    const replay2 = await replayFetch(
      new Request('https://anchor.example.com/no-content', { method: 'DELETE' }),
    );
    expect(replay2.status).toBe(204);
    expect(await replay2.text()).toBe('');

    replayer.reset();
    const replay1Again = await replayFetch(
      'https://anchor.example.com/.well-known/stellar.toml?a=1&b=2',
      {
        method: 'POST',
      },
    );
    expect(replay1Again.status).toBe(200);
  });

  it('supports optional header matching and strict offline cache-miss errors', async () => {
    const recorder = new HarReplayEngine();
    const recordingFetch = recorder.createRecordingFetch(
      async () => new Response('ok', { status: 200 }),
    );
    await recordingFetch('https://anchor.example.com/info', {
      headers: { 'X-Tenant': 'alpha', Authorization: 'Bearer tok' },
    });

    const replayer = new HarReplayEngine(recorder.getArchive(), {
      matchHeaders: ['X-Tenant', 'Authorization'],
    });
    const replayFetch = replayer.createReplayFetch();

    const hit = await replayFetch('https://anchor.example.com/info', {
      headers: { 'x-tenant': 'alpha', authorization: 'Bearer different' },
    });
    expect(hit.status).toBe(200);

    await expect(
      replayFetch('https://anchor.example.com/info', {
        headers: { 'x-tenant': 'beta', authorization: 'Bearer different' },
      }),
    ).rejects.toThrow(HarCacheMissError);

    await expect(replayFetch('https://anchor.example.com/unrecorded')).rejects.toThrow(
      /HAR replay cache miss.*Recorded entries \(1\)/,
    );

    const emptyReplayer = new HarReplayEngine();
    await expect(
      emptyReplayer.createReplayFetch()('https://anchor.example.com/missing'),
    ).rejects.toThrow(/Archive contains no recorded entries/);
  });

  it('rejects malformed HAR JSON or unsupported versions', () => {
    expect(() => parseHarArchive('{bad json')).toThrow(/Invalid HAR JSON/);
    expect(() => parseHarArchive('{}')).toThrow(/missing top-level "log"/);
    expect(() => parseHarArchive('{"log":null}')).toThrow(/"log" must be an object/);
    expect(() => parseHarArchive('{"log":{"version":"1.1","entries":[]}}')).toThrow(
      /Unsupported HAR version/,
    );
    expect(() => parseHarArchive('{"log":{"version":"1.2","entries":"nope"}}')).toThrow(
      /"log\.entries" must be an array/,
    );
  });
});
