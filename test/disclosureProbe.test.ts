import { EventEmitter } from 'node:events';
import { lookup } from 'node:dns/promises';
import { request } from 'node:https';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { probePublicDisclosure } from '../src/compliance/disclosureProbe.js';
vi.mock('node:dns/promises', () => ({ lookup: vi.fn() }));
vi.mock('node:https', () => ({ request: vi.fn() }));
let req: any, response: any, options: any;
let hang = false;
beforeEach(() => {
  vi.mocked(lookup).mockReset();
  vi.mocked(request).mockReset();
  hang = false;
  vi.mocked(lookup).mockResolvedValue([{ address: '1.1.1.1', family: 4 }] as any);
  req = new EventEmitter();
  req.destroy = vi.fn();
  response = { statusCode: 200, destroy: vi.fn() };
  vi.mocked(request).mockImplementation(((_url: any, opts: any, callback: any) => {
    options = opts;
    req.end = vi.fn(() => {
      if (!hang) queueMicrotask(() => callback(response));
    });
    return req;
  }) as any);
});
afterEach(() => vi.useRealTimers());
describe('public disclosure HEAD probe', () => {
  it('pins public DNS while preserving the HTTPS hostname and never reads a body', async () => {
    expect(await probePublicDisclosure('https://issuer.example/whitepaper.pdf')).toBe(true);
    expect(options.method).toBe('HEAD');
    expect(options.maxHeaderSize).toBe(8192);
    expect(response.destroy).toHaveBeenCalledOnce();
    const single = vi.fn(),
      all = vi.fn();
    options.lookup('issuer.example', {}, single);
    options.lookup('issuer.example', { all: true }, all);
    expect(single).toHaveBeenCalledWith(null, '1.1.1.1', 4);
    expect(all).toHaveBeenCalledWith(null, [{ address: '1.1.1.1', family: 4 }]);
    req.emit('error', new Error('late error'));
  });
  it.each([undefined, 301, 404, 500])(
    'does not follow redirects or accept unsuccessful status %s',
    async (status) => {
      response.statusCode = status;
      expect(await probePublicDisclosure('https://issuer.example')).toBe(false);
      expect(request).toHaveBeenCalledOnce();
    },
  );
  it.each([
    'bad',
    'http://issuer.example',
    'https://user:pass@issuer.example',
    'https://issuer.example:444',
    'https://localhost',
    'https://a.localhost',
  ])('rejects unsafe URLs %s', async (url) => {
    await expect(probePublicDisclosure(url)).rejects.toThrow();
    expect(request).not.toHaveBeenCalled();
  });
  it.each(
    [
      [],
      [{ address: '127.0.0.1', family: 4 }],
      [
        { address: '1.1.1.1', family: 4 },
        { address: '10.0.0.1', family: 4 },
      ],
      [{ address: '::1', family: 6 }],
      [{ address: 'bad', family: 4 }],
    ].map((answers) => [answers]),
  )('rejects private, mixed or invalid DNS answers', async (answers) => {
    vi.mocked(lookup).mockResolvedValue(answers as any);
    await expect(probePublicDisclosure('https://issuer.example')).rejects.toThrow('public IP');
    expect(request).not.toHaveBeenCalled();
  });
  it('supports public IPv6 without a second DNS lookup', async () => {
    vi.mocked(lookup).mockResolvedValue([{ address: '2606:4700:4700::1111', family: 6 }] as any);
    expect(await probePublicDisclosure('https://issuer.example')).toBe(true);
    expect(lookup).toHaveBeenCalledOnce();
  });
  it.each([new Error('fixture DNS failure'), 'fixture DNS failure'])(
    'reports DNS lookup failure',
    async (error) => {
      vi.mocked(lookup).mockRejectedValue(error);
      await expect(probePublicDisclosure('https://issuer.example')).rejects.toThrow();
    },
  );
  it('reports connection failures and synchronous request construction errors', async () => {
    hang = true;
    const promise = probePublicDisclosure('https://issuer.example');
    const assertion = expect(promise).rejects.toThrow('fixture TLS');
    await Promise.resolve();
    req.emit('error', new Error('fixture TLS'));
    await assertion;
    vi.mocked(request).mockImplementation(() => {
      throw new Error('fixture request');
    });
    await expect(probePublicDisclosure('https://issuer.example')).rejects.toThrow(
      'fixture request',
    );
  });
  it('bounds a stalled connection and destroys the request', async () => {
    vi.useFakeTimers();
    hang = true;
    const promise = probePublicDisclosure('https://issuer.example', 5);
    const assertion = expect(promise).rejects.toThrow('timed out');
    await Promise.resolve();
    await vi.advanceTimersByTimeAsync(5);
    await assertion;
    expect(req.destroy).toHaveBeenCalled();
  });
  it('bounds stalled DNS and never starts a request after timeout', async () => {
    vi.useFakeTimers();
    let resolve: any;
    vi.mocked(lookup).mockReturnValue(
      new Promise((r) => {
        resolve = r;
      }) as any,
    );
    const promise = probePublicDisclosure('https://issuer.example', 5);
    const assertion = expect(promise).rejects.toThrow('timed out');
    await vi.advanceTimersByTimeAsync(5);
    await assertion;
    resolve([{ address: '1.1.1.1', family: 4 }]);
    await Promise.resolve();
    expect(request).not.toHaveBeenCalled();
  });
});
