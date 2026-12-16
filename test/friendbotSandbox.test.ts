import { describe, expect, it } from 'vitest';
import { access, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Keypair, Networks, TransactionBuilder } from '@stellar/stellar-base';
import type { Transaction } from '@stellar/stellar-base';
import { lint } from '../src/lint.js';
import {
  FriendbotSandboxHarness,
  MainnetSafetyGuardError,
  SANDBOX_NETWORKS,
  assertNonMainnet,
  buildSandboxStellarToml,
  resolveSandboxNetwork,
} from '../src/horizon/friendbotSandbox.js';

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('Mainnet safety guard and network resolution', () => {
  it('rejects Public Mainnet passphrases and aliases', () => {
    for (const value of [
      Networks.PUBLIC,
      'public',
      'mainnet',
      'PUBLIC NETWORK',
      'Public Global Stellar Network ; September 2015',
      'stellar-mainnet',
    ]) {
      expect(() => assertNonMainnet(value)).toThrow(MainnetSafetyGuardError);
    }
    expect(() => assertNonMainnet('testnet')).not.toThrow();
    expect(() => new FriendbotSandboxHarness({ networkPassphrase: Networks.PUBLIC })).toThrow(
      MainnetSafetyGuardError,
    );
    expect(() => new FriendbotSandboxHarness({ network: 'mainnet' })).toThrow(
      MainnetSafetyGuardError,
    );
  });

  it('resolves testnet and futurenet from names or passphrases', () => {
    expect(resolveSandboxNetwork({ network: 'testnet' })).toBe('testnet');
    expect(resolveSandboxNetwork({ network: 'futurenet' })).toBe('futurenet');
    expect(resolveSandboxNetwork({ networkPassphrase: Networks.TESTNET })).toBe('testnet');
    expect(resolveSandboxNetwork({ networkPassphrase: Networks.FUTURENET })).toBe('futurenet');
    expect(resolveSandboxNetwork({ network: 'testnet', networkPassphrase: Networks.TESTNET })).toBe(
      'testnet',
    );
    expect(() => resolveSandboxNetwork({ networkPassphrase: 'Custom Network' })).toThrow(
      'Unsupported sandbox network passphrase',
    );
    expect(() => resolveSandboxNetwork({ network: 'devnet' })).toThrow(
      'Unsupported sandbox network',
    );
    expect(() =>
      resolveSandboxNetwork({ network: 'testnet', networkPassphrase: Networks.FUTURENET }),
    ).toThrow('disagree');
    expect(() => resolveSandboxNetwork({})).toThrow('required');
  });

  it('builds a lint-clean sandbox stellar.toml with public keys only', () => {
    const publicKey = Keypair.random().publicKey();
    const toml = buildSandboxStellarToml(publicKey, 'testnet');
    expect(toml).toContain(publicKey);
    expect(toml).not.toMatch(/S[A-Z2-7]{55}/);
    expect(lint(toml).ok).toBe(true);
    expect(buildSandboxStellarToml(publicKey, 'futurenet')).toContain(Networks.FUTURENET);
    expect(SANDBOX_NETWORKS.testnet.friendbotUrl).toContain('friendbot.stellar.org');
  });
});

describe('FriendbotSandboxHarness', () => {
  it('funds, configures, writes, and tears down a testnet sandbox account', async () => {
    const tempRoot = await mkdtemp(join(tmpdir(), 'friendbot-sandbox-root-'));
    const signer = Keypair.random().publicKey();
    const mergeDestination = Keypair.random().publicKey();
    const requests: { url: string; method: string; body?: string }[] = [];
    let friendbotAttempts = 0;
    let txCount = 0;
    const sleeps: number[] = [];

    const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      requests.push({
        url,
        method,
        ...(typeof init?.body === 'string' ? { body: init.body } : {}),
      });

      if (url.startsWith('https://friendbot.test')) {
        friendbotAttempts++;
        if (friendbotAttempts === 1) return jsonResponse({ detail: 'try again' }, 500);
        return jsonResponse({ funded: true });
      }
      if (url.startsWith('https://horizon.test/accounts/')) {
        return jsonResponse({ sequence: '100' });
      }
      if (url === 'https://horizon.test/transactions') {
        txCount++;
        return jsonResponse({ hash: txCount === 1 ? 'setup-hash' : 'merge-hash' });
      }
      throw new Error(`unexpected request ${url}`);
    }) as typeof fetch;

    const harness = new FriendbotSandboxHarness({
      network: 'testnet',
      friendbotUrl: 'https://friendbot.test',
      horizonUrl: 'https://horizon.test',
      fetchImpl,
      maxRetries: 1,
      retryDelayMs: 10,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
      tempRoot,
      now: () => new Date('2026-01-01T00:00:00.000Z'),
    });
    expect(harness.networkName).toBe('testnet');
    expect(harness.networkPassphrase).toBe(Networks.TESTNET);

    try {
      const result = await harness.provision({
        homeDomain: 'sandbox.example.com',
        setMemoRequired: true,
        signers: [signer],
        masterWeight: 2,
        lowThreshold: 1,
        medThreshold: 2,
        highThreshold: 3,
        mergeDestination,
      });

      expect(result.network).toBe('testnet');
      expect(result.account).toMatch(/^G[A-Z2-7]{55}$/);
      expect(result.signers).toEqual([signer]);
      expect(result.setupTransactionHash).toBe('setup-hash');
      expect(result.createdAt).toBe('2026-01-01T00:00:00.000Z');
      expect(result.stellarTomlPath).toBeDefined();
      expect(await readFile(result.stellarTomlPath as string, 'utf8')).toBe(result.stellarToml);
      expect(result.stellarToml).not.toMatch(/S[A-Z2-7]{55}/);
      expect(sleeps).toEqual([10]);

      const setupRequest = requests.find((request) => request.method === 'POST');
      expect(setupRequest).toBeDefined();
      const setupTxXdr = new URLSearchParams(setupRequest?.body).get('tx');
      const setupTx = TransactionBuilder.fromXDR(
        setupTxXdr as string,
        Networks.TESTNET,
      ) as Transaction;
      expect(setupTx.operations).toHaveLength(3);

      const teardown = await harness.teardown();
      expect(teardown.merged).toBe(true);
      expect(teardown.mergeTransactionHash).toBe('merge-hash');
      expect(teardown.removedTempDir).toBe(true);
      await expect(access(result.stellarTomlPath as string)).rejects.toThrow();

      const mergeRequest = requests.filter((request) => request.method === 'POST')[1];
      const mergeTxXdr = new URLSearchParams(mergeRequest?.body).get('tx');
      const mergeTx = TransactionBuilder.fromXDR(
        mergeTxXdr as string,
        Networks.TESTNET,
      ) as Transaction;
      expect(mergeTx.operations).toHaveLength(1);

      expect(await harness.teardown()).toEqual({ merged: false, removedTempDir: false });
    } finally {
      await rm(tempRoot, { recursive: true, force: true });
    }
  });

  it('uses default URLs and runtime helpers when options are omitted', () => {
    const harness = new FriendbotSandboxHarness({ network: 'testnet' });
    expect(harness.networkName).toBe('testnet');
    expect(harness.networkPassphrase).toBe(Networks.TESTNET);
  });

  it('uses the default backoff sleep between retries', async () => {
    let attempts = 0;
    const harness = new FriendbotSandboxHarness({
      network: 'testnet',
      friendbotUrl: 'https://friendbot.test',
      fetchImpl: (async () => {
        attempts++;
        return new Response('retry', { status: attempts === 1 ? 503 : 200 });
      }) as typeof fetch,
      maxRetries: 1,
      retryDelayMs: 0,
    });
    const result = await harness.provision({ writeStellarToml: false });
    expect(attempts).toBe(2);
    expect(result.setupTransactionHash).toBeUndefined();
    await harness.teardown();
  });

  it('provisions without setup operations', async () => {
    const harness = new FriendbotSandboxHarness({
      network: 'testnet',
      friendbotUrl: 'https://friendbot.test',
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async (input: string | URL | Request) => {
        const url = String(input);
        if (url.startsWith('https://friendbot.test')) return jsonResponse({ ok: true });
        throw new Error(`unexpected ${url}`);
      }) as typeof fetch,
    });
    const result = await harness.provision({ writeStellarToml: false });
    expect(result.setupTransactionHash).toBeUndefined();
    expect(result.stellarTomlPath).toBeUndefined();
    await harness.teardown();
  });

  it('supports futurenet defaults, memory-only mode, and setup branches', async () => {
    let setupOps = 0;
    const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url.startsWith('https://friendbot.test')) return jsonResponse({ ok: true });
      if (url.startsWith('https://horizon.test/accounts/')) return jsonResponse({ sequence: '7' });
      if (url === 'https://horizon.test/transactions') {
        const body = new URLSearchParams(String(init?.body));
        const tx = TransactionBuilder.fromXDR(
          body.get('tx') as string,
          Networks.FUTURENET,
        ) as Transaction;
        setupOps = tx.operations.length;
        return new Response('not-json', { status: 200 });
      }
      throw new Error(`unexpected ${url}`);
    }) as typeof fetch;

    const harness = new FriendbotSandboxHarness({
      networkPassphrase: Networks.FUTURENET,
      friendbotUrl: 'https://friendbot.test',
      horizonUrl: 'https://horizon.test',
      fetchImpl,
    });
    expect(harness.networkName).toBe('futurenet');

    const thresholdOnly = await harness.provision({
      masterWeight: 3,
      writeStellarToml: false,
    });
    expect(thresholdOnly.stellarTomlPath).toBeUndefined();
    expect(thresholdOnly.setupTransactionHash).toMatch(/^[0-9a-f]{64}$/);
    expect(setupOps).toBe(1);
    expect(await harness.teardown()).toEqual({ merged: false, removedTempDir: false });

    const homeDomainOnly = await harness.provision({ homeDomain: 'example.com' });
    expect(homeDomainOnly.account).toMatch(/^G/);
    expect(setupOps).toBe(1);
    await harness.teardown();

    await harness.provision({ setMemoRequired: true });
    expect(setupOps).toBe(1);
    await harness.teardown();
  });

  it('retries Friendbot with exponential backoff and fails after retries', async () => {
    const sleeps: number[] = [];
    let attempts = 0;
    const harness = new FriendbotSandboxHarness({
      network: 'testnet',
      friendbotUrl: 'https://friendbot.test',
      fetchImpl: (async () => {
        attempts++;
        return new Response('down', { status: 503 });
      }) as typeof fetch,
      maxRetries: 2,
      retryDelayMs: 5,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    });

    await expect(harness.provision()).rejects.toThrow(
      'Friendbot funding failed after 3 attempts: Friendbot returned HTTP 503',
    );
    expect(attempts).toBe(3);
    expect(sleeps).toEqual([5, 10]);
  });

  it('wraps non-Error network failures from Friendbot', async () => {
    const harness = new FriendbotSandboxHarness({
      network: 'testnet',
      friendbotUrl: 'https://friendbot.test',
      fetchImpl: (async () => {
        throw 'offline';
      }) as typeof fetch,
      maxRetries: 0,
    });
    await expect(harness.provision()).rejects.toThrow('1 attempts: offline');
  });

  it('validates Horizon account and transaction responses', async () => {
    const accountError = new FriendbotSandboxHarness({
      network: 'testnet',
      friendbotUrl: 'https://friendbot.test',
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async (input) => {
        const url = String(input);
        if (url.startsWith('https://friendbot.test')) return jsonResponse({ ok: true });
        return new Response('missing', { status: 404 });
      }) as typeof fetch,
    });
    await expect(accountError.provision({ homeDomain: 'example.com' })).rejects.toThrow(
      'Horizon account lookup returned HTTP 404',
    );

    const badSequence = new FriendbotSandboxHarness({
      network: 'testnet',
      friendbotUrl: 'https://friendbot.test',
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async (input) => {
        const url = String(input);
        if (url.startsWith('https://friendbot.test')) return jsonResponse({ ok: true });
        return jsonResponse({ sequence: 'nope' });
      }) as typeof fetch,
    });
    await expect(badSequence.provision({ homeDomain: 'example.com' })).rejects.toThrow(
      'no valid sequence',
    );

    const badResponse = new FriendbotSandboxHarness({
      network: 'testnet',
      friendbotUrl: 'https://friendbot.test',
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async (input) => {
        const url = String(input);
        if (url.startsWith('https://friendbot.test')) return jsonResponse({ ok: true });
        if (url.startsWith('https://horizon.test/accounts/'))
          return jsonResponse({ sequence: '1' });
        return new Response('boom', { status: 400 });
      }) as typeof fetch,
    });
    await expect(badResponse.provision({ homeDomain: 'example.com' })).rejects.toThrow(
      'HTTP 400: boom',
    );

    const noHash = new FriendbotSandboxHarness({
      network: 'testnet',
      friendbotUrl: 'https://friendbot.test',
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async (input) => {
        const url = String(input);
        if (url.startsWith('https://friendbot.test')) return jsonResponse({ ok: true });
        if (url.startsWith('https://horizon.test/accounts/'))
          return jsonResponse({ sequence: '1' });
        return jsonResponse({ result: 'ok' });
      }) as typeof fetch,
    });
    const noHashResult = await noHash.provision({
      homeDomain: 'example.com',
      writeStellarToml: false,
    });
    expect(noHashResult.setupTransactionHash).toMatch(/^[0-9a-f]{64}$/);

    const noResponseSequence = new FriendbotSandboxHarness({
      network: 'testnet',
      friendbotUrl: 'https://friendbot.test',
      horizonUrl: 'https://horizon.test',
      fetchImpl: (async (input) => {
        const url = String(input);
        if (url.startsWith('https://friendbot.test')) return jsonResponse({ ok: true });
        return jsonResponse(null);
      }) as typeof fetch,
    });
    await expect(noResponseSequence.provision({ homeDomain: 'example.com' })).rejects.toThrow(
      'no valid sequence',
    );
  });

  it('cleans temporary files even when merge teardown fails and rejects double provision', async () => {
    const tempRoot = await mkdtemp(join(tmpdir(), 'friendbot-sandbox-error-'));
    let transactionCalls = 0;
    const fetchImpl = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url.startsWith('https://friendbot.test')) return jsonResponse({ ok: true });
      if (url.startsWith('https://horizon.test/accounts/')) return jsonResponse({ sequence: '1' });
      transactionCalls++;
      if (transactionCalls === 1) return jsonResponse({ hash: 'setup' });
      return new Response('merge failed', { status: 500 });
    }) as typeof fetch;

    const harness = new FriendbotSandboxHarness({
      network: 'testnet',
      friendbotUrl: 'https://friendbot.test',
      horizonUrl: 'https://horizon.test',
      fetchImpl,
      tempRoot,
    });
    try {
      const result = await harness.provision({
        homeDomain: 'example.com',
        mergeDestination: Keypair.random().publicKey(),
      });
      await expect(harness.provision()).rejects.toThrow('already provisioned');
      await expect(harness.teardown()).rejects.toThrow('merge failed');
      await expect(access(result.stellarTomlPath as string)).rejects.toThrow();
      expect(await harness.teardown()).toEqual({ merged: false, removedTempDir: false });
    } finally {
      await rm(tempRoot, { recursive: true, force: true });
    }
  });
});
