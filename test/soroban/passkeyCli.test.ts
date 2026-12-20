import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { P256_HALF_ORDER, P256_ORDER } from '../../src/soroban/passkeyVerifier.js';

const CLI = fileURLToPath(new URL('../../dist/cli.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'passkey-cli-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const sha256 = (bytes: Buffer | string): Buffer => createHash('sha256').update(bytes).digest();

/** Writes a synthetic, low-S passkey assertion for wallet.example.com and returns its path. */
function assertionFile(flags: number): string {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const payload = sha256('synthetic auth entry');
  const authData = Buffer.concat([sha256('wallet.example.com'), Buffer.from([flags, 0, 0, 0, 1])]);
  const clientData = Buffer.from(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: payload.toString('base64url'),
      origin: 'https://wallet.example.com',
    }),
  );
  const raw = sign('sha256', Buffer.concat([authData, sha256(clientData)]), {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  let s = BigInt(`0x${raw.subarray(32).toString('hex')}`);
  if (s > P256_HALF_ORDER) s = P256_ORDER - s;
  const signature = Buffer.concat([
    raw.subarray(0, 32),
    Buffer.from(s.toString(16).padStart(64, '0'), 'hex'),
  ]);
  const path = join(dir, `assertion-${flags}.json`);
  writeFileSync(
    path,
    JSON.stringify({
      authenticatorData: authData.toString('base64url'),
      clientDataJSON: clientData.toString('base64url'),
      signature: signature.toString('base64url'),
      publicKey: Buffer.concat([
        Buffer.from([4]),
        Buffer.from(jwk.x as string, 'base64url'),
        Buffer.from(jwk.y as string, 'base64url'),
      ]).toString('hex'),
      signaturePayload: payload.toString('hex'),
    }),
  );
  return path;
}

const run = (...args: string[]) =>
  spawnSync(process.execPath, [CLI, 'verify-passkey', ...args], { encoding: 'utf8' });

// Each case spawns the built CLI; allow for slow process start on loaded machines.
describe('verify-passkey CLI', { timeout: 60_000 }, () => {
  it('exits 0 for a valid assertion', () => {
    const result = run('--assertion', assertionFile(0x05), '--domain', 'wallet.example.com');
    expect(result.stdout).toContain('Passkey assertion: valid');
    expect(result.status).toBe(0);
  });

  it('exits 1 with JSON diagnostics when the User Present bit is missing', () => {
    const result = run(
      '--assertion',
      assertionFile(0x04),
      '--domain',
      'wallet.example.com',
      '--json',
    );
    expect(result.status).toBe(1);
    const output = JSON.parse(result.stdout) as { diagnostics: { rule: string }[] };
    expect(output.diagnostics.map((d) => d.rule)).toEqual(['soroban/passkey-user-not-present']);
  });

  it('applies --origin and --require-uv', () => {
    const result = run(
      '--assertion',
      assertionFile(0x01),
      '--domain',
      'wallet.example.com',
      '--origin',
      'https://other.example.com',
      '--require-uv',
    );
    expect(result.status).toBe(1);
    expect(result.stdout).toContain('[error] authenticatorData flags do not set User Verified');
    expect(result.stdout).toContain('origin');
  });

  it('requires --assertion and --domain', () => {
    const result = run('--domain', 'wallet.example.com');
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain('--assertion');
  });
});
