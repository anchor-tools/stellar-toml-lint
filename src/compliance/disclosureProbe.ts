import { lookup } from 'node:dns/promises';
import { request } from 'node:https';
import type { ClientRequest } from 'node:http';
import { isIP } from 'node:net';
import { isBlockedIp } from '../security/ssrfScanner.js';

/** A bounded HEAD request with public DNS answers pinned to the TLS connection. */
export function probePublicDisclosure(raw: string, timeoutMs = 5000): Promise<boolean> {
  return new Promise((resolve, reject) => {
    let pending: ClientRequest | undefined;
    let settled = false;
    const finish = (error: Error | null, reachable = false): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) reject(error);
      else resolve(reachable);
    };
    const timer = setTimeout(() => {
      pending?.destroy();
      finish(new Error('Disclosure probe timed out'));
    }, timeoutMs);
    try {
      const url = new URL(raw);
      if (
        url.protocol !== 'https:' ||
        url.username ||
        url.password ||
        (url.port && url.port !== '443')
      )
        throw new Error('Disclosure URL must be HTTPS without credentials on port 443');
      const hostname = url.hostname.replace(/^\[|\]$/g, '');
      if (hostname === 'localhost' || hostname.endsWith('.localhost'))
        throw new Error('Local disclosure URLs are not allowed');
      void lookup(hostname, { all: true })
        .then((answers) => {
          if (settled) return;
          if (
            !answers.length ||
            answers.some((answer) => !isIP(answer.address) || isBlockedIp(answer.address).blocked)
          )
            throw new Error('Disclosure DNS must resolve exclusively to public IP addresses');
          pending = request(
            url,
            {
              method: 'HEAD',
              maxHeaderSize: 8192,
              // Keep the original hostname for SNI/certificate validation, but never resolve it again.
              lookup: (_hostname, options, callback) => {
                if (options.all) callback(null, answers);
                else callback(null, answers[0]!.address, answers[0]!.family);
              },
            },
            (response) => {
              response.destroy();
              finish(
                null,
                response.statusCode !== undefined &&
                  response.statusCode >= 200 &&
                  response.statusCode < 300,
              );
            },
          );
          pending.on('error', (error) => finish(error));
          pending.end();
        })
        .catch((error) =>
          finish(error instanceof Error ? error : new Error('Disclosure DNS lookup failed')),
        );
    } catch (error) {
      finish(error instanceof Error ? error : new Error('Invalid disclosure URL'));
    }
  });
}
