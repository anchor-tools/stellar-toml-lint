/**
 * Process-wide network kill switch for offline bundle runs.
 *
 * Replacing `fetch` alone is not a guarantee: any dependency can open a socket
 * directly. Every TCP, TLS, HTTP and IPC connection in Node ends in
 * `net.Socket.prototype.connect`, so that single method is blocked together
 * with UDP and DNS, which do not pass through it.
 *
 * One gap is inherent: a module that imported a function such as `lookup` by
 * name from `node:dns` holds its own copy, which cannot be replaced portably.
 * Code run under the guard must therefore reach DNS through the module object.
 * Connections are unaffected, since they are blocked on the prototype.
 */
import dgram from 'node:dgram';
import dns from 'node:dns';
import net from 'node:net';

/** Raised by every network primitive while the guard is active. */
export class OfflineNetworkError extends Error {
  constructor(readonly target: string) {
    super(`Network access is blocked during offline bundle execution: ${target}`);
    this.name = 'OfflineNetworkError';
  }
}

let active = false;

function describeSocket(args: unknown[]): string {
  // `net.connect()` normalizes its arguments into a nested array first.
  const first: unknown = Array.isArray(args[0]) ? args[0][0] : args[0];
  if (typeof first !== 'object' || first === null) return `connect ${String(first)}`;
  const { host = 'localhost', port, path } = first as Record<string, unknown>;
  return `connect ${String(path ?? `${String(host)}:${String(port)}`)}`;
}

/**
 * Runs `task` with all outbound network access disabled.
 *
 * `attempts` lists what was blocked, including calls whose error the caller
 * swallowed: an offline run that merely tried the network is still a finding.
 * The switch is global to the process, so two guarded tasks cannot overlap.
 */
export async function withNetworkBlocked<T>(
  task: () => T | Promise<T>,
): Promise<{ value: T; attempts: string[] }> {
  if (active) throw new Error('Another offline run is already in progress');
  active = true;
  const attempts: string[] = [];
  const restore: (() => void)[] = [];

  const block = (target: string): OfflineNetworkError => {
    attempts.push(target);
    return new OfflineNetworkError(target);
  };
  const replace = (owner: object, key: string, value: unknown): void => {
    const original = Object.getOwnPropertyDescriptor(owner, key) as PropertyDescriptor;
    Object.defineProperty(owner, key, { configurable: true, writable: true, value });
    restore.push(() => Object.defineProperty(owner, key, original));
  };

  replace(globalThis, 'fetch', (input: string | URL | Request) =>
    Promise.reject(block(`fetch ${input instanceof Request ? input.url : String(input)}`)),
  );
  replace(net.Socket.prototype, 'connect', (...args: unknown[]) => {
    throw block(describeSocket(args));
  });
  for (const key of ['send', 'connect']) {
    replace(dgram.Socket.prototype, key, () => {
      throw block(`udp ${key}`);
    });
  }
  for (const owner of [
    dns,
    dns.promises,
    dns.Resolver.prototype,
    dns.promises.Resolver.prototype,
  ] as object[]) {
    // Resolver methods are inherited in some Node versions and own in others.
    for (let level = owner; level !== Object.prototype; level = Object.getPrototypeOf(level)) {
      for (const key of Object.getOwnPropertyNames(level)) {
        if (!/^(?:lookup|resolve|reverse)/.test(key)) continue;
        replace(level, key, (name: unknown) => {
          throw block(`dns ${key} ${String(name)}`);
        });
      }
    }
  }

  try {
    return { value: await task(), attempts };
  } finally {
    // Newest first, so a property replaced twice ends on its true original.
    for (const undo of restore.reverse()) undo();
    active = false;
  }
}
