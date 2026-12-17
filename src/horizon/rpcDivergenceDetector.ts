interface Probe {
  url: string;
  network: string;
  protocol: number;
  latest: number;
  hash: string;
  latencyMs: number;
  diagnostics: string[];
}
function majority<T>(values: T[]) {
  const counts = new Map<T, number>();
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  return values.find((v) => counts.get(v)! > values.length / 2);
}

export class RpcProviderDivergenceDetector {
  constructor(
    private readonly timeoutMs = 5000,
    private readonly lag = 3,
  ) {
    if (!Number.isSafeInteger(lag) || lag < 0 || !Number.isSafeInteger(timeoutMs) || timeoutMs <= 0)
      throw new Error('Invalid lag or timeout');
  }
  private async probe(url: string): Promise<Probe> {
    const start = performance.now();
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(new Error('RPC timeout'));
        controller.abort();
      }, this.timeoutMs);
    });
    const call = async (method: string) => {
      const response = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: method, method }),
        signal: controller.signal,
      });
      if (!response.ok) throw new Error('HTTP ' + response.status);
      const body = (await response.json()) as {
        result?: Record<string, unknown>;
        error?: { code: number };
      };
      if (body.error || !body.result)
        throw new Error(method + ' failed: ' + (body.error?.code ?? 'invalid result'));
      return body.result;
    };
    try {
      const [health, net, ledger, version] = await Promise.race([
        Promise.all([
          call('getHealth'),
          call('getNetwork'),
          call('getLatestLedger'),
          call('getVersionInfo'),
        ]),
        deadline,
      ]);
      const network = net.passphrase,
        protocol = version.protocolVersion ?? version.protocol_version ?? net.protocolVersion;
      const latest = ledger.sequence ?? health.latestLedger,
        hash = ledger.id ?? ledger.ledgerHash;
      if (
        typeof network !== 'string' ||
        !network ||
        typeof protocol !== 'number' ||
        !Number.isSafeInteger(protocol) ||
        typeof latest !== 'number' ||
        !Number.isSafeInteger(latest) ||
        typeof hash !== 'string' ||
        !hash
      )
        throw new Error('Malformed RPC result');
      return {
        url,
        network,
        protocol,
        latest,
        hash,
        latencyMs: Math.round(performance.now() - start),
        diagnostics: health.status === 'healthy' ? [] : ['Unhealthy provider'],
      };
    } finally {
      clearTimeout(timer!);
      controller.abort();
    }
  }
  async run(urls: string[]) {
    const results = await Promise.allSettled([...new Set(urls)].map((url) => this.probe(url)));
    const failures: { url: string; reason: string }[] = [];
    const providers: Probe[] = [];
    const unique = [...new Set(urls)];
    results.forEach((r, i) => {
      if (r.status === 'fulfilled') providers.push(r.value);
      else failures.push({ url: unique[i]!, reason: String(r.reason) });
    });
    const network = majority(providers.map((p) => p.network));
    const mixed = new Set(providers.map((p) => p.network)).size > 1;
    for (const p of providers) {
      if (mixed && p.network !== network)
        p.diagnostics.push('CRITICAL: network passphrase mismatch');
      const peers = providers.filter((q) => q.network === p.network);
      const protocol = majority(peers.map((q) => q.protocol));
      if (protocol !== p.protocol) p.diagnostics.push('Protocol version skew');
      // A single fast outlier must not cause the rest of the cluster to appear stale.
      const heights = peers.map((q) => q.latest).sort((a, b) => b - a);
      const reference = heights[Math.floor(heights.length / 2)]!;
      if (reference - p.latest > this.lag)
        p.diagnostics.push('Stale by ' + (reference - p.latest) + ' ledgers');
      const hashes = peers.filter((q) => q.latest === p.latest).map((q) => q.hash);
      if (majority(hashes) !== p.hash) p.diagnostics.push('Divergent ledger hash at ' + p.latest);
    }
    providers.sort((a, b) => b.latest - a.latest || a.latencyMs - b.latencyMs);
    return { network, mixed, providers, failures };
  }
}
