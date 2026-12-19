function stroops(amount: string): bigint {
  if (!/^\d+(?:\.\d{1,7})?$/.test(amount)) throw new Error('Invalid Horizon amount');
  const [whole, fraction = ''] = amount.split('.');
  return BigInt(whole!) * 10000000n + BigInt(fraction.padEnd(7, '0'));
}

interface AccountRecord {
  account_id: string;
  subentry_count: number;
  num_sponsoring: number;
  num_sponsored: number;
  balances: { asset_type: string; balance: string; selling_liabilities?: string }[];
  signers: { key: string }[];
  data: Record<string, string>;
}

function count(n: number) {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error('Invalid reserve count');
  return BigInt(n);
}

export class ReserveBreakdownCalculator {
  constructor(
    private readonly horizon = 'https://horizon.stellar.org',
    private readonly safety = 10000000n,
    private readonly warnAt = 950,
  ) {}
  calculate(account: AccountRecord, base: bigint) {
    const native = account.balances.find((b) => b.asset_type === 'native');
    if (!native || base <= 0n) throw new Error('Missing XLM balance or invalid base reserve');
    const trustlines = BigInt(
      account.balances.filter((b) => b.asset_type.startsWith('credit_')).length,
    );
    // Pool share trustlines consume two reserve units. Horizon does not enumerate offers here.
    const pools =
      2n * BigInt(account.balances.filter((b) => b.asset_type === 'liquidity_pool_shares').length);
    const signers = BigInt(account.signers.filter((s) => s.key !== account.account_id).length);
    const data = BigInt(Object.keys(account.data).length);
    const entries = count(account.subentry_count);
    const offers = entries - trustlines - pools - signers - data;
    if (offers < 0n) throw new Error('Inconsistent subentry breakdown');
    const sponsoring = count(account.num_sponsoring),
      sponsored = count(account.num_sponsored);
    const minimum = (2n + entries + sponsoring - sponsored) * base;
    const balance = stroops(native.balance),
      liabilities = stroops(native.selling_liabilities ?? '0');
    const spendable = balance - minimum - liabilities;
    const warnings: string[] = [];
    if (spendable < this.safety) warnings.push('Low spendable XLM');
    if (account.subentry_count >= this.warnAt) warnings.push('Near 1000 subentries');
    return {
      account: account.account_id,
      baseAccount: 2n * base,
      trustlines: trustlines * base,
      signers: signers * base,
      offers: offers * base,
      data: data * base,
      pools: pools * base,
      sponsoring: sponsoring * base,
      sponsored: -sponsored * base,
      minimum,
      balance,
      liabilities,
      spendable,
      warnings,
    };
  }
  async run(ids: string[]) {
    const get = async (path: string) => {
      const res = await fetch(new URL(path, this.horizon), { signal: AbortSignal.timeout(10000) });
      if (!res.ok) throw new Error('Horizon HTTP ' + res.status);
      return res.json();
    };
    const ledgers = (await get('/ledgers?order=desc&limit=1')) as {
      _embedded: { records: { base_reserve_in_stroops: number }[] };
    };
    const base = count(ledgers._embedded.records[0]!.base_reserve_in_stroops);
    const rows = [];
    for (const id of new Set(ids)) {
      const account = (await get('/accounts/' + encodeURIComponent(id))) as AccountRecord;
      if (account.account_id !== id) throw new Error('Horizon account mismatch');
      rows.push(this.calculate(account, base));
    }
    return rows;
  }
}
