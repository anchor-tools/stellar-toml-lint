function stroops(amount: string): bigint {
  if (!/^\d+(?:\.\d{1,7})?$/.test(amount)) throw new Error('Invalid Horizon amount');
  const [whole, fraction = ''] = amount.split('.');
  return BigInt(whole!) * 10000000n + BigInt(fraction.padEnd(7, '0'));
}

interface Currency {
  code: string;
  issuer: string;
  status?: string;
  regulated?: boolean;
}
interface Distribution {
  asset_code: string;
  asset_issuer: string;
  balances: {
    authorized: string;
    authorized_to_maintain_liabilities: string;
    unauthorized: string;
  };
  accounts: {
    authorized: number;
    authorized_to_maintain_liabilities: number;
    unauthorized: number;
  };
  claimable_balances_amount?: string;
  liquidity_pools_amount?: string;
  contracts_amount?: string;
  flags: { auth_required: boolean };
}

export class HorizonAssetAnomalyDetector {
  constructor(
    private readonly horizon = 'https://horizon.stellar.org',
    private readonly claimablePercent = 25,
  ) {
    if (!Number.isInteger(claimablePercent) || claimablePercent < 0 || claimablePercent > 100)
      throw new Error('Invalid claimable percentage');
  }
  analyze(currency: Currency, record?: Distribution) {
    const asset = currency.code + ':' + currency.issuer;
    const authorized = stroops(record?.balances.authorized ?? '0');
    const maintain = stroops(record?.balances.authorized_to_maintain_liabilities ?? '0');
    const unauthorized = stroops(record?.balances.unauthorized ?? '0');
    const claimable = stroops(record?.claimable_balances_amount ?? '0');
    const pools = stroops(record?.liquidity_pools_amount ?? '0');
    const contracts = stroops(record?.contracts_amount ?? '0');
    const supply = authorized + maintain + claimable + pools + contracts;
    const trustlines = record
      ? record.accounts.authorized +
        record.accounts.authorized_to_maintain_liabilities +
        record.accounts.unauthorized
      : 0;
    const warnings: string[] = [];
    if (!record) warnings.push('No Horizon record');
    if (unauthorized > 0n && !record?.flags.auth_required)
      warnings.push('Unauthorized balance without AUTH_REQUIRED');
    if (currency.status === 'live' && !trustlines && supply === 0n)
      warnings.push('Live asset without trustlines or supply');
    if (claimable * 100n > supply * BigInt(this.claimablePercent))
      warnings.push('High claimable balance share');
    if (
      record &&
      currency.regulated !== undefined &&
      currency.regulated !== record.flags.auth_required
    )
      warnings.push('Regulated metadata differs from AUTH_REQUIRED');
    return {
      asset,
      trustlines,
      authorized,
      maintain,
      claimable,
      pools,
      contracts,
      unauthorized,
      supply,
      warnings,
    };
  }
  async run(currencies: Currency[]) {
    const rows = [];
    for (const currency of currencies) {
      if (!currency.code || !currency.issuer) continue;
      const url = new URL('/assets', this.horizon);
      url.searchParams.set('asset_code', currency.code);
      url.searchParams.set('asset_issuer', currency.issuer);
      const res = await fetch(url, { signal: AbortSignal.timeout(10000) });
      if (!res.ok && res.status !== 404) throw new Error('Horizon HTTP ' + res.status);
      const records: Distribution[] =
        res.status === 404
          ? []
          : ((await res.json()) as { _embedded: { records: Distribution[] } })._embedded.records;
      rows.push(
        this.analyze(
          currency,
          records.find((r) => r.asset_code === currency.code && r.asset_issuer === currency.issuer),
        ),
      );
    }
    return rows;
  }
}
