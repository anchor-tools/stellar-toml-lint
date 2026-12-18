# Anchor compliance disclosure audits

These opt-in audits check declared policies and supplied evidence. They do not certify legal
compliance, authenticate a bank attestation, or independently establish an anchor's actual storage
or screening practices. Ordinary SEP-1 linting is unchanged. All monetary values below are decimal
strings; never convert them through JavaScript `number`.

## KYC residency and retention

```toml
KYC_SERVER = "https://kyc.anchor.example/customer"

[DOCUMENTATION]
ORG_DPO_EMAIL = "privacy@anchor.example"
# Optional second disclosure, checked for consistency:
ORG_RETENTION_PERIOD = "P7Y"

[COMPLIANCE.DATA_GOVERNANCE]
storage_regions = ["EEA"]
retention_period = "P7Y"
aml_minimum_retention = "P5Y"
deletion_after_closure = "P7Y"
# Optional if all declared storage is within one jurisdiction:
transfer_mechanism = "NONE"
# Optional alternative to DOCUMENTATION.ORG_DPO_EMAIL:
# dpo_email = "privacy@anchor.example"
```

```bash
stellar-toml-lint audit-data-residency --domain anchor.example
stellar-toml-lint audit-data-residency --file stellar.toml --geoip countries.json \
  --at 2026-12-18T12:00:00Z --aml-minimum P5Y
```

Exactly one of `--domain` and `--file` is required. The domain form fetches
`https://<domain>/.well-known/stellar.toml` without redirects. Both forms resolve all distinct
KYC hostname addresses and compare their IP countries with the disclosure. The default country
lookup sends each public IP to `https://ipwho.is/<ip>`; use `--geoip` to supply a local JSON object
such as `{"1.1.1.1":"US","2606:4700:4700::1111":"US"}` instead. A local map avoids external
geolocation requests but still uses DNS for hostnames. Missing countries, DNS failure, timeouts,
and private/reserved addresses produce an incomplete audit and exit 1. Every address must be
accounted for; an in-region IPv4 address cannot hide an out-of-region IPv6 backend.

Supported region disclosures are ISO country codes, `EU`, `EEA`, `UK`, and common AWS region codes
listed in `src/compliance/dataResidencyAuditor.ts`. EEA includes Iceland, Liechtenstein and Norway;
UK is separate. Multiple jurisdictions require a declared `SCC`, `BCR`, `ADEQUACY`, or `CONSENT`
mechanism. Declaring a mechanism does not validate its legal applicability or erase a hosting
mismatch. IP country evidence can reflect a CDN, proxy or front end; the report explicitly limits
its scope to the KYC endpoint. It cannot prove where a database, backups or subprocessors store PII.

Retention and deletion are positive ISO 8601 durations. Components must occur in Y/M/D/T/H/M/S
order; weeks stand alone, and only the last component may be fractional. Calendar years/months
must be whole numbers. Comparison uses UTC calendar arithmetic at the audit timestamp, with
month-end clamping, so a year is not silently treated as 365 days. All windows start at account
closure. `deletion_after_closure` must not precede either `retention_period` or the AML minimum.
The default `P5Y` is an audit baseline, not a universal statutory determination. Configure the
applicable minimum using `--aml-minimum` or `amlMinimumRetention`; a disclosure cannot weaken it.

```ts
import { DataResidencyAuditor } from 'stellar-toml-lint';

const auditor = new DataResidencyAuditor({
  now: () => Date.parse('2026-12-18T12:00:00Z'),
  dnsResolver: async (hostname) => trustedDnsAnswers[hostname] ?? [],
  geoLookup: async (ip) => trustedCountryDatabase[ip] ?? null,
  amlMinimumRetention: 'P5Y',
});
const matrix = await auditor.audit(parsedToml);
```

The matrix contains the disclosed regions, retention/deletion periods, DPO contact, transfer
mechanism, per-IP country comparisons, completeness, and structured findings.

## Signed Maxwell Merkle-sum liability receipts

Input `liabilities.json` is a nonempty array for one asset:

```json
[
  {
    "accountHash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "assetCode": "USD",
    "balanceStroops": "10000000"
  },
  {
    "accountHash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "assetCode": "USD",
    "balanceStroops": "25000000"
  }
]
```

Each `accountHash` is an already anonymized, unique 32-byte lowercase hex identifier. The builder
generates a fresh random 32-byte salt for every leaf unless a canonical hex `salt` is supplied.
All balances, internal sums, sibling sums and reserve stroops are canonical unsigned decimal
uint128 strings (`0` through `340282366920938463463374607431768211455`). Negative, fractional,
exponential, leading-zero and overflowing values are rejected before encoding or addition.

Generate an Ed25519 auditor key using your existing key-management process; the CLI reads a PKCS#8
PEM private key file and never prints it. Publish the SPKI PEM public key through an independently
trusted channel. A proof's own public key is insufficient evidence of trust.

```bash
stellar-toml-lint pol build --liabilities liabilities.json \
  --signing-key auditor-private.pem --out receipts.json
```

Output is `{ "root": <signed commitment>, "receipts": [<one receipt per customer>] }`. Distribute
only the appropriate individual receipt, not the entire bundle, to each customer. `--out` creates
a new mode-0600 file and refuses to overwrite it. Without `--out`, the bundle is JSON on stdout.

```bash
stellar-toml-lint pol verify --receipt customer.json \
  --public-key independently-trusted-auditor.pem --reserves independent-totals.json
```

Example independent totals:

```json
[
  { "source": "bank", "assetCode": "USD", "totalStroops": "40000000" },
  { "source": "horizon", "assetCode": "USD", "amount": "3.5000000" }
]
```

Horizon decimal `amount` is converted to seven-decimal stroops with BigInt, without floating-point
rounding. Horizon evidence may alternatively use `totalStroops`; bank evidence uses `totalStroops`.
Supplying both fields is rejected. The liability root must not exceed **any** supplied total.
An issued supply comparison establishes consistency with that supply, not that assets are backed
by reserves. Authenticate the bank attestation or Horizon response, pin the correct asset issuer,
units and reporting period, and obtain the auditor key out of band. These inputs are assertions
from the verifier's caller, never trusted merely because they appear in a receipt.

The versioned wire encoding is:

- Leaf hash: `SHA256(0x00 || accountHash[32] || assetCodeLength[1] || assetCode[UTF-8] ||
balance[16-byte unsigned big-endian] || salt[32])`.
- Parent hash: `SHA256(0x01 || leftHash[32] || leftSum[16-byte unsigned big-endian] ||
rightHash[32] || rightSum[16-byte unsigned big-endian])`; its sum is `leftSum + rightSum`.
- Input order is preserved. An odd unpaired node is promoted unchanged, never duplicated.
- The signed message is UTF-8 JSON for the ordered array
  `["maxwell-merkle-sum-v1", assetCode, leafCount, rootHash, rootSum]`.
- Root signature is Ed25519, canonical base64; the public key is SPKI PEM.
- A receipt carries its salted leaf, leaf index, sibling hashes/sums/sides, and the signed root.
  Verification enforces the path shape implied by the signed leaf count, signature, root hash,
  root sum, matching asset, non-negative uint128 bounds, and sufficient independent totals.

Receipts reveal aggregate sibling subtree balances. For small subtrees this can reveal an
individual amount; salting conceals identifiers, not aggregate sums. The auditor must validate the
complete population before signing; one customer's path cannot demonstrate that every omitted
customer was included or that hidden subtree leaves were correctly audited.

The Node API exposes `MerkleSumLiabilityEngine.build(leaves, privateKey)` and
`verify(receipt, { trustedPublicKey, reserves })`, plus `horizonSupplyStroops`.

## Redemption cutoffs and settlement calendars

```json
{
  "rail": "FEDWIRE",
  "timezone": "America/New_York",
  "cutoff": "17:00",
  "business_day_offset": 1,
  "holidays": ["2026-01-01", "2027-01-01"]
}
```

```bash
stellar-toml-lint verify-redemption-sla --file schedule.json --at 2026-03-06T23:00:00Z
```

Rails are `FEDWIRE`, `TARGET2`, `FPS`, and `PIX`. Timezones must be recognized IANA `Area/Location`
identifiers; ambiguous abbreviations such as `EST`/`CST` are rejected. `Europe/Berlin` is valid;
`Europe/Frankfurt` is not an IANA identifier. Cutoffs are strict 24-hour `HH:MM`. The T+N offset is
an integer from 0 to 365. All holiday dates must be valid ISO `YYYY-MM-DD`, strictly increasing
and unique. A timestamp must include seconds and an explicit UTC offset or `Z`.

Before cutoff on an open day, that date is the intake date. At or after cutoff, or on a closed day,
the intake date rolls to the next open day. T+N adds N further business days. The ETA is the
disclosed local cutoff on that settlement date; it is a policy estimate, not a promise about an
intraday rail processing time. At DST folds the earlier occurrence is used; a cutoff in a spring
gap advances to the first valid local minute. A request after an earlier folded cutoff rolls on,
even if its wall clock time later moves back below cutoff. Only built-in `Intl` is used.

Fedwire and TARGET skip weekends and their standard holiday closures; explicit holiday dates add
anchor/regional closures. FPS/PIX are treated as continuous rails with all dates open except
explicit anchor closures. For Fedwire/TARGET, absent current/upcoming-year dates generate stale
calendar findings (CLI exit 1), while built-in standard rail closures still apply. Supply complete
institution-specific holiday calendars; the presence of one date per year is a freshness check,
not proof of completeness. The supported reference years are 1900–9997.

Standard calendar sources:
[Federal Reserve holiday schedules](https://www.frbservices.org/about/holiday-schedules/) and
[ECB TARGET closing days](https://www.ecb.europa.eu/ecb/contacts/working-hours/html/index.en.html).
Reserve Bank Sunday holidays roll to Monday; Saturday holidays do not close Friday. Juneteenth
is included from 2022. TARGET closes on New Year's Day, Good Friday, Easter Monday, May Day,
Christmas Day, and December 26. Changes to a rail's operating calendar require updating these
standard rules or adding explicit closure dates.

The Node API exposes `RedemptionSlaCalendarValidator.validate(schedule, at)` and
`settlementEta(schedule, at)`; a clock function may be passed to the constructor.

## Sanctions cadence and provider SLA attestations

```json
{
  "provider": {
    "name": "Screening Partner",
    "policy_url": "https://screening.example/policy",
    "sla": "P1D"
  },
  "regulated_fiat_corridor": true,
  "fail_open": false,
  "watchlists": [
    {
      "list": "OFAC_SDN",
      "refresh_interval": "PT1H",
      "last_refreshed_at": "2026-12-18T11:30:00Z",
      "snapshot_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
  ]
}
```

The example illustrates one watchlist; a complete default policy must include `OFAC_SDN`, `UN_SC`,
`EU_CFSP`, and `UK_OFSI` exactly once. Unknown lists, malformed hashes, ambiguous timestamps,
missing failure/corridor policies, or missing provider name/HTTPS policy URL/SLA produce findings.

```bash
stellar-toml-lint audit-sanctions-cadence --file policy.json \
  --at 2026-12-18T12:00:00Z --max-refresh-hours 24
```

The default maximum is 24 hours and is configurable. This is an audit policy baseline, not a
claim that one statutory limit applies in every jurisdiction. Durations such as `PT1H`, `PT12H`,
and `P1D` are accepted; calendar months/years cannot express a fixed refresh interval. Every
interval must fit both the maximum and provider SLA. A list becomes stale once its age exceeds
the smallest of these limits and its own refresh interval; future refresh timestamps are rejected.
`fail_open: true` is a critical finding for regulated fiat corridors.

Output includes the reference timestamp, provider, configured maximum, each list's normalized
interval, age, snapshot hash, and findings. This is a machine-readable summary of declarations,
not a signature or proof that a list was actually downloaded. Validate the snapshot contents and
provider independently. Node callers can inject `now`, `maximumRefreshSeconds`, and a scoped
`requiredWatchlists` policy into `SanctionsRefreshCadenceChecker`.
