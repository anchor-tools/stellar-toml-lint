# Technical disclosure and bank-field checks

These opt-in audits inspect declared metadata and supplied evidence. They do
not certify legal authorization, reserve ownership, regulatory compliance, or
the correctness of a bank's complete ISO message. Ordinary SEP-1 lint behavior
is unchanged. No command signs or submits transactions.

## MiCA disclosure checklist

```sh
stellar-toml-lint audit-mica stellar.toml
stellar-toml-lint audit-mica stellar.toml --online --format markdown
```

`MicaComplianceValidator.validate(document)` returns JSON with metadata-derived
EMT/ART/OTHER/UNDETERMINED classes, checks passed/total, findings and completeness.
`toMarkdown(report)` renders the same evidence. A single declared official fiat
reference suggests EMT; a declared basket or commodity reference suggests ART.
A class inferred from metadata is not a legal determination. Missing metadata
stays undetermined, and OTHER tokens remain outside this EMT/ART checklist.

The following fields are **audit extensions**, not new SEP-1 or legally mandated
TOML keys. A currency's `[CURRENCIES.mica]` table may override the shared policy:

```toml
[DOCUMENTATION]
ORG_LEI = "5493001KJTIIGC8Y1R12" # synthetic evidence in examples; verify the actual issuer
ORG_LICENSING_AUTHORITY = "Example competent authority"

[COMPLIANCE.MICA]
classification = "EMT"
reference_assets = ["EUR"]
whitepaper_url = "https://issuer.example/whitepaper.pdf"
licensing_id = "EXAMPLE-LICENSE"
redemption_policy_url = "https://issuer.example/redemption"
redemption_at_par = true
reserve_composition_url = "https://issuer.example/reserves"
complaints_email = "complaints@issuer.example"
offers_interest = false
offers_yield = false

[[CURRENCIES]]
code = "EURT"
anchor_asset_type = "fiat"
anchor_asset = "EUR"
```

The illustrative LEI is a checksum example, not an assertion about the example
issuer. Syntax/checksum validity does not establish a current registration.

Rule references: [MiCA Article 3 definitions](https://www.esma.europa.eu/publications-and-data/interactive-single-rulebook/mica/article-3-definitions),
[Article 19 ART whitepapers](https://www.esma.europa.eu/publications-and-data/interactive-single-rulebook/mica/article-19-content-and-form-crypto-asset),
[Article 49 EMT redemption](https://www.esma.europa.eu/publications-and-data/interactive-single-rulebook/mica/article-49-issuance-and-redeemability-e),
[Article 50 EMT interest](https://www.esma.europa.eu/publications-and-data/interactive-single-rulebook/mica/article-50-prohibition-granting-interest),
and Article 51/Annex III issuer disclosures. Licensing identifiers and complaints
contacts are technical checklist evidence; this tool does not query an EU
licensing register. Declared holding-time interest/yield contradicts an EMT
claim; marketing text matches request review rather than deciding the law.

Offline results leave whitepaper reachability unconfirmed and exit 1. Online
mode uses a bounded HTTPS HEAD probe, rejects private/mixed DNS answers and
credentials, pins public DNS to the TLS connection, cancels response bodies,
and follows no redirects. A server that refuses HEAD is not reported as reachable.
Tests inject a trusted `probeUrl`; this is not automatic live evidence.

## LEI identity evidence

```sh
stellar-toml-lint verify-lei --lei 5493001KJTIIGC8Y1R12
stellar-toml-lint verify-lei --lei 5493001KJTIIGC8Y1R12 --online --toml stellar.toml
stellar-toml-lint verify-lei --lei 5493001KJTIIGC8Y1R12 --gleif recorded-gleif.json --toml stellar.toml
```

`LeiComplianceVerifier.verify(lei, evidence)` checks the exact uppercase
20-character syntax and ISO 7064 Mod 97-10 with `BigInt`. Offline arithmetic
makes zero network calls. Online mode queries only the fixed GLEIF API endpoint;
a supplied JSON:API record takes precedence and must identify the requested LEI.
Results distinguish valid arithmetic, verified registration and completeness.

GLEIF `entity.legalName.name`, `entity.jurisdiction`, `entity.legalAddress.country`
and `registration.status/nextRenewalDate` provide evidence. The declared
`ORG_NAME` is compared after Unicode/whitespace/case normalization. Optional
`ORG_JURISDICTION` must match exactly. A comma-separated final country component
of `ORG_PHYSICAL_ADDRESS` must match the GLEIF country code or English country
name; arbitrary address text is not geocoded. Registration must be ISSUED;
LAPSED means unrenewed registration, not an inactive entity. Renewal warnings
cover overdue dates and the next 30 days. Use `--at` for reproducible evidence.

Sources: [GLEIF API](https://api.gleif.org/docs),
[registration status interpretation](https://www.gleif.org/en/lei-data/lei-search/about-lei-search/how-to-use-lei-search).

## ISO 4217 currency and scale

```sh
stellar-toml-lint verify-iso4217 stellar.toml --quotes sep38-quotes.json
# Optional stricter lint rule (off unless explicitly configured):
# rules: { 'currencies/iso4217': 'warning' }
```

`Iso4217CurrencyValidator` uses the embedded SIX active and withdrawn tables,
retrieved 2026-12-18. Source URLs, publication dates and SHA-256 provenance are
recorded in `iso4217Data.ts` and the checked-in snapshot date is returned per
currency. `JPY`/`KRW` use zero decimals, `USD`/`EUR`/`NGN` two, `KWD`/`BHD` three;
four-decimal fund units and N.A. exponents remain distinct. Test/no-currency,
metals and fund codes are not ordinary fiat. Historic successor hints do not
imply a conversion rate or direct one-step redenomination.

Only `anchor_asset_type = "fiat"` entries are audited. SEP-38 fixture traversal
checks every supplied `iso4217:*` string and lists the exact identifiers checked;
it does not validate other SEP-38 fields. `validateAsset` also accepts one identifier.
`display_decimals` is a display choice, not proof of a token's on-chain decimals.
The explicit audit extension `iso4217_sub_cent_precision = true` permits extra
display decimals up to seven and emits a note retaining the official bank scale.
It never authorizes silent settlement rounding. Strict ISO display matching is
opt-in in the ordinary linter because SEP-1 permits more display precision.

Authoritative datasets: [active](https://www.six-group.com/dam/download/financial-information/data-center/iso-currrency/lists/list-one.xml),
[historic](https://www.six-group.com/dam/download/financial-information/data-center/iso-currrency/lists/list-three.xml).
Update these facts from SIX and retain the retrieval date/source hashes;
runtime validation is entirely offline and adds no dependency.

## ISO 20022 reconciliation profile

```sh
stellar-toml-lint verify-iso20022 --xml payment.xml --toml stellar.toml
stellar-toml-lint verify-iso20022 --xml statement.xml --rounding-policy half-even
```

`Iso20022MappingVerifier.verify(xml)` accepts `pacs.008.001.*` and `camt.053.001.*`
Document namespaces (two-digit versions). It validates namespace bindings before
removing prefixes. It is a strict field-mapping profile, not an XSD validator.
Inputs are bounded to 1 MiB/64 levels; DTD/entity declarations and CDATA are
rejected, and `fast-xml-parser` runs with entity processing disabled. Predefined
and valid numeric character references are decoded once without expanding entities.

For pacs.008, the profile requires GrpHdr/MsgId, each CdtTrfTxInf/PmtId/EndToEndId
and UUIDv4 UETR, IntrBkSttlmAmt/@Ccy, and debtor/creditor names. For camt.053 it
uses Stmt/Ntry/NtryDtls/TxDtls/Refs and RltdPties (including Pty wrappers), with
per-transaction Amt or AmtDtls/TxAmt/Amt. An entry amount is used only when that
entry has exactly one transaction; totals are never duplicated across payments.
Both formats preserve each transaction as a separate mapping. Other ISO optional
party identification choices without names are outside this profile.

A reference of at most 28 UTF-8 bytes maps unchanged to MEMO_TEXT. Longer
Max35Text identifiers map to MEMO_HASH with SHA-256 over the complete decoded
UTF-8 identifier (hex encoding of 32 bytes); no text is truncated. Invalid UUID
version/variant bits, missing fields and references beyond Max35Text fail.

Amounts remain exact strings. The profile checks seven-decimal classic Stellar
precision, signed-int64 stroop bounds, active ISO fiat currency, and nonzero
fractional digits beyond the bank minor unit. Those digits require an explicit
`floor` or `half-even` policy declaration; `reject` fails instead. **The verifier
never rounds, converts amounts, or constructs a payment.** A caller must execute
and independently verify its chosen settlement policy. Supplied TOML must name
exactly one fiat-backed matching currency; it never guesses between assets.
Custom Soroban token amount scales are outside the classic-payment profile.
