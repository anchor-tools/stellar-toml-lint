/**
 * Interactive rule documentation for `--explain` and `--list-rules`.
 *
 * Every registered rule gets structured metadata (summary, default severity,
 * specification link, rationale, autofixable badge, and preset membership).
 * Rules whose trigger is deterministic and offline also carry a minimal invalid
 * TOML example and a corrected valid example; the test suite lints every pair
 * against the live rule engine so documentation can never drift from behavior.
 */
import { editDistance, typoThreshold } from '../levenshtein.js';
import { PRESETS } from '../presets.js';
import { specUrl } from '../spec.js';
import { makeColors } from '../reporters.js';
import { allRules } from '../rules/index.js';
import type { Rule, RuleCategory, Severity } from '../types.js';

/** Everything shown on an `--explain` card. */
export interface RuleDocumentation {
  id: string;
  summary: string;
  severity: Severity;
  /** Alias of {@link severity}, for consumers that spell the field out. */
  defaultSeverity: Severity;
  category: RuleCategory;
  specSection: string;
  specUrl: string;
  rationale: string;
  invalidExample?: string;
  validExample?: string;
  fixable: boolean;
  /** Alias of {@link fixable}, matching the "autofixable" card badge. */
  autofixable: boolean;
  presets: string[];
}

/** Rules whose diagnostics carry an automatic `fix` value in at least one branch. */
const FIXABLE_RULE_IDS = new Set([
  'network/passphrase',
  'general/trailing-slash-in-endpoint',
  'documentation/phone-e164',
  'documentation/social-handles',
  'principals/social-handles',
]);

const HEADER = `VERSION = "2.7.0"
NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"`;

const DOCUMENTATION = `[DOCUMENTATION]
ORG_NAME = "Example Anchor"
ORG_URL = "https://example.com"
ORG_DESCRIPTION = "An example Stellar anchor."
ORG_LOGO = "https://example.com/logo.png"
ORG_OFFICIAL_EMAIL = "ops@example.com"`;

const BASE = `${HEADER}\n\n${DOCUMENTATION}`;

const ACCOUNT = 'GCM5YCQPFIW4ICBPPSKACX56ZTGG6KZ7A53JGUWWAFRZW462YFIK4BZS';
const ISSUER = 'GAZ3V7WDE3TADF6UQWU3TAWQPVSW6ZV3NCCW6A7UN6HUDI5WXPMLQDFY';
const VALIDATOR_KEY = 'GC7T6T56DX23PT7Q6WGCTIJT5O6TP6SJ47RP73JCA3ISLVCCVMGHNSDI';
const CONTRACT = 'CACTZSQPCQSSZ5YG3PI3N7WO6JEERKEUHTPILKB4MBANF2K4D2UHKDDU';

function top(lines: string): string {
  return `${HEADER}\n${lines}\n\n${DOCUMENTATION}`;
}

function doc(extra: string): string {
  return `${HEADER}\n\n${DOCUMENTATION}\n${extra}`;
}

function tables(blocks: string): string {
  return `${BASE}\n\n${blocks}`;
}

function topTables(topLines: string, blocks: string): string {
  return `${HEADER}\n${topLines}\n\n${DOCUMENTATION}\n\n${blocks}`;
}

const VALID_CURRENCY = `[[CURRENCIES]]
code = "USDX"
issuer = "${ISSUER}"
display_decimals = 2
name = "Example US Dollar"
desc = "A USD-backed stablecoin issued by Example Anchor."
is_unlimited = true
is_asset_anchored = false
status = "live"`;

const VALID_PRINCIPAL = `[[PRINCIPALS]]
name = "Jane Doe"
email = "jane@example.com"
id_photo_hash = "be688838ca8686e5c90689bf2ab585cef1137c999b48c70b92f67a5c34dc1569"`;

const VALID_VALIDATOR = `[[VALIDATORS]]
ALIAS = "example-us"
HOST = "core-us.example.com:11625"
PUBLIC_KEY = "${VALIDATOR_KEY}"
HISTORY = "https://history.example.com/prd/core-live/core_live_001/"`;

function assetBlock(extra: string): string {
  return `[[CURRENCIES]]
code = "USDX"
issuer = "${ISSUER}"
display_decimals = 2
is_unlimited = true
status = "live"
${extra}`;
}

const OTHER_KEY = 'GBXHQL5SHDWJJ2WQXJZOVQBVVIFXLFQQFIKVWMU6XA7YZVMVMB5APS5D';

interface CuratedDoc {
  rationale: string;
  invalidExample?: string;
  validExample?: string;
  specSection?: string;
  specUrl?: string;
}

const CURATED: Record<string, CuratedDoc> = {
  'general/lowercase-public-key': {
    rationale:
      'Base32 is case-insensitive when decoding, but wallets and exchanges compare account IDs as strings. A lowercase g... key silently identifies a different spelling than the canonical uppercase form.',
    invalidExample: top(`SIGNING_KEY = "${ACCOUNT.toLowerCase()}"`),
    validExample: top(`SIGNING_KEY = "${ACCOUNT}"`),
    specSection: 'SEP-1 General Information',
  },
  'general/trailing-slash-in-endpoint': {
    rationale:
      'Clients append paths such as /info or /deposit to service endpoints. A trailing slash produces //info, which some servers reject and others redirect — often dropping the Authorization header SEP-10 depends on.',
    invalidExample: top(`WEB_AUTH_ENDPOINT = "https://api.example.com/auth/"`),
    validExample: top(
      `WEB_AUTH_ENDPOINT = "https://api.example.com/auth"\nSIGNING_KEY = "${ACCOUNT}"`,
    ),
    specSection: 'SEP-1 General Information',
  },
  'file/max-size': {
    rationale:
      'SEP-1 caps stellar.toml at 100 KiB so wallets can fetch and parse it cheaply. Large files usually mean per-asset metadata belongs in linked currency TOML documents.',
    invalidExample: `# ${'x'.repeat(102_401)}\n`,
    validExample: BASE,
    specSection: 'SEP-1 Specification',
  },
  'general/version': {
    rationale:
      'VERSION tells wallets which SEP-1 revision the file targets. Without a MAJOR.MINOR.PATCH string parsers cannot safely choose which fields to expect.',
    invalidExample: `VERSION = "two"\nNETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"\n\n${DOCUMENTATION}`,
    validExample: BASE,
    specSection: 'SEP-1 General Information',
  },
  'network/passphrase': {
    rationale:
      'NETWORK_PASSPHRASE is hashed into every signed transaction. A stray space around the semicolon changes the hash and makes signatures from this file invalid for the intended network.',
    invalidExample: BASE.replace(
      'Public Global Stellar Network ; September 2015',
      'Public Global Stellar Network;September 2015',
    ),
    validExample: BASE,
    specSection: 'SEP-1 General Information',
  },
  'general/https-endpoints': {
    rationale:
      'SEP-1 endpoints carry authentication tokens and customer data, so wallets refuse to talk to them over plaintext HTTP.',
    invalidExample: top('WEB_AUTH_ENDPOINT = "http://api.example.com/auth"'),
    validExample: top(
      `WEB_AUTH_ENDPOINT = "https://api.example.com/auth"\nSIGNING_KEY = "${ACCOUNT}"`,
    ),
    specSection: 'SEP-1 General Information',
  },
  'general/horizon-url': {
    rationale:
      'HORIZON_URL points clients at the Horizon API for your network. A malformed URL makes every follow-up lookup fail.',
    invalidExample: top('HORIZON_URL = "not-a-url"'),
    validExample: top('HORIZON_URL = "https://horizon.example.com"'),
    specSection: 'SEP-1 General Information',
  },
  'general/signing-keys': {
    rationale:
      'SIGNING_KEY and URI_REQUEST_SIGNING_KEY must be valid Stellar G... account IDs whose checksum verifies; clients use them to verify SEP-10 and URI request signatures.',
    invalidExample: top('SIGNING_KEY = "not-an-account"'),
    validExample: top(`SIGNING_KEY = "${ACCOUNT}"`),
    specSection: 'SEP-1 General Information',
  },
  'general/web-auth-contract-id': {
    rationale:
      'WEB_AUTH_CONTRACT_ID must be a valid C... contract ID so SEP-45 clients call the contract that actually implements authentication.',
    invalidExample: top('WEB_AUTH_CONTRACT_ID = "not-a-contract"'),
    validExample: top(
      `WEB_AUTH_CONTRACT_ID = "${CONTRACT}"\nWEB_AUTH_FOR_CONTRACTS_ENDPOINT = "https://api.example.com/auth45"`,
    ),
    specSection: 'SEP-1 General Information',
  },
  'general/accounts': {
    rationale:
      'ACCOUNTS lists the issuer accounts whose signatures count for your organization. Each entry must be a checksum-valid G... account ID and must not repeat.',
    invalidExample: top('ACCOUNTS = ["not-an-account"]'),
    validExample: top(`ACCOUNTS = ["${VALIDATOR_KEY}"]`),
    specSection: 'SEP-1 General Information',
  },
  'general/sep31-requires-kyc': {
    rationale:
      'SEP-31 cross-border payments require KYC data for the sender and receiver. Without KYC_SERVER a client has nowhere to collect the data SEP-31 mandates.',
    invalidExample: top('DIRECT_PAYMENT_SERVER = "https://api.example.com/sep31"'),
    validExample: top(
      `DIRECT_PAYMENT_SERVER = "https://api.example.com/sep31"\nKYC_SERVER = "https://api.example.com/kyc"\nWEB_AUTH_ENDPOINT = "https://api.example.com/auth"\nSIGNING_KEY = "${ACCOUNT}"`,
    ),
    specSection: 'SEP-31',
    specUrl: 'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0031.md',
  },
  'general/sep45-completeness': {
    rationale:
      'SEP-45 contract-based web authentication needs both the endpoint clients call and the contract ID they verify against; advertising only one leaves auth unusable.',
    invalidExample: top('WEB_AUTH_FOR_CONTRACTS_ENDPOINT = "https://api.example.com/auth45"'),
    validExample: top(
      `WEB_AUTH_FOR_CONTRACTS_ENDPOINT = "https://api.example.com/auth45"\nWEB_AUTH_CONTRACT_ID = "${CONTRACT}"`,
    ),
    specSection: 'SEP-45',
    specUrl: 'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0045.md',
  },
  'general/auth-requires-signing-key': {
    rationale:
      'SEP-10 challenges are signed by the anchor and verified using SIGNING_KEY. An advertised WEB_AUTH_ENDPOINT without a SIGNING_KEY cannot complete login.',
    invalidExample: top('WEB_AUTH_ENDPOINT = "https://api.example.com/auth"'),
    validExample: top(
      `WEB_AUTH_ENDPOINT = "https://api.example.com/auth"\nSIGNING_KEY = "${ACCOUNT}"`,
    ),
    specSection: 'SEP-10',
    specUrl: 'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0010.md',
  },
  'general/sep24-requires-auth': {
    rationale:
      'SEP-24 interactive deposit and withdrawal flows start with a SEP-10 JWT, so an anchor advertising TRANSFER_SERVER_SEP0024 must also advertise WEB_AUTH_ENDPOINT.',
    invalidExample: top('TRANSFER_SERVER_SEP0024 = "https://api.example.com/sep24"'),
    validExample: top(
      `TRANSFER_SERVER_SEP0024 = "https://api.example.com/sep24"\nWEB_AUTH_ENDPOINT = "https://api.example.com/auth"\nSIGNING_KEY = "${ACCOUNT}"\n\n[[CURRENCIES]]\n${VALID_CURRENCY.split('\n').slice(1).join('\n')}`,
    ),
    specSection: 'SEP-1 General Information',
  },
  'general/kyc-requires-auth': {
    rationale:
      'SEP-12 customer endpoints require a SEP-10 JWT on every request. KYC_SERVER without WEB_AUTH_ENDPOINT leaves clients unable to obtain one.',
    invalidExample: top('KYC_SERVER = "https://api.example.com/kyc"'),
    validExample: top(
      `KYC_SERVER = "https://api.example.com/kyc"\nWEB_AUTH_ENDPOINT = "https://api.example.com/auth"\nSIGNING_KEY = "${ACCOUNT}"`,
    ),
    specSection: 'SEP-1 General Information',
  },
  'general/sep38-requires-auth': {
    rationale:
      'SEP-38 firm and retail quote requests authenticate with SEP-10. ANCHOR_QUOTE_SERVER must therefore be accompanied by WEB_AUTH_ENDPOINT and a SIGNING_KEY.',
    invalidExample: top('ANCHOR_QUOTE_SERVER = "https://api.example.com/sep38"'),
    validExample: top(
      `ANCHOR_QUOTE_SERVER = "https://api.example.com/sep38"\nWEB_AUTH_ENDPOINT = "https://api.example.com/auth"\nSIGNING_KEY = "${ACCOUNT}"`,
    ),
    specSection: 'SEP-1 General Information',
  },
  'general/transfer-server-needs-currencies': {
    rationale:
      'A transfer server exists to move the assets listed in [[CURRENCIES]]. Without a currency list wallets cannot discover what can be deposited or withdrawn.',
    invalidExample: top('TRANSFER_SERVER = "https://api.example.com/sep6"'),
    validExample: topTables('TRANSFER_SERVER = "https://api.example.com/sep6"', VALID_CURRENCY),
    specSection: 'SEP-1 Currency Documentation',
  },
  'general/unknown-field': {
    rationale:
      'Only fields SEP-1 defines have agreed semantics. An unknown top-level key is usually a typo or an extension clients will ignore.',
    invalidExample: top('SUPPORT_SERVER = "https://api.example.com/support"'),
    validExample: BASE,
    specSection: 'SEP-1 General Information',
  },
  'general/empty-string-value': {
    rationale:
      'An empty [DOCUMENTATION] field looks present to naive tooling while telling wallets nothing. Omit the key or supply a real value.',
    invalidExample: BASE.replace(
      'ORG_DESCRIPTION = "An example Stellar anchor."',
      'ORG_DESCRIPTION = ""',
    ),
    validExample: BASE,
    specSection: 'SEP-1 Organization Documentation',
  },
  'general/invalid-github-handle': {
    rationale:
      'GitHub usernames may not start or end with a hyphen or contain consecutive hyphens. Validating ORG_GITHUB keeps profile links working.',
    invalidExample: doc('ORG_GITHUB = "-bad-"'),
    validExample: doc('ORG_GITHUB = "https://github.com/example"'),
    specSection: 'SEP-1 Organization Documentation',
  },
  'general/deprecated-field': {
    rationale:
      'Legacy fields such as AUTH_SERVER or top-level ORG_* keys were superseded by their current SEP-1 forms. New wallets may stop reading them.',
    invalidExample: top('AUTH_SERVER = "https://api.example.com/auth"'),
    validExample: BASE,
    specSection: 'SEP-1 General Information',
  },
  'documentation/present': {
    rationale:
      'Wallets and exchanges use [DOCUMENTATION] to vet the organization behind an asset. Without it a listing review has nothing to evaluate.',
    invalidExample: HEADER,
    validExample: BASE,
    specSection: 'SEP-1 Organization Documentation',
  },
  'documentation/recommended-fields': {
    rationale:
      'SEP-1 recommends ORG_NAME, ORG_URL, ORG_DESCRIPTION, ORG_LOGO, and ORG_OFFICIAL_EMAIL. Listings are ranked by how complete this table is.',
    invalidExample: `${HEADER}\n\n[DOCUMENTATION]\nORG_NAME = "Example Anchor"\nORG_URL = "https://example.com"`,
    validExample: BASE,
    specSection: 'SEP-1 Organization Documentation',
  },
  'documentation/urls': {
    rationale:
      'ORG_URL and attestation documents must be served over HTTPS; ORG_LOGO should be a PNG URL on a transparent background.',
    invalidExample: BASE.replace(
      'ORG_URL = "https://example.com"',
      'ORG_URL = "http://example.com"',
    ),
    validExample: BASE,
    specSection: 'SEP-1 Organization Documentation',
  },
  'documentation/attestation-domain': {
    rationale:
      'Attestation documents prove claims about the organization, so SEP-1 requires them to live on the ORG_URL domain where clients can trust their origin.',
    invalidExample: doc(
      'ORG_PHYSICAL_ADDRESS_ATTESTATION = "https://cdn.other-domain.example/address.pdf"',
    ),
    validExample: doc('ORG_PHYSICAL_ADDRESS_ATTESTATION = "https://example.com/address.pdf"'),
    specSection: 'SEP-1 Organization Documentation',
  },
  'documentation/emails': {
    rationale:
      'Official contact emails must be well formed and hosted on the ORG_URL domain. A malformed or off-domain address prevents counterparties from reaching a verified contact.',
    invalidExample: BASE.replace('ops@example.com', 'ops@gmail.com'),
    validExample: BASE,
    specSection: 'SEP-1 Organization Documentation',
  },
  'documentation/phone-e164': {
    rationale:
      'E.164 is the single international phone format wallets can dial and validate. Parentheses and spaces are not part of it.',
    invalidExample: doc('ORG_PHONE_NUMBER = "(415) 555-2671"'),
    validExample: doc('ORG_PHONE_NUMBER = "+14155552671"'),
    specSection: 'SEP-1 Organization Documentation',
  },
  'documentation/social-handles': {
    rationale:
      'ORG_TWITTER and ORG_KEYBASE are account handles, not URLs. Bare handles can be turned into profile links consistently by every client.',
    invalidExample: doc('ORG_TWITTER = "https://twitter.com/exampleanchor"'),
    validExample: doc('ORG_TWITTER = "exampleanchor"'),
    specSection: 'SEP-1 Organization Documentation',
  },
  'documentation/license-number-without-authority': {
    rationale:
      'A license number is unverifiable unless clients know which authority issued it; SEP-1 expects ORG_LICENSING_AUTHORITY beside ORG_LICENSE_NUMBER.',
    invalidExample: doc('ORG_LICENSE_NUMBER = "12345"'),
    validExample: doc('ORG_LICENSING_AUTHORITY = "FinCEN"\nORG_LICENSE_NUMBER = "12345"'),
    specSection: 'SEP-1 Organization Documentation',
  },
  'documentation/unknown-field': {
    rationale:
      'Unknown [DOCUMENTATION] keys are usually misspellings. SEP-1 clients only know the defined ORG_* fields.',
    invalidExample: doc('ORG_SUPPORT_SITE = "https://example.com/support"'),
    validExample: BASE,
    specSection: 'SEP-1 Organization Documentation',
  },
  'principals/entries-are-tables': {
    rationale:
      'SEP-1 represents each point of contact as a [[PRINCIPALS]] table. A scalar or array value cannot carry the contact fields clients read.',
    invalidExample: top('PRINCIPALS = ["not a table"]'),
    validExample: tables(VALID_PRINCIPAL),
    specSection: 'SEP-1 Point of Contact Documentation',
  },
  'principals/required-fields': {
    rationale:
      'Partners need a named, accountable contact. Each principal should carry a name and a valid business email.',
    invalidExample: tables('[[PRINCIPALS]]\nname = "Jane Doe"'),
    validExample: tables(VALID_PRINCIPAL),
    specSection: 'SEP-1 Point of Contact Documentation',
  },
  'principals/photo-hashes': {
    rationale:
      'Identity photos are verified against their SHA-256 hex digest. A non-hex or wrong-length hash cannot be checked by a counterparty.',
    invalidExample: tables(
      `[[PRINCIPALS]]\nname = "Jane Doe"\nemail = "jane@example.com"\nid_photo_hash = "zzzz"`,
    ),
    validExample: tables(VALID_PRINCIPAL),
    specSection: 'SEP-1 Point of Contact Documentation',
  },
  'principals/social-handles': {
    rationale:
      'Principal social fields hold bare account names; URLs and @-prefixed handles are normalized inconsistently by wallets.',
    invalidExample: tables(
      `[[PRINCIPALS]]\nname = "Jane Doe"\nemail = "jane@example.com"\ntwitter = "https://twitter.com/crypto_jane"`,
    ),
    validExample: tables(
      `[[PRINCIPALS]]\nname = "Jane Doe"\nemail = "jane@example.com"\ntwitter = "crypto_jane"`,
    ),
    specSection: 'SEP-1 Point of Contact Documentation',
  },
  'principals/unknown-field': {
    rationale:
      'Only SEP-1 principal fields have agreed meaning; unknown keys are ignored by clients and usually indicate a typo.',
    invalidExample: tables(
      `[[PRINCIPALS]]\nname = "Jane Doe"\nemail = "jane@example.com"\nlinkedin = "jane"`,
    ),
    validExample: tables(VALID_PRINCIPAL),
    specSection: 'SEP-1 Point of Contact Documentation',
  },
  'currencies/missing-anchor-asset-type': {
    rationale:
      'When is_asset_anchored is true, SEP-1 requires anchor_asset_type to name what backs the asset (fiat, crypto, commodity, etc.) so wallets can display and classify it.',
    invalidExample: tables(
      assetBlock(
        'is_asset_anchored = true\nanchor_asset = "USD"\nredemption_instructions = "Redeem through support."',
      ),
    ),
    validExample: topTables(
      'TRANSFER_SERVER = "https://api.example.com/sep6"',
      assetBlock(
        'is_asset_anchored = true\nanchor_asset_type = "fiat"\nanchor_asset = "USD"\nredemption_instructions = "Redeem through support."',
      ),
    ),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/missing-anchor-asset-code': {
    rationale:
      'An asset-backed token should say which asset backs it so holders know exactly what they can redeem for.',
    invalidExample: tables(
      assetBlock(
        'is_asset_anchored = true\nanchor_asset_type = "fiat"\nredemption_instructions = "Redeem through support."',
      ),
    ),
    validExample: topTables(
      'TRANSFER_SERVER = "https://api.example.com/sep6"',
      assetBlock(
        'is_asset_anchored = true\nanchor_asset_type = "fiat"\nanchor_asset = "USD"\nredemption_instructions = "Redeem through support."',
      ),
    ),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/asset-code-too-long': {
    rationale:
      'Stellar asset codes are at most 12 characters. Longer codes cannot be represented by classic assets or accepted by wallets.',
    invalidExample: tables(
      `[[CURRENCIES]]\ncode = "THIS_CODE_IS_TOO_LONG"\nissuer = "${ISSUER}"\nis_unlimited = true\nis_asset_anchored = false\nstatus = "live"`,
    ),
    validExample: tables(VALID_CURRENCY),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/invalid-asset-code-format': {
    rationale:
      'Classic Stellar asset codes contain only alphanumeric ASCII characters. Punctuation or spaces will not match the on-ledger asset.',
    invalidExample: tables(
      `[[CURRENCIES]]\ncode = "US-DX"\nissuer = "${ISSUER}"\nis_unlimited = true\nis_asset_anchored = false\nstatus = "live"`,
    ),
    validExample: tables(VALID_CURRENCY),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/entries-are-tables': {
    rationale:
      'Each currency must be a [[CURRENCIES]] table so its code, issuer, and display fields can be read.',
    invalidExample: top('CURRENCIES = ["USDX"]'),
    validExample: tables(VALID_CURRENCY),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/code': {
    rationale:
      'Every currency entry needs a code (or code_template) so wallets can match it to an issued asset.',
    invalidExample: tables(
      `[[CURRENCIES]]\nissuer = "${ISSUER}"\nis_unlimited = true\nis_asset_anchored = false\nstatus = "live"`,
    ),
    validExample: tables(VALID_CURRENCY),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/issuer-or-contract': {
    rationale:
      'A classic asset is identified by its issuer account, while a SEP-41 token is identified by its contract ID — never neither and never both.',
    invalidExample: tables(
      `[[CURRENCIES]]\ncode = "USDX"\nis_unlimited = true\nis_asset_anchored = false\nstatus = "live"`,
    ),
    validExample: tables(VALID_CURRENCY),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/issuance-exclusive': {
    rationale:
      'SEP-1 issuance models are mutually exclusive: fixed_number, max_number, or is_unlimited. Setting two gives wallets contradictory supply information.',
    invalidExample: tables(
      `[[CURRENCIES]]\ncode = "USDX"\nissuer = "${ISSUER}"\nfixed_number = 1000\nis_unlimited = true\nis_asset_anchored = false\nstatus = "live"`,
    ),
    validExample: tables(VALID_CURRENCY),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/enums': {
    rationale:
      'status and anchor_asset_type use fixed SEP-1 vocabularies. An unrecognized value makes clients guess how to display the asset.',
    invalidExample: tables(
      `[[CURRENCIES]]\ncode = "USDX"\nissuer = "${ISSUER}"\nis_unlimited = true\nis_asset_anchored = false\nstatus = "active"`,
    ),
    validExample: tables(VALID_CURRENCY),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/display-decimals': {
    rationale:
      'Stellar amounts have at most 7 decimal places, and XLM is fixed at 7. A display_decimals outside 0..7 misrenders balances.',
    invalidExample: tables(
      `[[CURRENCIES]]\ncode = "USDX"\nissuer = "${ISSUER}"\ndisplay_decimals = 9\nis_unlimited = true\nis_asset_anchored = false\nstatus = "live"`,
    ),
    validExample: tables(VALID_CURRENCY),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/name-length': {
    rationale:
      'SEP-1 caps display names at 20 characters so wallets can render them in compact asset lists. Put detail in desc.',
    invalidExample: tables(
      `[[CURRENCIES]]\ncode = "USDX"\nissuer = "${ISSUER}"\nname = "A name that is much longer than twenty characters"\nis_unlimited = true\nis_asset_anchored = false\nstatus = "live"`,
    ),
    validExample: tables(VALID_CURRENCY),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/urls': {
    rationale:
      'Currency image and attestation URLs must be absolute URLs, and SEP-8 approval_server must be HTTPS so approval requests are protected.',
    invalidExample: tables(assetBlock('image = "not-a-url"')),
    validExample: tables(assetBlock('image = "https://example.com/usdx.png"')),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/regulated-needs-approval-server': {
    rationale:
      'A regulated=true asset tells clients the issuer controls transfers through SEP-8. Without approval_server and approval_criteria those clients have nowhere to request approval.',
    invalidExample: tables(assetBlock('regulated = true')),
    validExample: tables(
      assetBlock(
        `regulated = true\napproval_server = "https://api.example.com/approval"\napproval_criteria = "Account must complete KYC."`,
      ),
    ),
    specSection: 'SEP-8',
    specUrl: 'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0008.md',
  },
  'currencies/anchored-asset-fields': {
    rationale:
      'An anchored asset should explain how holders redeem it, and should not claim a backing asset while setting is_asset_anchored=false.',
    invalidExample: tables(
      assetBlock('is_asset_anchored = true\nanchor_asset_type = "fiat"\nanchor_asset = "USD"'),
    ),
    validExample: topTables(
      'TRANSFER_SERVER = "https://api.example.com/sep6"',
      assetBlock(
        'is_asset_anchored = true\nanchor_asset_type = "fiat"\nanchor_asset = "USD"\nredemption_instructions = "Redeem through SEP-24 or support."',
      ),
    ),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/anchored-fiat-needs-transfer-server': {
    rationale:
      'A fiat-anchored asset is only useful if holders can deposit and redeem it; SEP-1 expects a transfer server to be advertised.',
    invalidExample: tables(
      assetBlock(
        'is_asset_anchored = true\nanchor_asset_type = "fiat"\nanchor_asset = "USD"\nredemption_instructions = "Redeem through support."',
      ),
    ),
    validExample: topTables(
      'TRANSFER_SERVER = "https://api.example.com/sep6"',
      assetBlock(
        'is_asset_anchored = true\nanchor_asset_type = "fiat"\nanchor_asset = "USD"\nredemption_instructions = "Redeem through support."',
      ),
    ),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/regulated-invalid-target': {
    rationale:
      'SEP-8 regulated assets are classic issued assets. The native XLM asset and Soroban contract tokens have no issuing account to grant or revoke authorization.',
    invalidExample: tables(
      `[[CURRENCIES]]\ncode = "native"\nregulated = true\nis_asset_anchored = false\nstatus = "live"`,
    ),
    validExample: tables(
      `[[CURRENCIES]]\ncode = "native"\nname = "Stellar Lumens"\ndesc = "The network native asset."\nis_asset_anchored = false\nstatus = "live"`,
    ),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/collateral-consistency': {
    rationale:
      'Reserve collateral claims are only verifiable when every collateral address has a matching message and signature at the same index.',
    invalidExample: tables(
      assetBlock('collateral_addresses = ["2C1mCx3ukix1KfegAY5zgQJV7sanAciZpv"]'),
    ),
    validExample: tables(
      assetBlock(
        `collateral_addresses = ["2C1mCx3ukix1KfegAY5zgQJV7sanAciZpv"]\ncollateral_address_messages = ["Reserve held in cold storage"]\ncollateral_address_signatures = ["304502206e21798a42fae0e854281abd38bacd1aeed3ee3738d9e1446618c4571d10"]`,
      ),
    ),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/toml-pointer': {
    rationale:
      'A currency entry may point at a separate TOML document with toml. Mixing the pointer with inline fields makes it ambiguous which document is authoritative.',
    invalidExample: tables(`[[CURRENCIES]]\ntoml = "https://example.com/usd.toml"\ncode = "USDX"`),
    validExample: tables(`[[CURRENCIES]]\ntoml = "https://example.com/usd.toml"`),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/duplicate-asset': {
    rationale:
      'The same code and issuer pair identifies one asset. Listing it twice creates conflicting display metadata for wallets.',
    invalidExample: tables(`${VALID_CURRENCY}\n\n${VALID_CURRENCY}`),
    validExample: tables(VALID_CURRENCY),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/unknown-field': {
    rationale:
      'Currency fields are defined in lower_snake_case by SEP-1. Unknown keys are usually typos that wallets will ignore.',
    invalidExample: tables(assetBlock('foo = "bar"')),
    validExample: tables(VALID_CURRENCY),
    specSection: 'SEP-1 Currency Documentation',
  },
  'currencies/display-decimals-exceeds-max': {
    rationale:
      'Classic Stellar assets only carry 7 decimal places, so display_decimals above 7 promises precision the network cannot deliver.',
    invalidExample: tables(
      `[[CURRENCIES]]\ncode = "USDX"\nissuer = "${ISSUER}"\ndisplay_decimals = 9\nis_unlimited = true\nis_asset_anchored = false\nstatus = "live"`,
    ),
    validExample: tables(VALID_CURRENCY),
    specSection: 'SEP-1 Currency Documentation',
  },
  'validators/entries-are-tables': {
    rationale:
      'Each validator is a [[VALIDATORS]] table carrying its alias, host, key, and history archive.',
    invalidExample: top('VALIDATORS = ["not a table"]'),
    validExample: tables(VALID_VALIDATOR),
    specSection: 'SEP-1 Validator Information',
  },
  'validators/alias': {
    rationale:
      'stellar-core configs reference validators by alias matching ^[a-z0-9-]{2,16}$, so uppercase letters or underscores break quorum configuration.',
    invalidExample: tables(
      `[[VALIDATORS]]\nALIAS = "Example_US_Node"\nPUBLIC_KEY = "${VALIDATOR_KEY}"\nHOST = "core-us.example.com:11625"`,
    ),
    validExample: tables(VALID_VALIDATOR),
    specSection: 'SEP-1 Validator Information',
  },
  'validators/alias-reserved-keyword': {
    rationale:
      'Reserved stellar-core keywords such as self, all, or quorum cannot safely name a validator in another operator’s quorum slice.',
    invalidExample: tables(
      `[[VALIDATORS]]\nALIAS = "self"\nPUBLIC_KEY = "${VALIDATOR_KEY}"\nHOST = "core-us.example.com:11625"`,
    ),
    validExample: tables(VALID_VALIDATOR),
    specSection: 'SEP-1 Validator Information',
  },
  'validators/public-key': {
    rationale:
      'PUBLIC_KEY identifies the validator node and must be a checksum-valid G... account ID unique across all entries.',
    invalidExample: tables(
      `[[VALIDATORS]]\nALIAS = "example-us"\nPUBLIC_KEY = "not-a-key"\nHOST = "core-us.example.com:11625"`,
    ),
    validExample: tables(VALID_VALIDATOR),
    specSection: 'SEP-1 Validator Information',
  },
  'validators/host': {
    rationale:
      'Peers dial HOST directly, so it must include both the hostname and the peer port, e.g. core-us.example.com:11625.',
    invalidExample: tables(
      `[[VALIDATORS]]\nALIAS = "example-us"\nPUBLIC_KEY = "${VALIDATOR_KEY}"\nHOST = "core-us.example.com"`,
    ),
    validExample: tables(VALID_VALIDATOR),
    specSection: 'SEP-1 Validator Information',
  },
  'validators/invalid-history-url': {
    rationale:
      'HISTORY names the validator’s history archive root. stellar-core needs an absolute URL and understands only the {0} template placeholder in the path.',
    invalidExample: tables(
      `[[VALIDATORS]]\nALIAS = "example-us"\nPUBLIC_KEY = "${VALIDATOR_KEY}"\nHOST = "core-us.example.com:11625"\nHISTORY = "not a uri"`,
    ),
    validExample: tables(VALID_VALIDATOR),
    specSection: 'SEP-1 Validator Information',
  },
  'validators/unknown-field': {
    rationale:
      'Only the fields SEP-1 defines for [[VALIDATORS]] are consumed by peers; unknown keys are usually typos.',
    invalidExample: tables(
      `[[VALIDATORS]]\nALIAS = "example-us"\nPUBLIC_KEY = "${VALIDATOR_KEY}"\nHOST = "core-us.example.com:11625"\nREGION = "us-east"`,
    ),
    validExample: tables(VALID_VALIDATOR),
    specSection: 'SEP-1 Validator Information',
  },
  'validators/duplicate-public-key': {
    rationale:
      'Two validator entries sharing a public key describe the same node twice and confuse quorum tooling.',
    invalidExample: tables(
      `[[VALIDATORS]]\nALIAS = "example-us"\nPUBLIC_KEY = "${VALIDATOR_KEY}"\nHOST = "core-us.example.com:11625"\n\n[[VALIDATORS]]\nALIAS = "example-eu"\nPUBLIC_KEY = "${VALIDATOR_KEY}"\nHOST = "core-eu.example.com:11625"`,
    ),
    validExample: tables(VALID_VALIDATOR),
    specSection: 'SEP-1 Validator Information',
  },
  'validators/duplicate-host': {
    rationale:
      'Two validators advertising the same host:port are indistinguishable to peers and may indicate a copy/paste mistake.',
    invalidExample: tables(
      `[[VALIDATORS]]\nALIAS = "example-us"\nPUBLIC_KEY = "${VALIDATOR_KEY}"\nHOST = "core.example.com:11625"\n\n[[VALIDATORS]]\nALIAS = "example-eu"\nPUBLIC_KEY = "${OTHER_KEY}"\nHOST = "core.example.com:11625"`,
    ),
    validExample: tables(VALID_VALIDATOR),
    specSection: 'SEP-1 Validator Information',
  },
  'validators/duplicate-alias': {
    rationale:
      'Aliases identify individual nodes in quorum configurations, so each validator must have a unique alias.',
    invalidExample: tables(
      `[[VALIDATORS]]\nALIAS = "example"\nPUBLIC_KEY = "${VALIDATOR_KEY}"\nHOST = "core-us.example.com:11625"\n\n[[VALIDATORS]]\nALIAS = "example"\nPUBLIC_KEY = "${OTHER_KEY}"\nHOST = "core-eu.example.com:11625"`,
    ),
    validExample: tables(VALID_VALIDATOR),
    specSection: 'SEP-1 Validator Information',
  },
};

const CATEGORY_SPEC: Record<RuleCategory, { section: string; url: string }> = {
  file: { section: 'SEP-1 Specification', url: specUrl('specification') },
  general: { section: 'SEP-1 General Information', url: specUrl('general-information') },
  documentation: {
    section: 'SEP-1 Organization Documentation',
    url: specUrl('organization-documentation'),
  },
  principals: {
    section: 'SEP-1 Point of Contact Documentation',
    url: specUrl('point-of-contact-documentation'),
  },
  currencies: { section: 'SEP-1 Currency Documentation', url: specUrl('currency-documentation') },
  validators: { section: 'SEP-1 Validator Information', url: specUrl('validator-information') },
  network: { section: 'SEP-1 Specification', url: specUrl('specification') },
  security: { section: 'SEP-1 Security Guidance', url: specUrl('specification') },
  policy: { section: 'Enterprise Policy', url: specUrl('specification') },
  sep12: {
    section: 'SEP-12',
    url: 'https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0012.md',
  },
  gitops: { section: 'Deployment Configuration', url: specUrl('specification') },
};

function lowerFirst(value: string): string {
  return value.length === 0 ? value : value.charAt(0).toLowerCase() + value.slice(1);
}

function presetMembership(ruleId: string): string[] {
  return Object.values(PRESETS)
    .filter((preset) => preset.rules[ruleId] !== 'off')
    .map((preset) => preset.name);
}

/** Builds the complete documentation catalog for `rules`. */
export function buildRuleCatalog(
  rules: readonly Rule[] = allRules,
): Record<string, RuleDocumentation> {
  const catalog: Record<string, RuleDocumentation> = {};
  for (const rule of rules) {
    const curated = CURATED[rule.id];
    const spec = CATEGORY_SPEC[rule.category];
    const fixable = FIXABLE_RULE_IDS.has(rule.id);
    const doc: RuleDocumentation = {
      id: rule.id,
      summary: rule.description,
      severity: rule.severity,
      defaultSeverity: rule.severity,
      category: rule.category,
      specSection: curated?.specSection ?? spec.section,
      specUrl: curated?.specUrl ?? spec.url,
      rationale:
        curated?.rationale ??
        `SEP-1 requires that ${lowerFirst(rule.description)}. Enforcing this keeps wallets and anchors reading your stellar.toml consistently.`,
      fixable,
      autofixable: fixable,
      presets: presetMembership(rule.id),
    };
    if (curated?.invalidExample !== undefined && curated.validExample !== undefined) {
      doc.invalidExample = curated.invalidExample;
      doc.validExample = curated.validExample;
    }
    catalog[rule.id] = doc;
  }
  return catalog;
}

/** Documentation keyed by rule id, assembled from the live rule registry. */
export const RULE_DOCS: Record<string, RuleDocumentation> = buildRuleCatalog();

/** Closest matching rule ids for a mistyped or unknown id. */
export function suggestRuleIds(
  query: string,
  ids: readonly string[] = Object.keys(RULE_DOCS),
  limit = 3,
): string[] {
  const normalized = query.trim().toLowerCase();
  if (normalized === '') return [];
  const threshold = Math.max(typoThreshold(normalized), 4);
  const ranked = [...ids]
    .map((id) => ({ id, distance: editDistance(normalized, id.toLowerCase()) }))
    .sort((a, b) => a.distance - b.distance || a.id.localeCompare(b.id));
  const close = ranked.filter((entry) => entry.distance <= threshold);
  const chosen = close.length > 0 ? close : ranked;
  return chosen.slice(0, limit).map((entry) => entry.id);
}

function ruleBorder(left: string, right: string): string {
  return `${left}${'─'.repeat(70)}${right}`;
}

function severityColor(color: boolean, severity: Severity, text: string): string {
  const c = makeColors(color);
  if (severity === 'error') return c.red(text);
  if (severity === 'warning') return c.yellow(text);
  return c.blue(text);
}

/** Renders one documentation entry as an ANSI-friendly terminal card. */
export function formatRuleCard(doc: RuleDocumentation, options: { color?: boolean } = {}): string {
  const color = options.color ?? false;
  const c = makeColors(color);
  const lines: string[] = [
    c.grey(ruleBorder('╭', '╮')),
    `${c.grey('│')} ${c.bold(c.underline(doc.id))}`,
    c.grey(ruleBorder('├', '┤')),
    `${c.grey('│')} ${c.bold('Summary')}       ${doc.summary}`,
    `${c.grey('│')} ${c.bold('Severity')}      ${severityColor(color, doc.severity, doc.severity)}`,
    `${c.grey('│')} ${c.bold('Category')}      ${doc.category}`,
    `${c.grey('│')} ${c.bold('Autofixable')}  ${doc.autofixable ? c.green('yes') : 'no'}`,
    `${c.grey('│')} ${c.bold('Presets')}       ${doc.presets.length > 0 ? doc.presets.join(', ') : 'none'}`,
    `${c.grey('│')} ${c.bold('Spec')}          ${doc.specSection}`,
    `${c.grey('│')}               ${c.underline(doc.specUrl)}`,
    c.grey(ruleBorder('├', '┤')),
    `${c.grey('│')} ${c.bold('Why it matters')}`,
    ...wrapText(doc.rationale, 68).map((line) => `${c.grey('│')}   ${line}`),
  ];

  if (doc.invalidExample !== undefined && doc.validExample !== undefined) {
    lines.push(c.grey(ruleBorder('├', '┤')));
    lines.push(`${c.grey('│')} ${c.red(c.bold('Invalid example'))}`);
    lines.push(...exampleLines(doc.invalidExample, color, false));
    lines.push(`${c.grey('│')} ${c.green(c.bold('Valid example'))}`);
    lines.push(...exampleLines(doc.validExample, color, true));
  } else {
    lines.push(c.grey(ruleBorder('├', '┤')));
    lines.push(
      `${c.grey('│')} ${c.grey('No offline TOML example: this rule requires network, domain, or transport context.')}`,
    );
  }

  lines.push(c.grey(ruleBorder('╰', '╯')));
  return `${lines.join('\n')}\n`;
}

function wrapText(text: string, width: number): string[] {
  const words = text.split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let current = '';
  for (const word of words) {
    if (current === '') {
      current = word;
    } else if (current.length + 1 + word.length <= width) {
      current += ` ${word}`;
    } else {
      lines.push(current);
      current = word;
    }
  }
  if (current !== '') lines.push(current);
  return lines.length > 0 ? lines : [''];
}

function exampleLines(example: string, color: boolean, valid: boolean): string[] {
  const c = makeColors(color);
  const shown = example.length > 600 ? `${example.slice(0, 597)}...` : example;
  const paint = valid ? c.green : c.red;
  return shown
    .replace(/\n$/, '')
    .split('\n')
    .map((line) => `${c.grey('│')}   ${paint(line)}`);
}

/** Machine-readable documentation for doc generators and tooling tests. */
export function formatRuleJson(doc: RuleDocumentation): string {
  return `${JSON.stringify(doc, null, 2)}\n`;
}

/** Markdown documentation for a single rule. */
export function formatRuleMarkdown(doc: RuleDocumentation): string {
  const lines: string[] = [
    `# \`${doc.id}\``,
    '',
    `**Severity:** ${doc.severity} · **Category:** ${doc.category} · **Autofixable:** ${doc.autofixable ? 'yes' : 'no'}`,
    '',
    doc.summary,
    '',
    '## Why it matters',
    '',
    doc.rationale,
    '',
    '## Specification',
    '',
    `[${doc.specSection}](${doc.specUrl})`,
    '',
    `**Presets:** ${doc.presets.length > 0 ? doc.presets.join(', ') : 'none'}`,
  ];
  if (doc.invalidExample !== undefined && doc.validExample !== undefined) {
    lines.push(
      '',
      '## Invalid example',
      '',
      '```toml',
      doc.invalidExample.replace(/\n$/, ''),
      '```',
      '',
      '## Valid example',
      '',
      '```toml',
      doc.validExample.replace(/\n$/, ''),
      '```',
    );
  }
  return `${lines.join('\n')}\n`;
}

export interface RuleListOptions {
  color?: boolean;
  category?: string;
  fixableOnly?: boolean;
}

/** Tabular list of rules for `--list-rules`, optionally filtered. */
export function formatRuleList(
  docs: readonly RuleDocumentation[],
  options: RuleListOptions = {},
): string {
  const c = makeColors(options.color ?? false);
  const filtered = docs
    .filter((doc) => options.category === undefined || doc.category === options.category)
    .filter((doc) => !options.fixableOnly || doc.fixable)
    .sort((a, b) => a.id.localeCompare(b.id));
  const countLine = `${filtered.length} ${filtered.length === 1 ? 'rule' : 'rules'}`;
  if (filtered.length === 0) return `${countLine}\n`;

  const idWidth = Math.max(...filtered.map((doc) => doc.id.length));
  const sevWidth = Math.max(7, ...filtered.map((doc) => doc.severity.length));
  const lines = [
    countLine,
    '',
    ...filtered.map(
      (doc) =>
        `  ${c.bold(doc.id.padEnd(idWidth))}  ${severityColor(options.color ?? false, doc.severity, doc.severity.padEnd(sevWidth))}  ${doc.summary}`,
    ),
  ];
  return `${lines.join('\n')}\n`;
}

export interface RuleExplainerRenderOptions {
  format?: 'text' | 'json' | 'markdown';
  color?: boolean;
  category?: string;
  fixableOnly?: boolean;
}

/** High-level facade used by the CLI and by embedders. */
export class RuleExplainer {
  readonly docs: Record<string, RuleDocumentation>;

  constructor(rules: readonly Rule[] = allRules) {
    this.docs = buildRuleCatalog(rules);
  }

  get(ruleId: string): RuleDocumentation | undefined {
    return this.docs[ruleId];
  }

  ids(): string[] {
    return Object.keys(this.docs).sort();
  }

  suggest(ruleId: string, limit = 3): string[] {
    return suggestRuleIds(ruleId, this.ids(), limit);
  }

  list(options: { category?: string; fixableOnly?: boolean; color?: boolean } = {}): string {
    return formatRuleList(Object.values(this.docs), options);
  }

  listDocs(options: { category?: string; fixableOnly?: boolean } = {}): RuleDocumentation[] {
    return Object.values(this.docs)
      .filter((doc) => options.category === undefined || doc.category === options.category)
      .filter((doc) => !options.fixableOnly || doc.fixable)
      .sort((a, b) => a.id.localeCompare(b.id));
  }

  explain(ruleId: string, options: RuleExplainerRenderOptions = {}): string {
    const doc = this.docs[ruleId];
    if (!doc) {
      const suggestions = this.suggest(ruleId);
      const hint = suggestions.length > 0 ? ` Did you mean: ${suggestions.join(', ')}?` : '';
      throw new Error(`Unknown rule id "${ruleId}".${hint}`);
    }
    const format = options.format ?? 'text';
    if (format === 'json') return formatRuleJson(doc);
    if (format === 'markdown') return formatRuleMarkdown(doc);
    return formatRuleCard(doc, { color: options.color ?? false });
  }
}
