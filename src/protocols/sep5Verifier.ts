/**
 * SEP-5 key derivation compliance verifier.
 *
 * SEP-5 defines how Stellar wallets turn a BIP-39 mnemonic into Stellar keys:
 * BIP-39 PBKDF2-HMAC-SHA512 seed expansion with NFKD normalization, SLIP-0010
 * Ed25519 hardened derivation (`HMAC-SHA512`), and the multi-account path
 * `m/44'/148'/i'` (coin type 148, hardened components only, because Ed25519
 * has no non-hardened derivation).
 *
 * This verifier implements the derivation in pure TypeScript on top of Node's
 * `crypto` so it runs offline, checks every official SEP-5 test vector, and
 * never returns or prints private seeds or secret keys from its public API.
 */
import { createHmac, pbkdf2Sync } from 'node:crypto';
import { Keypair } from '@stellar/stellar-base';

/** Stellar's SLIP-0044 coin type. */
export const STELLAR_COIN_TYPE = 148;
/** BIP-44 purpose used by SEP-5. */
export const BIP44_PURPOSE = 44;
/** SLIP-0010 seed used for Ed25519 master keys. */
const ED25519_CURVE = Buffer.from('ed25519 seed', 'utf8');
/** BIP-39 seed salt prefix. */
const MNEMONIC_SALT = 'mnemonic';
/** BIP-39 PBKDF2 rounds and output length. */
export const BIP39_ROUNDS = 2048;
export const BIP39_SEED_BYTES = 64;
/** Hardened child offset (bit 31). */
const HARDENED = 0x80000000;

/** The largest hardened index SLIP-0010 allows for Ed25519. */
export const MAX_HARDENED_INDEX = 0x7fffffff;

export interface Sep5TestVector {
  name: string;
  mnemonic: string;
  passphrase?: string;
  seed: string;
  /** `m/44'/148'` intermediate key, as defined in SEP-5. */
  accountPrefixKey: string;
  keys: { path: string; publicKey: string }[];
}

/**
 * The complete official SEP-5 test vector suite (tests 1-5 of sep-0005.md).
 * Only public keys are kept: the secret keys from the SEP are not needed to
 * verify a derivation, and keeping them out means they can never be printed.
 */
export const SEP5_TEST_VECTORS: readonly Sep5TestVector[] = [
  {
    name: 'SEP-5 test 1 (12 words)',
    mnemonic: 'illness spike retreat truth genius clock brain pass fit cave bargain toe',
    seed: 'e4a5a632e70943ae7f07659df1332160937fad82587216a4c64315a0fb39497ee4a01f76ddab4cba68147977f3a147b6ad584c41808e8238a07f6cc4b582f186',
    accountPrefixKey: 'e0eec84fe165cd427cb7bc9b6cfdef0555aa1cb6f9043ff1fe986c3c8ddd22e3',
    keys: [
      {
        path: "m/44'/148'/0'",
        publicKey: 'GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6',
      },
      {
        path: "m/44'/148'/1'",
        publicKey: 'GBAW5XGWORWVFE2XTJYDTLDHXTY2Q2MO73HYCGB3XMFMQ562Q2W2GJQX',
      },
      {
        path: "m/44'/148'/2'",
        publicKey: 'GAY5PRAHJ2HIYBYCLZXTHID6SPVELOOYH2LBPH3LD4RUMXUW3DOYTLXW',
      },
      {
        path: "m/44'/148'/3'",
        publicKey: 'GAOD5NRAEORFE34G5D4EOSKIJB6V4Z2FGPBCJNQI6MNICVITE6CSYIAE',
      },
      {
        path: "m/44'/148'/4'",
        publicKey: 'GBCUXLFLSL2JE3NWLHAWXQZN6SQC6577YMAU3M3BEMWKYPFWXBSRCWV4',
      },
      {
        path: "m/44'/148'/5'",
        publicKey: 'GBRQY5JFN5UBG5PGOSUOL4M6D7VRMAYU6WW2ZWXBMCKB7GPT3YCBU2XZ',
      },
      {
        path: "m/44'/148'/6'",
        publicKey: 'GBY27SJVFEWR3DUACNBSMJB6T4ZPR4C7ZXSTHT6GMZUDL23LAM5S2PQX',
      },
      {
        path: "m/44'/148'/7'",
        publicKey: 'GAY7T23Z34DWLSTEAUKVBPHHBUE4E3EMZBAQSLV6ZHS764U3TKUSNJOF',
      },
      {
        path: "m/44'/148'/8'",
        publicKey: 'GDJTCF62UUYSAFAVIXHPRBR4AUZV6NYJR75INVDXLLRZLZQ62S44443R',
      },
      {
        path: "m/44'/148'/9'",
        publicKey: 'GBTVYYDIYWGUQUTKX6ZMLGSZGMTESJYJKJWAATGZGITA25ZB6T5REF44',
      },
    ],
  },
  {
    name: 'SEP-5 test 2 (15 words)',
    mnemonic:
      'resource asthma orphan phone ice canvas fire useful arch jewel impose vague theory cushion top',
    seed: '7b36d4e725b48695c3ffd2b4b317d5552cb157c1a26c46d36a05317f0d3053eb8b3b6496ba39ebd9312d10e3f9937b47a6790541e7c577da027a564862e92811',
    accountPrefixKey: '2e5d4e6b54a4b96c5e887c9ec92f619a3c134d8b1059dcef15c1a9b228ae3751',
    keys: [
      {
        path: "m/44'/148'/0'",
        publicKey: 'GAVXVW5MCK7Q66RIBWZZKZEDQTRXWCZUP4DIIFXCCENGW2P6W4OA34RH',
      },
      {
        path: "m/44'/148'/1'",
        publicKey: 'GDFCYVCICATX5YPJUDS22KM2GW5QU2KKSPPPT2IC5AQIU6TP3BZSLR5K',
      },
      {
        path: "m/44'/148'/2'",
        publicKey: 'GAUA3XK3SGEQFNCBM423WIM5WCZ4CR4ZDPDFCYSFLCTODGGGJMPOHAAE',
      },
      {
        path: "m/44'/148'/3'",
        publicKey: 'GAH3S77QXTAPZ77REY6LGFIJ2XWVXFOKXHCFLA6HQTL3POLVZJDHHUDM',
      },
      {
        path: "m/44'/148'/4'",
        publicKey: 'GCSCZVGV2Y3EQ2RATJ7TE6PVWTW5OH5SMG754AF6W6YM3KJF7RMNPB4Y',
      },
      {
        path: "m/44'/148'/5'",
        publicKey: 'GDKWYAJE3W6PWCXDZNMFNFQSPTF6BUDANE6OVRYMJKBYNGL62VKKCNCC',
      },
      {
        path: "m/44'/148'/6'",
        publicKey: 'GCDTVB4XDLNX22HI5GUWHBXJFBCPB6JNU6ZON7E57FA3LFURS74CWDJH',
      },
      {
        path: "m/44'/148'/7'",
        publicKey: 'GBTDPL5S4IOUQHDLCZ7I2UXJ2TEHO6DYIQ3F2P5OOP3IS7JSJI4UMHQJ',
      },
      {
        path: "m/44'/148'/8'",
        publicKey: 'GD3KWA24OIM7V3MZKDAVSLN3NBHGKVURNJ72ZCTAJSDTF7RIGFXPW5FQ',
      },
      {
        path: "m/44'/148'/9'",
        publicKey: 'GB3C6RRQB3V7EPDXEDJCMTS45LVDLSZQ46PTIGKZUY37DXXEOAKJIWSV',
      },
    ],
  },
  {
    name: 'SEP-5 test 3 (24 words)',
    mnemonic:
      'bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better',
    seed: '937ae91f6ab6f12461d9936dfc1375ea5312d097f3f1eb6fed6a82fbe38c85824da8704389831482db0433e5f6c6c9700ff1946aa75ad8cc2654d6e40f567866',
    accountPrefixKey: 'df474e0dc2711089b89af6b089aceeb77e73120e9f895bd330a36fa952835ea8',
    keys: [
      {
        path: "m/44'/148'/0'",
        publicKey: 'GC3MMSXBWHL6CPOAVERSJITX7BH76YU252WGLUOM5CJX3E7UCYZBTPJQ',
      },
      {
        path: "m/44'/148'/1'",
        publicKey: 'GB3MTYFXPBZBUINVG72XR7AQ6P2I32CYSXWNRKJ2PV5H5C7EAM5YYISO',
      },
      {
        path: "m/44'/148'/2'",
        publicKey: 'GDYF7GIHS2TRGJ5WW4MZ4ELIUIBINRNYPPAWVQBPLAZXC2JRDI4DGAKU',
      },
      {
        path: "m/44'/148'/3'",
        publicKey: 'GAFLH7DGM3VXFVUID7JUKSGOYG52ZRAQPZHQASVCEQERYC5I4PPJUWBD',
      },
      {
        path: "m/44'/148'/4'",
        publicKey: 'GAXG3LWEXWCAWUABRO6SMAEUKJXLB5BBX6J2KMHFRIWKAMDJKCFGS3NN',
      },
      {
        path: "m/44'/148'/5'",
        publicKey: 'GA6RUD4DZ2NEMAQY4VZJ4C6K6VSEYEJITNSLUQKLCFHJ2JOGC5UCGCFQ',
      },
      {
        path: "m/44'/148'/6'",
        publicKey: 'GCUDW6ZF5SCGCMS3QUTELZ6LSAH6IVVXNRPRLAUNJ2XYLCA7KH7ZCVQS',
      },
      {
        path: "m/44'/148'/7'",
        publicKey: 'GBJ646Q524WGBN5X5NOAPIF5VQCR2WZCN6QZIDOSY6VA2PMHJ2X636G4',
      },
      {
        path: "m/44'/148'/8'",
        publicKey: 'GDHX4LU6YBSXGYTR7SX2P4ZYZSN24VXNJBVAFOB2GEBKNN3I54IYSRM4',
      },
      {
        path: "m/44'/148'/9'",
        publicKey: 'GDXOY6HXPIDT2QD352CH7VWX257PHVFR72COWQ74QE3TEV4PK2KCKZX7',
      },
    ],
  },
  {
    name: 'SEP-5 test 4 (24 words + passphrase)',
    mnemonic:
      'cable spray genius state float twenty onion head street palace net private method loan turn phrase state blanket interest dry amazing dress blast tube',
    passphrase: 'p4ssphr4se',
    seed: 'd425d39998fb42ce4cf31425f0eaec2f0a68f47655ea030d6d26e70200d8ff8bd4326b4bdf562ea8640a1501ae93ccd0fd7992116da5dfa24900e570a742a489',
    accountPrefixKey: 'c83c61dc97d37832f0f20e258c3ba4040a258800fd14abaff124a4dee114b17e',
    keys: [
      {
        path: "m/44'/148'/0'",
        publicKey: 'GDAHPZ2NSYIIHZXM56Y36SBVTV5QKFIZGYMMBHOU53ETUSWTP62B63EQ',
      },
      {
        path: "m/44'/148'/1'",
        publicKey: 'GDY47CJARRHHL66JH3RJURDYXAMIQ5DMXZLP3TDAUJ6IN2GUOFX4OJOC',
      },
      {
        path: "m/44'/148'/2'",
        publicKey: 'GCLAQF5H5LGJ2A6ACOMNEHSWYDJ3VKVBUBHDWFGRBEPAVZ56L4D7JJID',
      },
      {
        path: "m/44'/148'/3'",
        publicKey: 'GBC36J4KG7ZSIQ5UOSJFQNUP4IBRN6LVUFAHQWT2ODEQ7Y3ASWC5ZN3B',
      },
      {
        path: "m/44'/148'/4'",
        publicKey: 'GA6NHA4KPH5LFYD6LZH35SIX3DU5CWU3GX6GCKPJPPTQCCQPP627E3CB',
      },
      {
        path: "m/44'/148'/5'",
        publicKey: 'GBOWMXTLABFNEWO34UJNSJJNVEF6ESLCNNS36S5SX46UZT2MNYJOLA5L',
      },
      {
        path: "m/44'/148'/6'",
        publicKey: 'GBL3F5JUZN3SQKZ7SL4XSXEJI2SNSVGO6WZWNJLG666WOJHNDDLEXTSZ',
      },
      {
        path: "m/44'/148'/7'",
        publicKey: 'GA5XPPWXL22HFFL5K5CE37CEPUHXYGSP3NNWGM6IK6K4C3EFHZFKSAND',
      },
      {
        path: "m/44'/148'/8'",
        publicKey: 'GDS5I7L7LWFUVSYVAOHXJET2565MGGHJ4VHGVJXIKVKNO5D4JWXIZ3XU',
      },
      {
        path: "m/44'/148'/9'",
        publicKey: 'GBOSMFQYKWFDHJWCMCZSMGUMWCZOM4KFMXXS64INDHVCJ2A2JAABCYRR',
      },
    ],
  },
  {
    name: 'SEP-5 test 5 (12 words, zero entropy)',
    mnemonic:
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
    seed: '5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4',
    accountPrefixKey: '03df7921b4f789040e361d07d5e4eddad277c376350d7b5d585400a0ef18f2f5',
    keys: [
      {
        path: "m/44'/148'/0'",
        publicKey: 'GB3JDWCQJCWMJ3IILWIGDTQJJC5567PGVEVXSCVPEQOTDN64VJBDQBYX',
      },
      {
        path: "m/44'/148'/1'",
        publicKey: 'GDVSYYTUAJ3ACHTPQNSTQBDQ4LDHQCMNY4FCEQH5TJUMSSLWQSTG42MV',
      },
      {
        path: "m/44'/148'/2'",
        publicKey: 'GBFPWBTN4AXHPWPTQVQBP4KRZ2YVYYOGRMV2PEYL2OBPPJDP7LECEVHR',
      },
      {
        path: "m/44'/148'/3'",
        publicKey: 'GCCCOWAKYVFY5M6SYHOW33TSNC7Z5IBRUEU2XQVVT34CIZU7CXZ4OQ4O',
      },
      {
        path: "m/44'/148'/4'",
        publicKey: 'GCQ3J35MKPKJX7JDXRHC5YTXTULFMCBMZ5IC63EDR66QA3LO7264ZL7Q',
      },
      {
        path: "m/44'/148'/5'",
        publicKey: 'GDTA7622ZA5PW7F7JL7NOEFGW62M7GW2GY764EQC2TUJ42YJQE2A3QUL',
      },
      {
        path: "m/44'/148'/6'",
        publicKey: 'GD7A7EACTPTBCYCURD43IEZXGIBCEXNBHN3OFWV2FOX67XKUIGRCTBNU',
      },
      {
        path: "m/44'/148'/7'",
        publicKey: 'GAF4AGPVLQXFKEWQV3DZU5YEFU6YP7XJHAEEQH4G3R664MSF77FLLRK3',
      },
      {
        path: "m/44'/148'/8'",
        publicKey: 'GABTYCZJMCP55SS6I46SR76IHETZDLG4L37MLZRZKQDGBLS5RMP65TSX',
      },
      {
        path: "m/44'/148'/9'",
        publicKey: 'GAKFARYSPI33KUJE7HYLT47DCX2PFWJ77W3LZMRBPSGPGYPMSDBE7W7X',
      },
    ],
  },
];

/** NFKD-normalizes text, collapses mnemonic whitespace, and trims it. */
export function normalizeMnemonic(mnemonic: string): string {
  return mnemonic.normalize('NFKD').trim().replace(/\s+/g, ' ');
}

/** NFKD-normalizes a BIP-39 passphrase (empty by default). */
export function normalizePassphrase(passphrase = ''): string {
  return passphrase.normalize('NFKD');
}

/** Expands a BIP-39 mnemonic and passphrase to its 64-byte seed. */
export function mnemonicToSeed(mnemonic: string, passphrase = ''): Buffer {
  const words = normalizeMnemonic(mnemonic).split(' ');
  if (![12, 15, 18, 21, 24].includes(words.length)) {
    throw new RangeError(`A BIP-39 mnemonic has 12, 15, 18, 21 or 24 words; got ${words.length}`);
  }
  if (words.some((word) => word.length === 0)) {
    throw new RangeError('Mnemonic contains an empty word');
  }
  const normalized = words.join(' ');
  const salt = `${MNEMONIC_SALT}${normalizePassphrase(passphrase)}`;
  return pbkdf2Sync(
    Buffer.from(normalized, 'utf8'),
    Buffer.from(salt.normalize('NFKD'), 'utf8'),
    BIP39_ROUNDS,
    BIP39_SEED_BYTES,
    'sha512',
  );
}

export interface Sep5Node {
  key: Buffer;
  chainCode: Buffer;
}

/** SLIP-0010 Ed25519 master key and chain code from a BIP-39 seed. */
export function deriveMasterKey(seed: Buffer): Sep5Node {
  const digest = createHmac('sha512', ED25519_CURVE).update(seed).digest();
  return { key: digest.subarray(0, 32), chainCode: digest.subarray(32, 64) };
}

/** SLIP-0010 hardened child key. Ed25519 supports hardened derivation only. */
export function deriveHardenedChild(parent: Sep5Node, index: number): Sep5Node {
  if (!Number.isInteger(index) || index < 0 || index > MAX_HARDENED_INDEX) {
    throw new RangeError(
      `Hardened child index must be an integer between 0 and ${MAX_HARDENED_INDEX}; got ${index}`,
    );
  }
  const data = Buffer.alloc(37);
  data[0] = 0x00;
  parent.key.copy(data, 1);
  data.writeUInt32BE((index | HARDENED) >>> 0, 33);
  const digest = createHmac('sha512', parent.chainCode).update(data).digest();
  return { key: digest.subarray(0, 32), chainCode: digest.subarray(32, 64) };
}

/** Parses a SEP-5 path and enforces `m/44'/148'/i'` with hardened components only. */
export function parseSep5Path(path: string): number[] {
  if (typeof path !== 'string' || !path.startsWith('m/')) {
    throw new TypeError(`Derivation path must start with "m/"; got "${String(path)}"`);
  }
  const parts = path.slice(2).split('/');
  if (parts.length !== 3) {
    throw new RangeError(`SEP-5 path must be m/44'/148'/i' (three components); got "${path}"`);
  }
  const indices: number[] = [];
  parts.forEach((part) => {
    const match = /^(\d+)(['hH]?)$/.exec(part);
    if (!match) {
      throw new TypeError(`Invalid derivation path component "${part}" in "${path}"`);
    }
    if (match[2] === '') {
      throw new RangeError(
        `Derivation path component "${part}" must be hardened (add '). Ed25519 supports hardened derivation only`,
      );
    }
    if (match[2] === 'h' || match[2] === 'H') {
      throw new TypeError(
        `Use "'" for hardened components (SLIP-0010 notation); got "${part}" in "${path}"`,
      );
    }
    const index = Number(match[1]);
    if (!Number.isSafeInteger(index) || index > MAX_HARDENED_INDEX) {
      throw new RangeError(
        `Derivation path index ${match[1]} is above the hardened maximum ${MAX_HARDENED_INDEX}`,
      );
    }
    indices.push(index);
  });
  if (indices[0] !== BIP44_PURPOSE) {
    throw new RangeError(`SEP-5 path must start with purpose 44'; got ${indices[0]}'`);
  }
  if (indices[1] !== STELLAR_COIN_TYPE) {
    throw new RangeError(`SEP-5 path must use Stellar coin type 148'; got ${indices[1]}'`);
  }
  return indices;
}

/** Derives the raw 32-byte Ed25519 key for a path. Kept internal on purpose. */
function deriveRawKey(mnemonic: string, path: string, passphrase = ''): Buffer {
  const indices = parseSep5Path(path);
  let node = deriveMasterKey(mnemonicToSeed(mnemonic, passphrase));
  for (const index of indices) node = deriveHardenedChild(node, index);
  return node.key;
}

/** Derives the Stellar `G...` public key for a SEP-5 path. */
export function deriveSep5PublicKey(mnemonic: string, path: string, passphrase = ''): string {
  const raw = deriveRawKey(mnemonic, path, passphrase);
  try {
    return Keypair.fromRawEd25519Seed(raw).publicKey();
  } finally {
    raw.fill(0);
  }
}

/**
 * Derives the `m/44'/148'` intermediate key hex value, which SEP-5 publishes
 * to let implementations check their SLIP-0010 step before the account index.
 */
export function deriveSep5PrefixKey(mnemonic: string, passphrase = ''): string {
  let node = deriveMasterKey(mnemonicToSeed(mnemonic, passphrase));
  node = deriveHardenedChild(node, BIP44_PURPOSE);
  node = deriveHardenedChild(node, STELLAR_COIN_TYPE);
  return node.key.toString('hex');
}

export interface VectorCheck {
  name: string;
  passed: boolean;
  failures: string[];
}

export interface Sep5SelfTestReport {
  passed: boolean;
  vectors: VectorCheck[];
  totalKeys: number;
  failedKeys: number;
}

export interface Sep5VerificationResult {
  path: string;
  publicKey: string;
  valid: boolean;
  message: string;
}

export class Sep5DerivationVerifier {
  /** Derives one public key, rejecting paths that break SEP-5. */
  derive(mnemonic: string, path: string, passphrase = ''): Sep5VerificationResult {
    const indices = parseSep5Path(path);
    const publicKey = deriveSep5PublicKey(mnemonic, path, passphrase);
    return {
      path,
      publicKey,
      valid: true,
      message: `Derived G... key at hardened path m/44'/148'/${indices[2]}'`,
    };
  }

  /** Runs every official SEP-5 test vector and reports each mismatch. */
  selfTest(): Sep5SelfTestReport {
    const vectors: VectorCheck[] = [];
    let totalKeys = 0;
    let failedKeys = 0;

    for (const vector of SEP5_TEST_VECTORS) {
      const failures: string[] = [];
      const passphrase = vector.passphrase ?? '';
      const seedHex = mnemonicToSeed(vector.mnemonic, passphrase).toString('hex');
      if (seedHex !== vector.seed) {
        failures.push(`BIP-39 seed mismatch: got ${seedHex}`);
      }
      const prefix = deriveSep5PrefixKey(vector.mnemonic, passphrase);
      if (prefix !== vector.accountPrefixKey) {
        failures.push(`m/44'/148' key mismatch: got ${prefix}`);
      }
      for (const entry of vector.keys) {
        totalKeys++;
        const actual = Keypair.fromRawEd25519Seed(
          deriveRawKey(vector.mnemonic, entry.path, passphrase),
        ).publicKey();
        if (actual !== entry.publicKey) {
          failedKeys++;
          failures.push(`${entry.path}: expected ${entry.publicKey}, got ${actual}`);
        }
      }
      vectors.push({ name: vector.name, passed: failures.length === 0, failures });
    }

    return {
      passed: vectors.every((vector) => vector.passed),
      vectors,
      totalKeys,
      failedKeys,
    };
  }
}

export function verifySep5(
  mnemonic: string,
  path: string,
  passphrase = '',
): Sep5VerificationResult {
  return new Sep5DerivationVerifier().derive(mnemonic, path, passphrase);
}

export function renderSep5Report(report: Sep5SelfTestReport): string {
  const lines = ['SEP-5 derivation self-test:'];
  for (const vector of report.vectors) {
    lines.push(`  [${vector.passed ? 'pass' : 'fail'}] ${vector.name}`);
    for (const failure of vector.failures) lines.push(`         ${failure}`);
  }
  lines.push(
    report.passed
      ? `Result: all ${report.vectors.length} vectors and ${report.totalKeys} public keys match SEP-5.`
      : `Result: FAILED (${report.failedKeys} key mismatch(es)).`,
  );
  return `${lines.join('\n')}\n`;
}
