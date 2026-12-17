import { describe, expect, it } from 'vitest';
import { Address, Asset, xdr } from '@stellar/stellar-base';
import {
  CONTRACT_ADDRESS_CONSTRUCTOR_ARGS_RULE,
  CONTRACT_ADDRESS_MISMATCH_RULE,
  CONTRACT_ADDRESS_NETWORK_RULE,
  CONTRACT_SALT_WEAK_RULE,
  ContractAddressPrecomputeVerifier,
  assetFromParts,
  deriveAssetSacId,
  deriveContractId,
  deriveContractIdFromContractDeployer,
  encodeConstructorArgsXdr,
  resolveNetworkPassphrase,
  validateConstructorArgsXdr,
  validateSalt,
} from '../src/soroban/addressPrecomputeVerifier.js';
import {
  decodeTrace,
  diagnosticFromReport,
  parseErrorEnumSpec,
  renderTraceText,
  reportToJson,
  summarizeScVal,
} from '../src/soroban/diagnosticTraceDecoder.js';
import {
  StorageNamespaceAnalyzer,
  analyzeEntryKeys,
  analyzeWasmStorageKeys,
  compareEnumSpecs,
  compareWasmStorageLayouts,
  parseKeyEnumSpecs,
  scValKeyXdr,
  toScVal,
} from '../src/soroban/storageNamespaceAnalyzer.js';

const PUBLIC = 'Public Global Stellar Network ; September 2015';
const TESTNET = 'Test SDF Network ; September 2015';
const DEPLOYER = 'GCM5YCQPFIW4ICBPPSKACX56ZTGG6KZ7A53JGUWWAFRZW462YFIK4BZS';
const SALT_HEX = '0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20';
const EXPECTED_PUBLIC = 'CAXBCQWX45DFS3PDI7QZX4DSP6D22V7OHCVIKBS5SROBFZMCFDSF56FW';
const EXPECTED_TESTNET = 'CADP5O7HMURP375AHLL7JKJYUI7SVO3NDJ6ZSSDORGM4HNMUC73J7UO7';
const NATIVE_MAINNET_SAC = 'CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA';
const CONTRACT = 'CACTZSQPCQSSZ5YG3PI3N7WO6JEERKEUHTPILKB4MBANF2K4D2UHKDDU';
const OTHER_CONTRACT = 'CABQ4GJEF45EKUC3MZYXZB4STWULHPWJ2TP6V5IABMLCCLBXIJGVQKFK';

// ---------------------------------------------------------------------------
// Address pre-computation
// ---------------------------------------------------------------------------

describe('address pre-computation', () => {
  it('matches the known native SAC address on mainnet', () => {
    expect(deriveAssetSacId(Asset.native(), PUBLIC)).toBe(NATIVE_MAINNET_SAC);
  });

  it('matches known deployer-salted vectors on public and testnet', () => {
    const salt = Buffer.from(SALT_HEX, 'hex');
    expect(deriveContractId(DEPLOYER, salt, PUBLIC)).toBe(EXPECTED_PUBLIC);
    expect(deriveContractId(DEPLOYER, salt, TESTNET)).toBe(EXPECTED_TESTNET);
  });

  it('derives an address for a contract deployer', () => {
    const salt = Buffer.alloc(32, 7);
    const derived = deriveContractIdFromContractDeployer(CONTRACT, salt, PUBLIC);
    expect(derived).not.toBe(deriveContractId(DEPLOYER, salt, PUBLIC));
    expect(derived.startsWith('C')).toBe(true);
  });

  it('resolves short network names', () => {
    expect(resolveNetworkPassphrase('public')).toBe(PUBLIC);
    expect(resolveNetworkPassphrase('testnet')).toBe(TESTNET);
    expect(resolveNetworkPassphrase('custom')).toBe('custom');
  });

  it('parses classic assets', () => {
    expect(assetFromParts('native')).toBeInstanceOf(Asset);
    expect(assetFromParts('USDC', DEPLOYER)).toBeInstanceOf(Asset);
    expect(assetFromParts('USDC')).toBeUndefined();
    expect(assetFromParts('TOO-LONG-CODE', DEPLOYER)).toBeUndefined();
  });

  it('validates salt shape and entropy', () => {
    expect(validateSalt(SALT_HEX)).toEqual({ valid: true, errors: [], warnings: [] });
    expect(validateSalt('zz')).toEqual({
      valid: false,
      errors: ['Salt must be hexadecimal.', 'Salt must be 32 bytes (64 hex characters).'],
      warnings: [],
    });
    expect(validateSalt('00'.repeat(32)).warnings[0]).toContain('all zeros');
    expect(validateSalt('aa'.repeat(32)).warnings[0]).toContain('low entropy');
    expect(validateSalt('0f'.repeat(32)).warnings[0]).toContain('low entropy');
    expect(validateSalt('0x' + SALT_HEX).valid).toBe(true);
  });

  it('encodes and validates constructor args XDR', () => {
    const encoded = encodeConstructorArgsXdr([xdr.ScVal.scvU32(7)]);
    expect(validateConstructorArgsXdr(encoded)).toEqual({ valid: true, count: 1 });
    expect(validateConstructorArgsXdr(xdr.ScVal.scvU32(1).toXDR('base64')).valid).toBe(false);
    expect(validateConstructorArgsXdr('!!not-xdr').valid).toBe(false);
  });

  it('precomputes address results and rejects bad salt or args', () => {
    const verifier = new ContractAddressPrecomputeVerifier();
    const result = verifier.precomputeAddress({
      networkPassphrase: 'public',
      deployer: DEPLOYER,
      saltHex: SALT_HEX,
      constructorArgsXdr: encodeConstructorArgsXdr([xdr.ScVal.scvBool(true)]),
    });
    expect(result.contractId).toBe(EXPECTED_PUBLIC);
    expect(result.networkPassphrase).toBe(PUBLIC);
    expect(() =>
      verifier.precomputeAddress({
        networkPassphrase: 'public',
        deployer: DEPLOYER,
        saltHex: '00',
      }),
    ).toThrow();
    expect(() =>
      verifier.precomputeAddress({
        networkPassphrase: 'public',
        deployer: DEPLOYER,
        saltHex: SALT_HEX,
        constructorArgsXdr: 'bad',
      }),
    ).toThrow();
    expect(typeof verifier.precomputeAsset(Asset.native(), 'public')).toBe('string');
  });

  it('flags declared contracts that mismatch the derived address', () => {
    const doc = {
      NETWORK_PASSPHRASE: PUBLIC,
      CONTRACTS: {
        vault: { contract: OTHER_CONTRACT, deployer: DEPLOYER, salt: SALT_HEX },
      },
    };
    const diagnostics = new ContractAddressPrecomputeVerifier().verifyDocument(doc);
    expect(diagnostics.map((d) => d.rule)).toContain(CONTRACT_ADDRESS_MISMATCH_RULE);
  });

  it('flags a testnet-derived address pasted into a mainnet file', () => {
    const doc = {
      NETWORK_PASSPHRASE: PUBLIC,
      CONTRACTS: [{ contract: EXPECTED_TESTNET, deployer: DEPLOYER, salt: SALT_HEX }],
    };
    const rules = new ContractAddressPrecomputeVerifier().verifyDocument(doc).map((d) => d.rule);
    expect(rules).toContain(CONTRACT_ADDRESS_MISMATCH_RULE);
    expect(rules).toContain(CONTRACT_ADDRESS_NETWORK_RULE);
  });

  it('flags a weak salt and invalid constructor args in the document', () => {
    const doc = {
      NETWORK_PASSPHRASE: PUBLIC,
      CONTRACTS: [
        {
          contract: OTHER_CONTRACT,
          deployer: DEPLOYER,
          salt: '00'.repeat(32),
          constructor_args_xdr: 'not-xdr',
        },
      ],
    };
    const rules = new ContractAddressPrecomputeVerifier().verifyDocument(doc).map((d) => d.rule);
    expect(rules).toContain(CONTRACT_SALT_WEAK_RULE);
    expect(rules).toContain(CONTRACT_ADDRESS_CONSTRUCTOR_ARGS_RULE);
  });

  it('checks SAC addresses declared for currencies', () => {
    const matching = {
      NETWORK_PASSPHRASE: PUBLIC,
      CURRENCIES: [{ code: 'XLM', issuer: undefined, contract: NATIVE_MAINNET_SAC }],
    };
    expect(new ContractAddressPrecomputeVerifier().verifyDocument(matching)).toEqual([]);

    const mismatch = {
      NETWORK_PASSPHRASE: PUBLIC,
      CURRENCIES: [{ code: 'XLM', contract: OTHER_CONTRACT }],
    };
    expect(
      new ContractAddressPrecomputeVerifier().verifyDocument(mismatch).map((d) => d.rule),
    ).toContain(CONTRACT_ADDRESS_MISMATCH_RULE);
  });

  it('honours rule overrides', () => {
    const doc = {
      NETWORK_PASSPHRASE: PUBLIC,
      CONTRACTS: [{ contract: OTHER_CONTRACT, deployer: DEPLOYER, salt: SALT_HEX }],
    };
    const off = new ContractAddressPrecomputeVerifier().verifyDocument(doc);
    expect(off.length).toBeGreaterThan(0);
    const rules = new ContractAddressPrecomputeVerifier({
      rules: { [CONTRACT_ADDRESS_MISMATCH_RULE]: 'off', [CONTRACT_ADDRESS_NETWORK_RULE]: 'off' },
    }).verifyDocument(doc);
    expect(rules).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Diagnostic trace decoder
// ---------------------------------------------------------------------------

const CONTRACT_HASH = Buffer.alloc(32, 9);

function encodeU32(value: number): Buffer {
  const bytes: number[] = [];
  let rest = value;
  do {
    let byte = rest & 0x7f;
    rest >>>= 7;
    if (rest !== 0) byte |= 0x80;
    bytes.push(byte);
  } while (rest !== 0);
  return Buffer.from(bytes);
}

function wasmWithCustomSection(name: string, payload: Buffer): Buffer {
  const nameBytes = Buffer.from(name, 'utf8');
  const content = Buffer.concat([encodeU32(nameBytes.length), nameBytes, payload]);
  return Buffer.concat([
    Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
    Buffer.from([0x00]),
    encodeU32(content.length),
    content,
  ]);
}

function contractAddressScVal(): xdr.ScVal {
  return xdr.ScVal.scvAddress(xdr.ScAddress.scAddressTypeContract(CONTRACT_HASH as never));
}

function diagnosticEvent(
  topics: xdr.ScVal[],
  data: xdr.ScVal,
  type: 'system' | 'contract' | 'diagnostic' = 'diagnostic',
): string {
  const body = new xdr.ContractEventBody(0, new xdr.ContractEventV0({ topics, data }));
  const event = new xdr.ContractEvent({
    ext: xdr.ExtensionPoint.fromXDR(Buffer.alloc(4), 'raw'),
    contractId: null,
    type:
      type === 'system'
        ? xdr.ContractEventType.system()
        : type === 'contract'
          ? xdr.ContractEventType.contract()
          : xdr.ContractEventType.diagnostic(),
    body,
  });
  return new xdr.DiagnosticEvent({
    inSuccessfulContractCall: false,
    event,
  }).toXDR('base64');
}

function fnCall(name: string, args: xdr.ScVal[]): string {
  return diagnosticEvent(
    [xdr.ScVal.scvSymbol('fn_call'), contractAddressScVal()],
    xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(name), xdr.ScVal.scvVec(args)]),
  );
}

function fnReturn(name: string, value?: xdr.ScVal): string {
  return diagnosticEvent(
    [xdr.ScVal.scvSymbol('fn_return'), contractAddressScVal()],
    xdr.ScVal.scvVec(
      value === undefined ? [xdr.ScVal.scvSymbol(name)] : [xdr.ScVal.scvSymbol(name), value],
    ),
  );
}

function errorEvent(error: xdr.ScError): string {
  return diagnosticEvent([xdr.ScVal.scvSymbol('error')], xdr.ScVal.scvError(error));
}

describe('diagnostic trace decoder', () => {
  it('summarizes ScVal variants', () => {
    expect(summarizeScVal(xdr.ScVal.scvVoid())).toBe('void');
    expect(summarizeScVal(xdr.ScVal.scvBool(true))).toBe('true');
    expect(summarizeScVal(xdr.ScVal.scvU32(7))).toBe('7');
    expect(summarizeScVal(xdr.ScVal.scvI32(-2))).toBe('-2');
    expect(summarizeScVal(xdr.ScVal.scvU64(xdr.Uint64.fromString('12')))).toBe('12');
    expect(summarizeScVal(xdr.ScVal.scvI64(xdr.Int64.fromString('-3')))).toBe('-3');
    expect(
      summarizeScVal(
        xdr.ScVal.scvU128(
          new xdr.UInt128Parts({ hi: xdr.Uint64.fromString('0'), lo: xdr.Uint64.fromString('5') }),
        ),
      ),
    ).toBe('5');
    expect(
      summarizeScVal(
        xdr.ScVal.scvI128(
          new xdr.Int128Parts({ hi: xdr.Int64.fromString('0'), lo: xdr.Uint64.fromString('5') }),
        ),
      ),
    ).toBe('5');
    expect(summarizeScVal(xdr.ScVal.scvSymbol('hello'))).toBe('"hello"');
    expect(summarizeScVal(xdr.ScVal.scvString('hi'))).toBe('"hi"');
    expect(summarizeScVal(xdr.ScVal.scvBytes(Buffer.from([1, 2])))).toBe('bytes(0102)');
    expect(summarizeScVal(contractAddressScVal())).toBe(
      Address.fromScAddress(xdr.ScAddress.scAddressTypeContract(CONTRACT_HASH as never)).toString(),
    );
    expect(summarizeScVal(xdr.ScVal.scvVec([xdr.ScVal.scvU32(1)]))).toBe('[1]');
    expect(
      summarizeScVal(
        xdr.ScVal.scvMap([
          new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('k'), val: xdr.ScVal.scvU32(1) }),
        ]),
      ),
    ).toBe('{"k": 1}');
    expect(summarizeScVal(xdr.ScVal.scvError(xdr.ScError.sceContract(5)))).toBe('Contract(5)');
    expect(
      summarizeScVal(
        xdr.ScVal.scvError(xdr.ScError.sceBudget(xdr.ScErrorCode.scecExceededLimit())),
      ),
    ).toBe('Budget(scecExceededLimit)');
  });

  it('reconstructs a nested call stack and failing leaf', () => {
    const events = [
      fnCall('anchor', [xdr.ScVal.scvU32(1)]),
      fnCall('deposit', [xdr.ScVal.scvAddress(new Address(DEPLOYER).toScAddress())]),
      fnCall('transfer', []),
      errorEvent(xdr.ScError.sceContract(5)),
      fnReturn('transfer'),
      fnReturn('deposit'),
      fnReturn('anchor'),
    ];
    const report = decodeTrace(events);
    expect(report.eventCount).toBe(7);
    expect(report.errors).toEqual([]);
    expect(report.roots).toHaveLength(1);
    expect(report.failedLeaf?.errorType).toBe('Contract');
    expect(report.failedLeaf?.errorContractCode).toBe(5);
    expect(report.failedLeaf?.depth).toBe(3);
    expect(report.frames.filter((frame) => frame.kind === 'fn_call')).toHaveLength(3);
    expect(report.frames[0]?.functionName).toBe('anchor');
    expect(report.frames[0]?.args).toEqual(['1']);
  });

  it('decodes host trap errors and function returns', () => {
    const report = decodeTrace([
      fnCall('run', []),
      fnReturn('run', xdr.ScVal.scvU32(7)),
      fnCall('budget', []),
      errorEvent(xdr.ScError.sceBudget(xdr.ScErrorCode.scecExceededLimit())),
    ]);
    expect(report.failedLeaf?.errorType).toBe('Budget');
    expect(report.failedLeaf?.errorCode).toBe('scecExceededLimit');
    expect(report.frames.find((frame) => frame.kind === 'fn_return')?.returnValue).toBe('7');
  });

  it('handles malformed or truncated event streams gracefully', () => {
    const report = decodeTrace(['not-base64!!', 'AAAA']);
    expect(report.frames).toEqual([]);
    expect(report.errors).toHaveLength(2);
    expect(renderTraceText(report)).toBe('');
  });

  it('enriches custom contract error codes from the spec enum', () => {
    const errorEnum = xdr.ScSpecEntry.scSpecEntryUdtErrorEnumV0(
      new xdr.ScSpecUdtErrorEnumV0({
        doc: '',
        lib: '',
        name: 'VaultError',
        cases: [
          new xdr.ScSpecUdtErrorEnumCaseV0({ doc: '', name: 'InsufficientBalance', value: 5 }),
        ],
      }),
    );
    const wasm = wasmWithCustomSection('contractspecv0', errorEnum.toXDR());
    expect(parseErrorEnumSpec(wasm)).toEqual([
      {
        name: 'VaultError',
        cases: [{ name: 'InsufficientBalance', value: 5 }],
      },
    ]);

    const report = decodeTrace([fnCall('withdraw', []), errorEvent(xdr.ScError.sceContract(5))], {
      specWasm: wasm,
    });
    expect(report.failedLeaf?.errorName).toBe('VaultError::InsufficientBalance');
    const diag = diagnosticFromReport(report);
    expect(diag?.message).toContain('VaultError::InsufficientBalance');
  });

  it('renders colored and plain text and a JSON report', () => {
    const report = decodeTrace([
      fnCall('anchor', []),
      errorEvent(xdr.ScError.sceAuth(xdr.ScErrorCode.scecInvalidInput())),
    ]);
    const plain = renderTraceText(report);
    expect(plain).toContain('call');
    expect(plain).toContain('error Auth scecInvalidInput');
    expect(plain).not.toContain('\u001b[');
    expect(renderTraceText(report, { color: true })).toContain('\u001b[');
    const json = reportToJson(report);
    expect(json.eventCount).toBe(2);
    expect((json.failedLeaf as { errorType: string }).errorType).toBe('Auth');
    expect(diagnosticFromReport(decodeTrace([fnCall('ok', [])]))).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// Storage namespace analyzer
// ---------------------------------------------------------------------------

describe('storage namespace analyzer', () => {
  it('serializes keys to canonical base64 XDR', () => {
    const key = xdr.ScVal.scvSymbol('ADMIN');
    expect(scValKeyXdr(key)).toBe(key.toXDR('base64'));
    expect(toScVal(key.toXDR('base64')).switch().name).toBe('scvSymbol');
  });

  it('flags collisions with identical key bytes and duplicate keys', () => {
    const entries = [
      {
        key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DataKey'), xdr.ScVal.scvU32(1)]),
        storage: 'persistent' as const,
        label: 'DataKey::Admin',
        module: 'vault',
      },
      {
        key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DataKey'), xdr.ScVal.scvU32(1)]),
        storage: 'persistent' as const,
        label: 'DataKey::Owner',
        module: 'gov',
      },
      {
        key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DataKey'), xdr.ScVal.scvU32(2)]),
        storage: 'persistent' as const,
        label: 'DataKey::Admin',
        module: 'vault',
      },
      {
        key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DataKey'), xdr.ScVal.scvU32(2)]),
        storage: 'persistent' as const,
        label: 'DataKey::Admin',
        module: 'vault',
      },
    ];
    const { analysis, diagnostics } = analyzeEntryKeys(entries);
    expect(analysis.findings.some((f) => f.kind === 'collision')).toBe(true);
    expect(analysis.findings.some((f) => f.kind === 'duplicate')).toBe(true);
    expect(diagnostics.length).toBeGreaterThan(0);
    expect(analysis.clean).toBe(false);
  });

  it('flags raw primitive keys and oversized keys', () => {
    const big = xdr.ScVal.scvBytes(Buffer.alloc(300, 1));
    const analysis = new StorageNamespaceAnalyzer({ maxKeyBytes: 100 }).analyze([
      { key: xdr.ScVal.scvU32(1), storage: 'instance', label: 'counter' },
      { key: xdr.ScVal.scvSymbol('owner'), storage: 'persistent', label: 'owner' },
      { key: big, storage: 'temporary', label: 'blob' },
    ]);
    const kinds = analysis.findings.map((f) => f.kind);
    expect(kinds).toContain('raw-primitive');
    expect(kinds).toContain('oversized');
    expect(analysis.layout.instance).toHaveLength(1);
    expect(analysis.layout.temporary).toHaveLength(1);
  });

  it('keeps clean enum-namespaced keys apart per storage kind', () => {
    const analysis = new StorageNamespaceAnalyzer().analyze([
      {
        key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DataKey'), xdr.ScVal.scvU32(1)]),
        storage: 'instance',
        label: 'DataKey::Admin',
      },
      {
        key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DataKey'), xdr.ScVal.scvU32(1)]),
        storage: 'persistent',
        label: 'DataKey::Admin',
      },
    ]);
    expect(analysis.findings).toEqual([]);
    expect(analysis.clean).toBe(true);
  });

  it('detects duplicate discriminants within an enum spec', () => {
    const analysis = new StorageNamespaceAnalyzer().analyzeSpec([
      {
        name: 'DataKey',
        variants: [
          { name: 'Admin', value: 1 },
          { name: 'Owner', value: 1 },
        ],
      },
    ]);
    expect(analysis.findings.some((f) => f.kind === 'collision')).toBe(true);
  });

  it('compares contract schemas and detects renamed discriminants', () => {
    const v1 = [
      {
        name: 'DataKey',
        variants: [
          { name: 'Admin', value: 1 },
          { name: 'Paused', value: 2 },
        ],
      },
    ];
    const v2 = [
      {
        name: 'DataKey',
        variants: [
          { name: 'Owner', value: 1 },
          { name: 'Active', value: 2 },
        ],
      },
    ];
    const diff = compareEnumSpecs(v1, v2);
    expect(diff.collisions).toHaveLength(2);
    expect(diff.renamed).toHaveLength(2);
    expect(diff.compatible).toBe(false);

    const same = compareEnumSpecs(v1, v1);
    expect(same.compatible).toBe(true);
  });

  it('parses and compares contractspecv0 enum entries from WASM', () => {
    const enumEntry = (name: string, cases: { name: string; value: number }[]) =>
      xdr.ScSpecEntry.scSpecEntryUdtEnumV0(
        new xdr.ScSpecUdtEnumV0({
          doc: '',
          lib: '',
          name,
          cases: cases.map(
            (c) => new xdr.ScSpecUdtEnumCaseV0({ doc: '', name: c.name, value: c.value }),
          ),
        }),
      );
    const w1 = wasmWithCustomSection(
      'contractspecv0',
      enumEntry('DataKey', [{ name: 'Admin', value: 1 }]).toXDR(),
    );
    const w2 = wasmWithCustomSection(
      'contractspecv0',
      enumEntry('DataKey', [{ name: 'Owner', value: 1 }]).toXDR(),
    );
    expect(parseKeyEnumSpecs(w1)).toEqual([
      { name: 'DataKey', variants: [{ name: 'Admin', value: 1 }] },
    ]);
    expect(analyzeWasmStorageKeys(w1).findings.some((f) => f.kind === 'raw-primitive')).toBe(false);
    expect(compareWasmStorageLayouts(w1, w2).collisions).toHaveLength(1);
  });
});
