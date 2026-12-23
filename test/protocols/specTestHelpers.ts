/** Builders for synthetic Soroban WASM modules with contractspecv0/contractmetav0. */
import { xdr } from '@stellar/stellar-base';

export const HEADER = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

export function leb(n: number): number[] {
  const out: number[] = [];
  let value = n;
  do {
    let byte = value & 0x7f;
    value >>>= 7;
    if (value !== 0) byte |= 0x80;
    out.push(byte);
  } while (value !== 0);
  return out;
}

const bytes = (s: string): number[] => [...new TextEncoder().encode(s)];

export function section(id: number, payload: number[]): number[] {
  return [id, ...leb(payload.length), ...payload];
}

export function customSection(name: string, payload: number[] | Buffer): number[] {
  const body = Array.from(payload);
  return section(0, [...leb(bytes(name).length), ...bytes(name), ...body]);
}

export function moduleOf(...sections: number[][]): Buffer {
  return Buffer.from([...HEADER, ...sections.flat()]);
}

export const tU32 = () => xdr.ScSpecTypeDef.scSpecTypeU32();
export const tU64 = () => xdr.ScSpecTypeDef.scSpecTypeU64();
export const tI128 = () => xdr.ScSpecTypeDef.scSpecTypeI128();
export const tU128 = () => xdr.ScSpecTypeDef.scSpecTypeU128();
export const tBool = () => xdr.ScSpecTypeDef.scSpecTypeBool();
export const tString = () => xdr.ScSpecTypeDef.scSpecTypeString();
export const tSymbol = () => xdr.ScSpecTypeDef.scSpecTypeSymbol();
export const tAddress = () => xdr.ScSpecTypeDef.scSpecTypeAddress();
export const tVoid = () => xdr.ScSpecTypeDef.scSpecTypeVoid();
export const tVec = (of: xdr.ScSpecTypeDef) =>
  xdr.ScSpecTypeDef.scSpecTypeVec(new xdr.ScSpecTypeVec({ elementType: of }));
export const tOpt = (of: xdr.ScSpecTypeDef) =>
  xdr.ScSpecTypeDef.scSpecTypeOption(new xdr.ScSpecTypeOption({ valueType: of }));
export const tUdt = (name: string) =>
  xdr.ScSpecTypeDef.scSpecTypeUdt(new xdr.ScSpecTypeUdt({ name }));
export const tMap = (key: xdr.ScSpecTypeDef, value: xdr.ScSpecTypeDef) =>
  xdr.ScSpecTypeDef.scSpecTypeMap(new xdr.ScSpecTypeMap({ keyType: key, valueType: value }));
export const tTuple = (...types: xdr.ScSpecTypeDef[]) =>
  xdr.ScSpecTypeDef.scSpecTypeTuple(new xdr.ScSpecTypeTuple({ valueTypes: types }));
export const tResult = (ok: xdr.ScSpecTypeDef, error: xdr.ScSpecTypeDef) =>
  xdr.ScSpecTypeDef.scSpecTypeResult(new xdr.ScSpecTypeResult({ okType: ok, errorType: error }));
export const tBytesN = (n: number) =>
  xdr.ScSpecTypeDef.scSpecTypeBytesN(new xdr.ScSpecTypeBytesN({ n }));

export function fnEntry(
  name: string,
  inputs: [string, xdr.ScSpecTypeDef][],
  outputs: xdr.ScSpecTypeDef[],
  doc = '',
): xdr.ScSpecEntry {
  return xdr.ScSpecEntry.scSpecEntryFunctionV0(
    new xdr.ScSpecFunctionV0({
      doc,
      name,
      inputs: inputs.map(
        ([inputName, type]) => new xdr.ScSpecFunctionInputV0({ doc: '', name: inputName, type }),
      ),
      outputs,
    }),
  );
}

export function structEntry(
  name: string,
  fields: [string, xdr.ScSpecTypeDef][],
  doc = '',
): xdr.ScSpecEntry {
  return xdr.ScSpecEntry.scSpecEntryUdtStructV0(
    new xdr.ScSpecUdtStructV0({
      doc,
      lib: '',
      name,
      fields: fields.map(
        ([fieldName, type]) => new xdr.ScSpecUdtStructFieldV0({ doc: '', name: fieldName, type }),
      ),
    }),
  );
}

export function unionEntry(
  name: string,
  cases: { name: string; types?: xdr.ScSpecTypeDef[] }[],
  doc = '',
): xdr.ScSpecEntry {
  return xdr.ScSpecEntry.scSpecEntryUdtUnionV0(
    new xdr.ScSpecUdtUnionV0({
      doc,
      lib: '',
      name,
      cases: cases.map((item) =>
        item.types === undefined
          ? xdr.ScSpecUdtUnionCaseV0.scSpecUdtUnionCaseVoidV0(
              new xdr.ScSpecUdtUnionCaseVoidV0({ doc: '', name: item.name }),
            )
          : xdr.ScSpecUdtUnionCaseV0.scSpecUdtUnionCaseTupleV0(
              new xdr.ScSpecUdtUnionCaseTupleV0({ doc: '', name: item.name, type: item.types }),
            ),
      ),
    }),
  );
}

export function enumEntry(
  name: string,
  cases: { name: string; value: number }[],
  doc = '',
): xdr.ScSpecEntry {
  return xdr.ScSpecEntry.scSpecEntryUdtEnumV0(
    new xdr.ScSpecUdtEnumV0({
      doc,
      lib: '',
      name,
      cases: cases.map((item) => new xdr.ScSpecUdtEnumCaseV0({ doc: '', ...item })),
    }),
  );
}

export function errorEnumEntry(
  name: string,
  cases: { name: string; value: number }[],
  doc = '',
): xdr.ScSpecEntry {
  return xdr.ScSpecEntry.scSpecEntryUdtErrorEnumV0(
    new xdr.ScSpecUdtErrorEnumV0({
      doc,
      lib: '',
      name,
      cases: cases.map((item) => new xdr.ScSpecUdtErrorEnumCaseV0({ doc: '', ...item })),
    }),
  );
}

export function eventEntry(
  name: string,
  params: { name: string; type: xdr.ScSpecTypeDef; location?: 'topic' | 'data' }[],
  options: {
    prefixTopics?: string[];
    dataFormat?: 'single' | 'vec' | 'map';
    doc?: string;
  } = {},
): xdr.ScSpecEntry {
  const format =
    options.dataFormat === 'vec'
      ? xdr.ScSpecEventDataFormat.scSpecEventDataFormatVec()
      : options.dataFormat === 'map'
        ? xdr.ScSpecEventDataFormat.scSpecEventDataFormatMap()
        : xdr.ScSpecEventDataFormat.scSpecEventDataFormatSingleValue();
  return xdr.ScSpecEntry.scSpecEntryEventV0(
    new xdr.ScSpecEventV0({
      doc: options.doc ?? '',
      lib: '',
      name,
      prefixTopics: options.prefixTopics ?? [],
      params: params.map(
        (param) =>
          new xdr.ScSpecEventParamV0({
            doc: '',
            name: param.name,
            type: param.type,
            location:
              param.location === 'data'
                ? xdr.ScSpecEventParamLocationV0.scSpecEventParamLocationData()
                : xdr.ScSpecEventParamLocationV0.scSpecEventParamLocationTopicList(),
          }),
      ),
      dataFormat: format,
    }),
  );
}

export function metaEntries(pairs: [string, string][]): number[] {
  return pairs.flatMap(([key, val]) => [
    ...xdr.ScMetaEntry.scMetaV0(new xdr.ScMetaV0({ key, val })).toXDR(),
  ]);
}

export function specWasm(entries: xdr.ScSpecEntry[]): Buffer {
  return moduleOf(
    customSection(
      'contractspecv0',
      entries.flatMap((entry) => [...entry.toXDR()]),
    ),
  );
}

export function metaAndSpecWasm(meta: [string, string][], entries: xdr.ScSpecEntry[]): Buffer {
  return moduleOf(
    customSection('contractmetav0', metaEntries(meta)),
    customSection(
      'contractspecv0',
      entries.flatMap((entry) => [...entry.toXDR()]),
    ),
  );
}

// --- Reusable interface specs ------------------------------------------------

export function sep41Entries(): xdr.ScSpecEntry[] {
  return [
    fnEntry(
      'allowance',
      [
        ['from', tAddress()],
        ['spender', tAddress()],
      ],
      [tI128()],
    ),
    fnEntry(
      'approve',
      [
        ['from', tAddress()],
        ['spender', tAddress()],
        ['amount', tI128()],
        ['expiration_ledger', tU32()],
      ],
      [],
    ),
    fnEntry('balance', [['id', tAddress()]], [tI128()]),
    fnEntry('decimals', [], [tU32()]),
    fnEntry('name', [], [tString()]),
    fnEntry('symbol', [], [tString()]),
    fnEntry('total_supply', [], [tI128()]),
    fnEntry(
      'transfer',
      [
        ['from', tAddress()],
        ['to', tAddress()],
        ['amount', tI128()],
      ],
      [],
    ),
    fnEntry(
      'transfer_from',
      [
        ['spender', tAddress()],
        ['from', tAddress()],
        ['to', tAddress()],
        ['amount', tI128()],
      ],
      [],
    ),
  ];
}

export function sep50Entries(options: { includeEvents?: boolean } = {}): xdr.ScSpecEntry[] {
  const entries = [
    fnEntry('balance', [['owner', tAddress()]], [tU32()]),
    fnEntry('owner_of', [['token_id', tU32()]], [tAddress()]),
    fnEntry(
      'transfer',
      [
        ['from', tAddress()],
        ['to', tAddress()],
        ['token_id', tU32()],
      ],
      [],
    ),
    fnEntry(
      'transfer_from',
      [
        ['spender', tAddress()],
        ['from', tAddress()],
        ['to', tAddress()],
        ['token_id', tU32()],
      ],
      [],
    ),
    fnEntry(
      'approve',
      [
        ['approver', tAddress()],
        ['approved', tAddress()],
        ['token_id', tU32()],
        ['live_until_ledger', tU32()],
      ],
      [],
    ),
    fnEntry(
      'approve_for_all',
      [
        ['owner', tAddress()],
        ['operator', tAddress()],
        ['live_until_ledger', tU32()],
      ],
      [],
    ),
    fnEntry('get_approved', [['token_id', tU32()]], [tOpt(tAddress())]),
    fnEntry(
      'is_approved_for_all',
      [
        ['owner', tAddress()],
        ['operator', tAddress()],
      ],
      [tBool()],
    ),
    fnEntry('name', [], [tString()]),
    fnEntry('symbol', [], [tString()]),
    fnEntry('token_uri', [['token_id', tU32()]], [tString()]),
  ];
  if (options.includeEvents !== false) {
    entries.push(
      eventEntry(
        'transfer',
        [
          { name: 'from', type: tAddress(), location: 'topic' },
          { name: 'to', type: tAddress(), location: 'topic' },
          { name: 'token_id', type: tU32(), location: 'data' },
        ],
        { prefixTopics: ['transfer'], dataFormat: 'single' },
      ),
      eventEntry(
        'mint',
        [
          { name: 'to', type: tAddress(), location: 'topic' },
          { name: 'token_id', type: tU32(), location: 'data' },
        ],
        { prefixTopics: ['mint'], dataFormat: 'single' },
      ),
      eventEntry(
        'approve',
        [
          { name: 'owner', type: tAddress(), location: 'topic' },
          { name: 'token_id', type: tU32(), location: 'topic' },
          { name: 'approved', type: tAddress(), location: 'data' },
          { name: 'live_until_ledger', type: tU32(), location: 'data' },
        ],
        { prefixTopics: ['approve'], dataFormat: 'map' },
      ),
      eventEntry(
        'burn',
        [
          { name: 'from', type: tAddress(), location: 'topic' },
          { name: 'token_id', type: tU32(), location: 'data' },
        ],
        { prefixTopics: ['burn'], dataFormat: 'single' },
      ),
    );
  }
  return entries;
}

export function multiTokenEntries(): xdr.ScSpecEntry[] {
  return [
    fnEntry(
      'transfer_batch',
      [
        ['from', tAddress()],
        ['token_ids', tVec(tU32())],
        ['recipients', tVec(tAddress())],
        ['amounts', tVec(tI128())],
      ],
      [],
    ),
    fnEntry(
      'balance_of_batch',
      [
        ['token_ids', tVec(tU32())],
        ['owners', tVec(tAddress())],
      ],
      [tVec(tI128())],
    ),
    fnEntry(
      'set_approval_for_all',
      [
        ['owner', tAddress()],
        ['operator', tAddress()],
        ['approved', tBool()],
      ],
      [],
    ),
  ];
}
