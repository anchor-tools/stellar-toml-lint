import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { Iso20022MappingVerifier } from '../src/compliance/iso20022Verifier.js';
const UETR = '123e4567-e89b-42d3-a456-426614174000';
const ns = (type = 'pacs.008.001.08') => 'urn:iso:std:iso:20022:tech:xsd:' + type;
function transaction(id = 'Invoice-123', amount = '10.00', currency = 'USD') {
  return `<CdtTrfTxInf><PmtId><EndToEndId>${id}</EndToEndId><UETR>${UETR}</UETR></PmtId><IntrBkSttlmAmt Ccy="${currency}">${amount}</IntrBkSttlmAmt><Dbtr><Nm>Sender &amp; Sons</Nm></Dbtr><Cdtr><Nm>Recipient</Nm></Cdtr></CdtTrfTxInf>`;
}
function pacs(id = 'Invoice-123', amount = '10.00', currency = 'USD') {
  return `<?xml version="1.0"?><Document xmlns="${ns()}"><FIToFICstmrCdtTrf><GrpHdr><MsgId>Batch-1</MsgId></GrpHdr>${transaction(id, amount, currency)}</FIToFICstmrCdtTrf></Document>`;
}
function camtTx(amount = '') {
  return `<TxDtls><Refs><EndToEndId>Bank-1</EndToEndId><UETR>${UETR}</UETR></Refs>${amount}<RltdPties><Dbtr><Pty><Nm>Sender</Nm></Pty></Dbtr><Cdtr><Pty><Nm>Recipient</Nm></Pty></Cdtr></RltdPties></TxDtls>`;
}
function camt(transactions = camtTx()) {
  return `<Document xmlns="${ns('camt.053.001.08')}"><BkToCstmrStmt><GrpHdr><MsgId>Statement-1</MsgId></GrpHdr><Stmt><Ntry><Amt Ccy="USD">10.00</Amt><NtryDtls>${transactions}</NtryDtls></Ntry></Stmt></BkToCstmrStmt></Document>`;
}
const toml = {
  CURRENCIES: [
    { code: 'USDX', issuer: 'G-EXAMPLE-ISSUER', anchor_asset_type: 'fiat', anchor_asset: 'USD' },
    { code: 'BTC', anchor_asset_type: 'crypto', anchor_asset: 'BTC' },
  ],
};
const v = new Iso20022MappingVerifier();
describe('ISO 20022 reconciliation mapping profile', () => {
  it('maps pacs.008 fields and exact decimal strings, with entity decoding', () => {
    const result = new Iso20022MappingVerifier({ stellarToml: toml }).verify(pacs());
    expect(result.ok).toBe(true);
    expect(result.messageType).toBe('pacs.008.001.08');
    expect(result.mappings[0]).toMatchObject({
      messageId: 'Batch-1',
      endToEndId: 'Invoice-123',
      uetr: UETR,
      currency: 'USD',
      amount: '10.00',
      bankMinorUnits: 2,
      requiresRounding: false,
      debtor: 'Sender & Sons',
      creditor: 'Recipient',
      stellarAssetCodes: ['USDX'],
      memo: { type: 'MEMO_TEXT', value: 'Invoice-123' },
    });
  });
  it.each([
    ['a'.repeat(28), 'MEMO_TEXT'],
    ['a'.repeat(29), 'MEMO_HASH'],
    ['é'.repeat(14), 'MEMO_TEXT'],
    ['é'.repeat(15), 'MEMO_HASH'],
    ['😀'.repeat(35), 'MEMO_HASH'],
  ])('uses the UTF-8 byte ceiling for %s', (id, kind) => {
    const result = v.verify(pacs(id));
    expect(result.ok).toBe(true);
    expect(result.mappings[0]?.memo.type).toBe(kind);
    expect(result.mappings[0]?.memo.value).toBe(
      kind === 'MEMO_TEXT' ? id : createHash('sha256').update(id, 'utf8').digest('hex'),
    );
  });
  it('supports bound namespace prefixes and preserves multiple payment rows', () => {
    const prefixed = pacs()
      .replace(/<(\/?)([A-Z][A-Za-z0-9]*)(?=[\s/>])/g, '<$1p:$2')
      .replace('xmlns=', 'xmlns:p=');
    expect(v.verify(prefixed).ok).toBe(true);
    const multiple = pacs().replace(
      '</FIToFICstmrCdtTrf>',
      transaction('Second') + '</FIToFICstmrCdtTrf>',
    );
    expect(v.verify(multiple).mappings).toHaveLength(2);
  });
  it('maps camt.053 transaction details without inventing pacs.008 paths', () => {
    const result = v.verify(camt());
    expect(result.ok).toBe(true);
    expect(result.mappings[0]).toMatchObject({
      messageId: 'Statement-1',
      endToEndId: 'Bank-1',
      amount: '10.00',
      debtor: 'Sender',
      creditor: 'Recipient',
    });
  });
  it('uses explicit per-transaction statement amounts and never duplicates an entry total', () => {
    const xml = camt(
      camtTx('<Amt Ccy="USD">4.00</Amt>') +
        camtTx('<AmtDtls><TxAmt><Amt Ccy="USD">6.00</Amt></TxAmt></AmtDtls>'),
    );
    const result = v.verify(xml);
    expect(result.ok).toBe(true);
    expect(result.mappings.map((x) => x.amount)).toEqual(['4.00', '6.00']);
    const missing = v.verify(camt(camtTx() + camtTx()));
    expect(missing.ok).toBe(false);
    expect(missing.mappings).toHaveLength(0);
  });
  it('supports repeated statement and entry blocks', () => {
    let xml = camt();
    const entry = /<Ntry>[\s\S]*?<\/Ntry>/.exec(xml)![0];
    xml = xml.replace('</Stmt>', entry + '</Stmt>');
    expect(v.verify(xml).mappings).toHaveLength(2);
    const statement = /<Stmt>[\s\S]*?<\/Stmt>/.exec(xml)![0];
    xml = xml.replace('</BkToCstmrStmt>', statement + '</BkToCstmrStmt>');
    expect(v.verify(xml).mappings).toHaveLength(4);
    const details = /<NtryDtls>[\s\S]*?<\/NtryDtls>/.exec(camt())![0];
    expect(v.verify(camt().replace('</Ntry>', details + '</Ntry>')).ok).toBe(false);
  });
  it.each([null, 1, '', '<Document>', '<One/><Two/>', 'x'.repeat(1048577)])(
    'rejects invalid or oversized XML input',
    (xml) => {
      expect(v.verify(xml).ok).toBe(false);
    },
  );
  it.each([
    (xml: string) => xml.replace('Document', 'Other').replace('</Document>', '</Other>'),
    (xml: string) => xml.replace(` xmlns="${ns()}"`, ''),
    (xml: string) => xml.replace(ns(), ns('pain.001.001.09')),
    (xml: string) => xml.replace('<Dbtr>', '<q:Dbtr>').replace('</Dbtr>', '</q:Dbtr>'),
    (xml: string) => xml.replace('<Dbtr>', '<Dbtr xmlns="https://evil.example">'),
    (xml: string) =>
      xml.replace('<GrpHdr>', '<GrpHdr xmlns:a="' + ns() + '"><a:MsgId>Other</a:MsgId>'),
    (xml: string) =>
      xml.replace('</GrpHdr>', '</GrpHdr>' + '<Nested>'.repeat(65) + 'x' + '</Nested>'.repeat(65)),
  ])('rejects wrong/ambiguous/unbound namespaces and excessive depth', (mutate) => {
    expect(v.verify(mutate(pacs())).ok).toBe(false);
  });
  it.each([
    '<!DOCTYPE Document [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
    '<!DOCTYPE Document SYSTEM "https://attacker.example/dtd">',
    '<!DOCTYPE Document [<!ENTITY a "boom"><!ENTITY b "&a;&a;&a;">]>',
  ])('rejects external/internal DTD/entity declarations before parsing', (declaration) => {
    const xml = pacs()
      .replace('<?xml version="1.0"?>', declaration)
      .replace('Invoice-123', '&xxe;');
    expect(v.verify(xml).findings[0]?.message).toContain('DTD');
  });
  it('rejects CDATA and unresolved/invalid entities instead of mis-mapping identifiers', () => {
    for (const value of ['<![CDATA[Invoice-1]]>', '&unknown;', '&#0;', '&#x110000;'])
      expect(v.verify(pacs(value)).ok).toBe(false);
    const result = v.verify(pacs('A&amp;B&lt;C&gt;&quot;&apos;&#45;&#x41;'));
    expect(result.ok).toBe(true);
    expect(result.mappings[0]?.endToEndId).toBe('A&B<C>"\'-A');
    expect(v.verify(pacs('A&amp;#65;')).mappings[0]?.endToEndId).toBe('A&#65;');
  });
  it.each([
    (xml: string) => xml.replace('Batch-1', 'a'.repeat(36)),
    (xml: string) => xml.replace(/<CdtTrfTxInf>[\s\S]*?<\/CdtTrfTxInf>/, ''),
    (xml: string) => xml.replace('<MsgId>Batch-1</MsgId>', ''),
    (xml: string) => xml.replace('<EndToEndId>Invoice-123</EndToEndId>', ''),
    (xml: string) => xml.replace('Invoice-123', 'a'.repeat(36)),
    (xml: string) => xml.replace('<Dbtr><Nm>Sender &amp; Sons</Nm></Dbtr>', ''),
    (xml: string) => xml.replace('<Cdtr><Nm>Recipient</Nm></Cdtr>', '<Cdtr><Nm> </Nm></Cdtr>'),
    (xml: string) => xml.replace(' Ccy="USD"', ''),
  ])('rejects missing mandatory or oversized fields', (mutate) => {
    expect(v.verify(mutate(pacs())).ok).toBe(false);
  });
  it.each([
    '123e4567-e89b-12d3-a456-426614174000',
    '123e4567-e89b-52d3-a456-426614174000',
    '123e4567-e89b-42d3-7456-426614174000',
    'bad',
    '',
  ])('validates UUIDv4 version and variant: %s', (uetr) => {
    expect(v.verify(pacs().replace(UETR, uetr)).ok).toBe(false);
  });
  it.each(['VEF', 'XXX', 'XAU', 'BAD', 'usd'])(
    'rejects invalid, withdrawn or non-fiat settlement currency %s',
    (currency) => {
      expect(v.verify(pacs('Invoice-1', '10.00', currency)).ok).toBe(false);
    },
  );
  it.each([
    '0',
    '0.00',
    '-1',
    '+1',
    '1e2',
    'NaN',
    '1.12345678',
    '922337203685.4775808',
    '9999999999999',
  ])('rejects unsafe or incompatible amount %s', (amount) => {
    expect(v.verify(pacs('Invoice-1', amount)).ok).toBe(false);
  });
  it('checks bank precision without floating-point rounding or implicit loss', () => {
    expect(v.verify(pacs('Invoice-1', '10.0000000')).ok).toBe(true);
    expect(v.verify(pacs('Invoice-1', '0.01')).ok).toBe(true);
    expect(v.verify(pacs('Invoice-1', '10')).ok).toBe(true);
    const result = v.verify(pacs('Invoice-1', '10.0000001'));
    expect(result.ok).toBe(false);
    expect(result.findings[0]?.rule).toBe('iso20022/precision-policy');
    expect(result.mappings[0]?.amount).toBe('10.0000001');
    expect(
      new Iso20022MappingVerifier({ roundingPolicy: 'reject' }).verify(pacs('Invoice-1', '10.001'))
        .ok,
    ).toBe(false);
    for (const policy of ['floor', 'half-even'] as const)
      expect(
        new Iso20022MappingVerifier({ roundingPolicy: policy }).verify(
          pacs('Invoice-1', '922337203685.4775807'),
        ).ok,
      ).toBe(true);
    expect(
      new Iso20022MappingVerifier({ roundingPolicy: 'floor' }).verify(
        pacs('Invoice-1', '0.0000001'),
      ).ok,
    ).toBe(true);
    expect(() => new Iso20022MappingVerifier({ roundingPolicy: 'ceil' as any })).toThrow(
      'rounding',
    );
  });
  it('requires unambiguous TOML fiat correspondence only when TOML evidence is supplied', () => {
    for (const stellarToml of [
      { CURRENCIES: [] },
      { CURRENCIES: [toml.CURRENCIES[0], toml.CURRENCIES[0]] },
    ])
      expect(new Iso20022MappingVerifier({ stellarToml }).verify(pacs()).findings[0]?.rule).toBe(
        'iso20022/asset-correspondence',
      );
    for (const stellarToml of [
      null,
      {},
      { CURRENCIES: {} },
      { CURRENCIES: [null] },
      { CURRENCIES: [{ anchor_asset_type: 'fiat', anchor_asset: 'USD' }] },
    ])
      expect(new Iso20022MappingVerifier({ stellarToml }).verify(pacs()).ok).toBe(false);
  });
  it('does not accept a statement with no per-payment references', () => {
    expect(v.verify(camt().replace(/<NtryDtls>[\s\S]*?<\/NtryDtls>/, '')).ok).toBe(false);
    expect(v.verify(camt().replace(/<Stmt>[\s\S]*?<\/Stmt>/, '')).ok).toBe(false);
  });
  it('does not pollute object prototypes through XML names', () => {
    v.verify(
      pacs().replace('</GrpHdr>', '</GrpHdr><__proto__><polluted>true</polluted></__proto__>'),
    );
    expect(({} as any).polluted).toBeUndefined();
  });
});
