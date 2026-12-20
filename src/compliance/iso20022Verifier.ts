import { createHash } from 'node:crypto';
import { XMLParser, XMLValidator } from 'fast-xml-parser';
import { record, text, errorMessage } from './common.js';
import type { ComplianceFinding } from './common.js';
import { Iso4217CurrencyValidator } from './iso4217Validator.js';

type RoundingPolicy = 'reject' | 'floor' | 'half-even';
export interface Iso20022Options {
  stellarToml?: unknown;
  roundingPolicy?: RoundingPolicy;
}
export interface Iso20022Mapping {
  messageId: string;
  endToEndId: string;
  uetr: string;
  currency: string;
  amount: string;
  bankMinorUnits: number;
  requiresRounding: boolean;
  roundingPolicy: RoundingPolicy | null;
  debtor: string;
  creditor: string;
  stellarAssetCodes: string[];
  memo: { type: 'MEMO_TEXT' | 'MEMO_HASH'; value: string };
}
export interface Iso20022Result {
  ok: boolean;
  messageType: string | null;
  mappings: Iso20022Mapping[];
  findings: ComplianceFinding[];
}
const NAMESPACE = /^urn:iso:std:iso:20022:tech:xsd:(pacs\.008\.001\.\d{2}|camt\.053\.001\.\d{2})$/;
const UUID4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
function list(value: unknown): unknown[] {
  return value === undefined ? [] : Array.isArray(value) ? value : [value];
}
function xmlText(value: string): string {
  if (/&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)/.test(value))
    throw new Error('Unresolved XML entity');
  return value.replace(/&(amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/g, (_match, entity: string) => {
    const predefined: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
    if (Object.hasOwn(predefined, entity)) return predefined[entity]!;
    const point = entity.startsWith('#x')
      ? Number.parseInt(entity.slice(2), 16)
      : Number(entity.slice(1));
    if (!(
      point === 9 ||
      point === 10 ||
      point === 13 ||
      (point >= 32 && point <= 0xd7ff) ||
      (point >= 0xe000 && point <= 0xfffd) ||
      (point >= 0x10000 && point <= 0x10ffff)
    ))
      throw new Error('Invalid XML character reference');
    return String.fromCodePoint(point);
  });
}
function localName(name: string): string {
  return name.split(':').at(-1)!;
}
/** Namespace scope is checked before prefixes are removed; foreign/rebound tags cannot impersonate ISO fields. */
function normalize(
  name: string,
  value: unknown,
  bindings: Record<string, string>,
  expected: string,
  depth = 0,
): unknown {
  if (depth > 64) throw new Error('XML nesting exceeds 64 elements');
  if (Array.isArray(value))
    return value.map((item) => normalize(name, item, bindings, expected, depth));
  const inherited = { ...bindings };
  const object = typeof value === 'object' && value !== null ? record(value) : null;
  if (object)
    for (const [key, entry] of Object.entries(object)) {
      if (key === '@_xmlns') inherited[''] = text(entry);
      else if (key.startsWith('@_xmlns:')) inherited[key.slice(8)] = text(entry);
    }
  const prefix = name.includes(':') ? name.slice(0, name.indexOf(':')) : '';
  if (inherited[prefix] !== expected)
    throw new Error(`Unexpected or undeclared XML namespace for ${name}`);
  if (!object) return xmlText(text(value));
  const result: Record<string, unknown> = Object.create(null);
  for (const [key, entry] of Object.entries(object)) {
    if (key.startsWith('@_xmlns')) continue;
    const target = key.startsWith('@_') || key === '#text' ? key : localName(key);
    if (Object.hasOwn(result, target))
      throw new Error('Ambiguous XML names after namespace normalization');
    result[target] =
      key.startsWith('@_') || key === '#text'
        ? xmlText(text(entry))
        : normalize(key, entry, inherited, expected, depth + 1);
  }
  return result;
}
function party(value: unknown): string {
  const outer = record(value),
    actual = outer.Pty === undefined ? outer : record(outer.Pty);
  return text(actual.Nm);
}
function amountParts(value: unknown): { currency: string; amount: string } {
  const node = record(value);
  return { currency: text(node['@_Ccy']), amount: text(node['#text']) };
}

/** A strict reconciliation profile, not full ISO XSD validation or a transaction builder. */
export class Iso20022MappingVerifier {
  constructor(private readonly options: Iso20022Options = {}) {
    if (
      options.roundingPolicy !== undefined &&
      !['reject', 'floor', 'half-even'].includes(options.roundingPolicy)
    )
      throw new Error('Unsupported rounding policy');
  }
  verify(input: unknown): Iso20022Result {
    const result: Iso20022Result = { ok: false, messageType: null, mappings: [], findings: [] };
    const add = (rule: string, path: string, message: string): void => {
      result.findings.push({ rule: 'iso20022/' + rule, path, message, severity: 'error' });
    };
    try {
      if (typeof input !== 'string' || Buffer.byteLength(input, 'utf8') > 1048576)
        throw new Error('XML must be a string of at most 1 MiB');
      if (/<!\s*(?:DOCTYPE|ENTITY)|<!\[CDATA\[/i.test(input))
        throw new Error(
          'DTD, entity declarations and CDATA are not accepted by this mapping profile',
        );
      if (XMLValidator.validate(input) !== true) throw new Error('Malformed XML');
      const parsed = record(
        new XMLParser({
          ignoreAttributes: false,
          attributeNamePrefix: '@_',
          parseTagValue: false,
          parseAttributeValue: false,
          trimValues: false,
          processEntities: false,
          ignoreDeclaration: true,
        }).parse(input),
      );
      const roots = Object.keys(parsed);
      if (roots.length !== 1 || localName(roots[0]!) !== 'Document')
        throw new Error('Expected one ISO 20022 Document root');
      const rootName = roots[0]!,
        raw = record(parsed[rootName]);
      const prefix = rootName.includes(':') ? rootName.slice(0, rootName.indexOf(':')) : '';
      const namespace = text(raw[prefix ? '@_xmlns:' + prefix : '@_xmlns']);
      const matched = NAMESPACE.exec(namespace);
      if (!matched) throw new Error('Unsupported ISO 20022 message namespace');
      result.messageType = matched[1]!;
      const doc = record(normalize(rootName, raw, {}, namespace));
      const pacs = result.messageType.startsWith('pacs.008.');
      const message = record(doc[pacs ? 'FIToFICstmrCdtTrf' : 'BkToCstmrStmt']);
      const messageId = text(record(message.GrpHdr).MsgId);
      if ([...messageId].length > 35) throw new Error('GrpHdr/MsgId exceeds Max35Text');
      const rows: { payment: unknown; amount: unknown; debtor: unknown; creditor: unknown }[] = [];
      if (pacs)
        for (const value of list(message.CdtTrfTxInf)) {
          const tx = record(value);
          rows.push({
            payment: tx.PmtId,
            amount: tx.IntrBkSttlmAmt,
            debtor: tx.Dbtr,
            creditor: tx.Cdtr,
          });
        }
      else
        for (const statement of list(message.Stmt))
          for (const entry of list(record(statement).Ntry)) {
            const node = record(entry);
            const transactions = list(node.NtryDtls).flatMap((detail) =>
              list(record(detail).TxDtls),
            );
            for (const value of transactions) {
              const tx = record(value),
                parties = record(tx.RltdPties);
              const detail =
                tx.AmtDtls === undefined ? undefined : record(record(tx.AmtDtls).TxAmt).Amt;
              rows.push({
                payment: tx.Refs,
                amount: tx.Amt ?? detail ?? (transactions.length === 1 ? node.Amt : undefined),
                debtor: parties.Dbtr,
                creditor: parties.Cdtr,
              });
            }
          }
      if (!rows.length) throw new Error('No payment transaction details were supplied');
      let assets: Record<string, unknown>[] | undefined;
      if (this.options.stellarToml !== undefined) {
        const currencies = record(this.options.stellarToml).CURRENCIES;
        if (!Array.isArray(currencies)) throw new Error('stellar.toml CURRENCIES must be an array');
        assets = currencies.map(record);
      }
      rows.forEach((row, index) => {
        const path = `transactions[${index}]`;
        try {
          const payment = record(row.payment),
            endToEndId = text(payment.EndToEndId),
            uetr = text(payment.UETR);
          if ([...endToEndId].length > 35)
            throw new Error('EndToEndId exceeds Max35Text; identifiers must never be truncated');
          if (!UUID4.test(uetr))
            throw new Error('UETR must be an RFC 4122 UUIDv4 with the RFC variant bits');
          const { currency, amount } = amountParts(row.amount);
          const checked = new Iso4217CurrencyValidator().validateAsset(currency);
          if (!checked.ok || checked.kind !== 'currency' || checked.minorUnits === null)
            throw new Error('Settlement currency must be an active ISO 4217 fiat currency');
          if (!/^\d+(?:\.\d+)?$/.test(amount) || !/[1-9]/.test(amount))
            throw new Error('Settlement amount must be a positive, unsigned decimal string');
          const fraction = amount.split('.')[1] ?? '';
          if (fraction.length > 7)
            throw new Error('Amount exceeds classic Stellar payment precision of seven decimals');
          const whole = amount.split('.')[0]!.replace(/^0+/, '');
          if (
            whole.length > 12 ||
            BigInt(whole || '0') * 10000000n + BigInt(fraction.padEnd(7, '0')) >
              9223372036854775807n
          )
            throw new Error('Amount exceeds the classic Stellar signed-int64 stroop range');
          const requiresRounding = /[1-9]/.test(fraction.slice(checked.minorUnits));
          if (
            requiresRounding &&
            (this.options.roundingPolicy === undefined || this.options.roundingPolicy === 'reject')
          )
            add(
              'precision-policy',
              path + '.amount',
              'Nonzero digits exceed the bank minor unit; mapping requires an explicit rounding policy that permits conversion. No rounding has been performed',
            );
          const matches = assets?.filter(
            (asset) => asset.anchor_asset_type === 'fiat' && asset.anchor_asset === currency,
          );
          const stellarAssetCodes =
            matches === undefined ? [] : matches.map((asset) => text(asset.code));
          if (matches !== undefined && matches.length !== 1)
            add(
              'asset-correspondence',
              path + '.currency',
              'stellar.toml must identify exactly one fiat-backed currency for this ISO settlement currency; do not guess an issuer or asset',
            );
          result.mappings.push({
            messageId,
            endToEndId,
            uetr,
            currency,
            amount,
            bankMinorUnits: checked.minorUnits,
            requiresRounding,
            roundingPolicy: this.options.roundingPolicy ?? null,
            debtor: party(row.debtor),
            creditor: party(row.creditor),
            stellarAssetCodes,
            memo:
              Buffer.byteLength(endToEndId, 'utf8') <= 28
                ? { type: 'MEMO_TEXT', value: endToEndId }
                : {
                    type: 'MEMO_HASH',
                    value: createHash('sha256').update(endToEndId, 'utf8').digest('hex'),
                  },
          });
        } catch (error) {
          add('invalid-transaction', path, errorMessage(error));
        }
      });
    } catch (error) {
      add('invalid-xml-profile', '', errorMessage(error));
    }
    result.ok = result.findings.length === 0;
    return result;
  }
}
