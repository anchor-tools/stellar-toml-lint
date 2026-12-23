import { StrKey, xdr } from '@stellar/stellar-base';

export interface Sep11TxrepDiagnostic {
  code:
    | 'txrep/syntax'
    | 'txrep/unknown-field'
    | 'txrep/integer-range'
    | 'txrep/xdr'
    | 'txrep/parity'
    | 'txrep/signing-key'
    | 'txrep/asset-issuer';
  severity: 'error';
  line?: number;
  field?: string;
  message: string;
  suggestion?: string;
}

export interface Sep11TxrepParityReport {
  ok: boolean;
  originalXdr: string;
  roundTripXdr: string;
  txrep: string;
  semanticParity: boolean;
  diagnostics: Sep11TxrepDiagnostic[];
}

export interface Sep11TxrepDecodeResult {
  envelope: xdr.TransactionEnvelope;
  xdr: string;
  txrep: string;
  parity: Sep11TxrepParityReport;
}

export interface Sep11TomlValidationReport {
  ok: boolean;
  signingKeys: string[];
  assetIssuers: string[];
  discrepancies: Sep11TxrepDiagnostic[];
}

interface ParsedLine {
  field: string;
  value: string;
  line: number;
}

interface LineMap {
  byField: Map<string, ParsedLine>;
  fields: Set<string>;
}

const NATIVES = new Set(['native', 'XLM', 'TestXLM']);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function enumName(name: string): string {
  if (/^[A-Z][A-Z0-9_]*$/.test(name)) return name;
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .toUpperCase()
    .replace(/^TX_/, 'TX_');
}

function typeName(name: string): string {
  if (!name) return name;
  if (name.startsWith('envelopeType'))
    return `ENVELOPE_TYPE_${name
      .slice('envelopeType'.length)
      .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
      .toUpperCase()}`;
  if (name.startsWith('memo')) return `MEMO_${name.slice('memo'.length).toUpperCase()}`;
  if (name.startsWith('precond')) return `PRECOND_${name.slice('precond'.length).toUpperCase()}`;
  if (name.startsWith('keyType'))
    return `KEY_TYPE_${name
      .slice('keyType'.length)
      .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
      .toUpperCase()}`;
  if (name.startsWith('signerKeyType'))
    return `SIGNER_KEY_TYPE_${name
      .slice('signerKeyType'.length)
      .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
      .toUpperCase()}`;
  if (name.startsWith('assetType'))
    return `ASSET_TYPE_${name
      .slice('assetType'.length)
      .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
      .toUpperCase()}`;
  if (name.startsWith('operation'))
    return name
      .slice('operation'.length)
      .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
      .toUpperCase();
  return enumName(name);
}

function stripComment(value: string): string {
  const quote: string[] = [];
  let escaped = false;
  for (let i = 0; i < value.length; i++) {
    const char = value[i] as string;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (char === '\\') {
      escaped = true;
      continue;
    }
    if (char === '"') quote.push(char);
  }
  if (quote.length % 2 === 0) {
    const match = value.match(/^("(?:\\.|[^"\\])*"|[^\s(]+)\s*(?:\((.*)\))?\s*$/);
    if (match) return match[1] as string;
  }
  return value.trim();
}

function parseLines(text: string): { map: LineMap; diagnostics: Sep11TxrepDiagnostic[] } {
  const map: LineMap = { byField: new Map(), fields: new Set() };
  const diagnostics: Sep11TxrepDiagnostic[] = [];
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    if (line.trim() === '' || line.startsWith(':')) continue;
    const colon = line.indexOf(':');
    if (colon < 1) {
      diagnostics.push({
        code: 'txrep/syntax',
        severity: 'error',
        line: i + 1,
        message: 'Expected a field followed by ":" and a value.',
      });
      continue;
    }
    const field = line.slice(0, colon).trim();
    if (
      !/^[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z_][A-Za-z0-9_]*|\[\d+\])*?(?:\.[A-Za-z_][A-Za-z0-9_]*)*$/.test(
        field,
      )
    ) {
      diagnostics.push({
        code: 'txrep/syntax',
        severity: 'error',
        line: i + 1,
        field,
        message: `Invalid txrep field syntax "${field}".`,
      });
      continue;
    }
    let value = line.slice(colon + 1).trim();
    if (value.length === 0) {
      diagnostics.push({
        code: 'txrep/syntax',
        severity: 'error',
        line: i + 1,
        field,
        message: 'Txrep field is missing a value.',
      });
      continue;
    }
    value = stripComment(value);
    map.byField.set(field, { field, value, line: i + 1 });
    map.fields.add(field);
  }
  return { map, diagnostics };
}

function integerValue(raw: string, line: number, field: string, min: bigint, max: bigint): bigint {
  let value: bigint;
  try {
    if (/^0[xX][0-9A-Fa-f]+$/.test(raw)) value = BigInt(raw);
    else if (/^0[0-7]+$/.test(raw)) value = BigInt(`0o${raw.slice(1)}`);
    else if (/^[+-]?\d+$/.test(raw)) value = BigInt(raw);
    else throw new Error('not an integer');
  } catch {
    throw new Sep11TxrepError([
      {
        code: 'txrep/integer-range',
        severity: 'error',
        line,
        field,
        message: `Invalid integer value "${raw}".`,
      },
    ]);
  }
  if (value < min || value > max) {
    throw new Sep11TxrepError([
      {
        code: 'txrep/integer-range',
        severity: 'error',
        line,
        field,
        message: `Integer "${raw}" is outside ${min}..${max}.`,
      },
    ]);
  }
  return value;
}

function parseQuoted(raw: string): string {
  if (!raw.startsWith('"')) throw new Error(`Expected a quoted string, received "${raw}".`);
  let result = '';
  for (let i = 1; i < raw.length - 1; i++) {
    const char = raw[i] as string;
    if (char !== '\\') {
      result += char;
      continue;
    }
    i++;
    const escaped = raw[i] as string;
    if (escaped === 'n') result += '\n';
    else if (escaped === 'r') result += '\r';
    else if (escaped === 't') result += '\t';
    else if (escaped === 'x') {
      const hex = raw.slice(i + 1, i + 3);
      if (!/^[0-9A-Fa-f]{2}$/.test(hex)) throw new Error('Invalid hexadecimal string escape.');
      result += String.fromCharCode(parseInt(hex, 16));
      i += 2;
    } else result += escaped;
  }
  return result;
}

function encodeString(value: string): string {
  let output = '"';
  for (const byte of Buffer.from(value, 'utf8')) {
    if (byte === 0x22) output += '\\"';
    else if (byte === 0x5c) output += '\\\\';
    else if (byte === 0x0a) output += '\\n';
    else if (byte === 0x09) output += '\\t';
    else if (byte >= 0x20 && byte <= 0x7e) output += String.fromCharCode(byte);
    else output += `\\x${byte.toString(16).padStart(2, '0')}`;
  }
  return `${output}"`;
}

function isUnion(value: unknown): value is {
  unionName: string;
  _switch: { name: string; value: number };
  _arm: unknown;
  _value: unknown;
  switch(): { name: string; value: number };
  arm(): unknown;
  value(): unknown;
} {
  return (
    isRecord(value) &&
    '_switch' in value &&
    '_value' in value &&
    (value as any).constructor?.unionName !== undefined
  );
}

function isStruct(
  value: unknown,
): value is { _attributes: Record<string, unknown>; toXDR(): Buffer } {
  return isRecord(value) && isRecord(value._attributes);
}

function lineValue(map: LineMap, field: string): ParsedLine | undefined {
  return map.byField.get(field);
}

function rawValue(map: LineMap, field: string, fallback = ''): string {
  return lineValue(map, field)?.value ?? fallback;
}

function unionSwitchName(union: any): string {
  return union.switch().name as string;
}

function unionArmName(union: any): unknown {
  return union.arm();
}

function enumClassNames(constructor: any): string[] {
  if (!constructor._members) return [];
  return Array.from(constructor._members as Map<string, number>).map(([name]) => name);
}

function parseEnum(type: any, raw: string): any {
  if (typeof raw === 'string' && raw.includes('#')) {
    const parts = raw.split('#');
    if (parts.length === 2) {
      const value = Number(parts[1]);
      if (!Number.isSafeInteger(value)) throw new Error(`Invalid enum numeric value "${raw}".`);
      return type._byValue?.get(value) ?? type.fromValue?.(value) ?? value;
    }
  }
  const candidates = enumClassNames(type);
  const exact = candidates.find((name) => typeName(name) === raw || name === raw);
  if (exact) return exact;
  if (type._members instanceof Map) {
    for (const [name, value] of type._members as Map<string, number>) {
      if (String(value) === raw) return name;
    }
  }
  throw new Error(`Unknown enum value "${raw}".`);
}

function strKeyFromPublicKey(union: any): string {
  const switchName = unionSwitchName(union);
  if (switchName === 'keyTypeEd25519' || switchName === 'publicKeyTypeEd25519') {
    return StrKey.encodeEd25519PublicKey(union.value());
  }
  if (switchName === 'keyTypeMuxedEd25519') {
    const med = union.value();
    const ed25519 = med.ed25519() as Buffer;
    const id = med.id().toString();
    return (StrKey as any).encodeMed25519PublicKey(ed25519, BigInt(id));
  }
  throw new Error(`Unsupported account union discriminant "${switchName}".`);
}

function strKeyFromSigner(union: any): string {
  const switchName = unionSwitchName(union);
  const value = union.value();
  if (switchName === 'signerKeyTypeEd25519') return StrKey.encodeEd25519PublicKey(value);
  if (switchName === 'signerKeyTypePreAuthTx') return StrKey.encodePreAuthTx(value);
  if (switchName === 'signerKeyTypeHashX') return StrKey.encodeSha256Hash(value);
  if (switchName === 'signerKeyTypeEd25519SignedPayload') {
    const ed25519 = value.ed25519() as Buffer;
    const payload = value.payload() as Buffer;
    return (StrKey as any).encodeSignedPayload(ed25519, payload);
  }
  throw new Error(`Unsupported signer key discriminant "${switchName}".`);
}

function assetString(asset: any, networkPassphrase?: string): string {
  const switchName = unionSwitchName(asset);
  if (switchName === 'assetTypeNative') {
    if (networkPassphrase?.includes('Testnet')) return 'TestXLM';
    if (networkPassphrase?.includes('Public Global Stellar Network')) return 'XLM';
    return 'native';
  }
  if (switchName === 'assetTypeCreditAlphanum4' || switchName === 'assetTypeCreditAlphanum12') {
    const value = asset.value();
    const codeBuffer = value.assetCode() as Buffer;
    let code = '';
    for (let i = 0; i < codeBuffer.length; i++) {
      const byte = codeBuffer[i] as number;
      if (byte === 0) break;
      code += String.fromCharCode(byte);
    }
    const issuer = strKeyFromPublicKey(value.issuer());
    return `${code}:${issuer}`;
  }
  if (switchName === 'assetTypePoolShare') {
    const value = asset.value() as Buffer;
    return `${Buffer.from(value).toString('hex')}:lp`;
  }
  throw new Error(`Unsupported asset discriminant "${switchName}".`);
}

function parseAsset(raw: string, unionType: any): any {
  if (NATIVES.has(raw)) return new (unionType as any)('assetTypeNative');
  if (raw.endsWith(':lp')) {
    const hex = raw.slice(0, -3);
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) throw new Error(`Invalid liquidity pool ID "${raw}".`);
    return new (unionType as any)('assetTypePoolShare', Buffer.from(hex, 'hex'));
  }
  const colon = raw.indexOf(':');
  if (colon <= 0) throw new Error(`Invalid asset "${raw}".`);
  const code = raw.slice(0, colon);
  const issuer = raw.slice(colon + 1);
  if (code.length > 12) throw new Error(`Asset code exceeds 12 characters.`);
  if (!StrKey.isValidEd25519PublicKey(issuer)) throw new Error(`Invalid asset issuer "${issuer}".`);
  const issuerUnion = new (xdr.PublicKey as any)(
    'publicKeyTypeEd25519',
    StrKey.decodeEd25519PublicKey(issuer),
  );
  if (code.length <= 4) {
    const buffer = Buffer.alloc(4);
    Buffer.from(code, 'ascii').copy(buffer);
    return new (unionType as any)(
      'assetTypeCreditAlphanum4',
      new xdr.AlphaNum4({ assetCode: buffer, issuer: issuerUnion }),
    );
  }
  const buffer = Buffer.alloc(12);
  Buffer.from(code, 'ascii').copy(buffer);
  return new (unionType as any)(
    'assetTypeCreditAlphanum12',
    new xdr.AlphaNum12({ assetCode: buffer, issuer: issuerUnion }),
  );
}

function parseMuxed(raw: string): any {
  if (StrKey.isValidEd25519PublicKey(raw)) {
    return new (xdr.MuxedAccount as any)('keyTypeEd25519', StrKey.decodeEd25519PublicKey(raw));
  }
  if (StrKey.isValidMed25519PublicKey(raw)) {
    const decoded = StrKey.decodeMed25519PublicKey(raw) as unknown as {
      ed25519: Buffer;
      id: bigint;
    };
    const med = new xdr.MuxedAccountMed25519({
      ed25519: decoded.ed25519,
      id: xdr.Uint64.fromString(decoded.id.toString()),
    });
    return new (xdr.MuxedAccount as any)('keyTypeMuxedEd25519', med);
  }
  throw new Error(`Invalid Stellar account "${raw}".`);
}

function parseSigner(raw: string): any {
  if (StrKey.isValidEd25519PublicKey(raw)) {
    return new (xdr.SignerKey as any)('signerKeyTypeEd25519', StrKey.decodeEd25519PublicKey(raw));
  }
  if (raw.startsWith('T'))
    return new (xdr.SignerKey as any)('signerKeyTypePreAuthTx', StrKey.decodePreAuthTx(raw));
  if (raw.startsWith('X'))
    return new (xdr.SignerKey as any)('signerKeyTypeHashX', StrKey.decodeSha256Hash(raw));
  throw new Error(`Invalid signer key "${raw}".`);
}

function primitiveName(type: any): string {
  return typeof type === 'function' ? type.name : '';
}

function buildPrimitive(type: any, raw: string, map: LineMap, field: string): any {
  const name = primitiveName(type);
  if (name === '' && typeof type === 'object' && '_maxLength' in type) {
    if (raw.startsWith('"')) return parseQuoted(raw);
    if (/^(?:[0-9a-fA-F]{2})+$/.test(raw)) {
      const buffer = Buffer.from(raw, 'hex');
      if (
        field.toLowerCase().includes('datavalue') ||
        field.toLowerCase().includes('signature') ||
        field.toLowerCase().includes('payload')
      ) {
        return buffer;
      }
      return buffer.toString('utf8');
    }
    return raw;
  }
  if (name === 'UnsignedInt') {
    const value = integerValue(raw, lineValue(map, field)?.line ?? 1, field, 0n, 4294967295n);
    return Number(value);
  }
  if (name === 'Int') {
    const value = integerValue(
      raw,
      lineValue(map, field)?.line ?? 1,
      field,
      -2147483648n,
      2147483647n,
    );
    return Number(value);
  }
  if (name === 'UnsignedHyper') {
    const value = integerValue(
      raw,
      lineValue(map, field)?.line ?? 1,
      field,
      0n,
      18446744073709551615n,
    );
    return xdr.Uint64.fromString(value.toString());
  }
  if (name === 'Hyper') {
    const value = integerValue(
      raw,
      lineValue(map, field)?.line ?? 1,
      field,
      -9223372036854775808n,
      9223372036854775807n,
    );
    return xdr.Int64.fromString(value.toString());
  }
  if (name === 'Bool') return raw === 'true';
  if (name === 'String') return parseQuoted(raw);
  if (name === 'Opaque') {
    if (raw === '0') return Buffer.alloc(0);
    if (!/^(?:[0-9a-fA-F]{2})+$/.test(raw)) throw new Error(`Invalid opaque hex "${raw}".`);
    return Buffer.from(raw, 'hex');
  }
  if (name === 'VarOpaque') {
    if (raw === '0') return Buffer.alloc(0);
    if (!/^(?:[0-9a-fA-F]{2})+$/.test(raw)) throw new Error(`Invalid opaque hex "${raw}".`);
    return Buffer.from(raw, 'hex');
  }
  if (name === 'Float') return Number(raw);
  if (name === 'Double') return Number(raw);
  if (name === 'Void') return undefined;
  if (type._members instanceof Map || type._byValue instanceof Map) {
    const parsed = parseEnum(type, raw);
    return typeof parsed === 'string' ? new type(parsed) : parsed;
  }
  throw new Error(`Unsupported XDR primitive "${name || String(type)}".`);
}

function serializePrimitive(value: unknown): string {
  if (typeof value === 'number') return Number.isInteger(value) ? String(value) : String(value);
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'string')
    return value.includes('\n') || /["\\]/.test(value) ? encodeString(value) : encodeString(value);
  if (Buffer.isBuffer(value)) return value.length === 0 ? '0' : value.toString('hex');
  if (value && typeof value === 'object' && '_value' in value) {
    const primitive = (value as any)._value;
    if (typeof primitive === 'bigint') return primitive.toString();
    if (typeof primitive === 'number') return primitive.toString();
  }
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  return String(value);
}

export class Sep11TxrepError extends Error {
  diagnostics: Sep11TxrepDiagnostic[];

  constructor(diagnostics: Sep11TxrepDiagnostic[]) {
    super(diagnostics[0]?.message ?? 'Invalid SEP-11 Txrep.');
    this.name = 'Sep11TxrepError';
    this.diagnostics = diagnostics;
  }
}

export class Sep11TxrepEngine {
  networkPassphrase?: string;

  constructor(options: { networkPassphrase?: string } = {}) {
    this.networkPassphrase = options.networkPassphrase;
  }

  encodeXdr(xdrInput: string): string {
    let envelope: xdr.TransactionEnvelope;
    try {
      envelope = xdr.TransactionEnvelope.fromXDR(xdrInput, 'base64');
    } catch (error) {
      throw new Sep11TxrepError([
        {
          code: 'txrep/xdr',
          severity: 'error',
          message: error instanceof Error ? error.message : 'Invalid TransactionEnvelope XDR.',
        },
      ]);
    }
    return this.serialize(envelope);
  }

  fromXdr(xdrInput: string): string {
    return this.encodeXdr(xdrInput);
  }

  encode(xdrInput: string): string {
    return this.encodeXdr(xdrInput);
  }

  serialize(envelopeOrXdr: xdr.TransactionEnvelope | string): string {
    const envelope =
      typeof envelopeOrXdr === 'string'
        ? xdr.TransactionEnvelope.fromXDR(envelopeOrXdr, 'base64')
        : envelopeOrXdr;
    const lines: string[] = [];
    this.serializeEnvelope(envelope, lines);
    return lines.join('\n') + '\n';
  }

  decodeTxrep(txrep: string): Sep11TxrepDecodeResult {
    const result = this.parse(txrep);
    const original = result.xdr;
    const parity = this.verifyRoundTrip(original);
    return { envelope: result.envelope, xdr: original, txrep, parity };
  }

  decode(txrep: string): Sep11TxrepDecodeResult {
    return this.decodeTxrep(txrep);
  }

  parse(txrep: string): Sep11TxrepDecodeResult {
    const parsed = parseLines(txrep);
    if (parsed.diagnostics.length > 0) throw new Sep11TxrepError(parsed.diagnostics);
    const typeLine = lineValue(parsed.map, 'type');
    if (!typeLine) {
      throw new Sep11TxrepError([
        {
          code: 'txrep/unknown-field',
          severity: 'error',
          line: 1,
          field: 'type',
          message: 'Missing required "type" field.',
        },
      ]);
    }
    try {
      const envelope = this.buildEnvelope(parsed.map, typeLine.value);
      const xdrBase64 = envelope.toXDR('base64');
      const normalized = this.serialize(envelope);
      const parity = this.verifyRoundTrip(xdrBase64);
      return { envelope, xdr: xdrBase64, txrep: normalized, parity };
    } catch (error) {
      if (error instanceof Sep11TxrepError) throw error;
      throw new Sep11TxrepError([
        {
          code: 'txrep/xdr',
          severity: 'error',
          line: typeLine.line,
          field: 'type',
          message:
            error instanceof Error ? error.message : 'Could not construct TransactionEnvelope.',
        },
      ]);
    }
  }

  toXdr(txrep: string): string {
    return this.parse(txrep).xdr;
  }

  verifyRoundTrip(xdrInput: string): Sep11TxrepParityReport {
    const diagnostics: Sep11TxrepDiagnostic[] = [];
    let txrep = '';
    let roundTrip = '';
    try {
      txrep = this.encodeXdr(xdrInput);
      const decoded = this.parse(txrep);
      roundTrip = decoded.xdr;
      const originalBytes = Buffer.from(xdrInput, 'base64');
      const roundTripBytes = Buffer.from(roundTrip, 'base64');
      if (!originalBytes.equals(roundTripBytes)) {
        diagnostics.push({
          code: 'txrep/parity',
          severity: 'error',
          message: 'Txrep round-trip XDR differs from the original bytes.',
        });
      }
    } catch (error) {
      if (error instanceof Sep11TxrepError) diagnostics.push(...error.diagnostics);
      else {
        diagnostics.push({
          code: 'txrep/parity',
          severity: 'error',
          message: error instanceof Error ? error.message : 'Txrep round-trip failed.',
        });
      }
    }
    return {
      ok: diagnostics.length === 0,
      originalXdr: xdrInput,
      roundTripXdr: roundTrip,
      txrep,
      semanticParity:
        roundTrip === xdrInput ||
        (roundTrip !== '' &&
          Buffer.from(roundTrip, 'base64').equals(Buffer.from(xdrInput, 'base64'))),
      diagnostics,
    };
  }

  verify(txrep: string): Sep11TxrepParityReport {
    try {
      const decoded = this.parse(txrep);
      return decoded.parity;
    } catch (error) {
      if (error instanceof Sep11TxrepError) {
        return {
          ok: false,
          originalXdr: '',
          roundTripXdr: '',
          txrep,
          semanticParity: false,
          diagnostics: error.diagnostics,
        };
      }
      throw error;
    }
  }

  validateAgainstToml(txrep: string, toml: Record<string, unknown>): Sep11TomlValidationReport {
    const decoded = this.parse(txrep);
    const signingKeys = this.extractSigningKeys(toml);
    const assetIssuers = this.extractAssetIssuers(toml);
    const discrepancies: Sep11TxrepDiagnostic[] = [];
    for (const [, line] of parseLines(txrep).map.byField) {
      const field = line.field;
      if (
        field.endsWith('.sourceAccount') ||
        field.endsWith('.destination') ||
        field.endsWith('.feeSource')
      ) {
        const key = line.value;
        if (
          signingKeys.length > 0 &&
          field.includes('sourceAccount') &&
          !signingKeys.includes(key)
        ) {
          discrepancies.push({
            code: 'txrep/signing-key',
            severity: 'error',
            line: line.line,
            field,
            message: `Transaction source account "${key}" is not listed in stellar.toml signing keys.`,
          });
        }
      }
      if (/^[A-Z0-9]{1,12}:[A-Z2-7]+/.test(line.value) && assetIssuers.length > 0) {
        const issuer = line.value.slice(line.value.indexOf(':') + 1);
        if (!assetIssuers.includes(issuer)) {
          discrepancies.push({
            code: 'txrep/asset-issuer',
            severity: 'error',
            line: line.line,
            field,
            message: `Asset issuer "${issuer}" is not listed in stellar.toml.`,
          });
        }
      }
    }
    if (!decoded.parity.ok) discrepancies.push(...decoded.parity.diagnostics);
    return { ok: discrepancies.length === 0, signingKeys, assetIssuers, discrepancies };
  }

  extractSigningKeys(toml: Record<string, unknown>): string[] {
    const keys: string[] = [];
    const direct = toml.SIGNING_KEY;
    if (typeof direct === 'string') keys.push(direct);
    for (const name of ['VALIDATORS', 'ACCOUNTS', 'SIGNERS']) {
      const value = toml[name];
      if (Array.isArray(value)) {
        for (const item of value) {
          if (isRecord(item)) {
            for (const keyName of ['PUBLIC_KEY', 'SIGNING_KEY', 'ACCOUNT_ID', 'KEY']) {
              if (typeof item[keyName] === 'string') keys.push(item[keyName] as string);
            }
          }
        }
      }
    }
    return Array.from(new Set(keys));
  }

  extractAssetIssuers(toml: Record<string, unknown>): string[] {
    const issuers: string[] = [];
    const currencies = toml.CURRENCIES;
    if (Array.isArray(currencies)) {
      for (const item of currencies) {
        if (isRecord(item) && typeof item.issuer === 'string') issuers.push(item.issuer);
      }
    }
    if (typeof toml.ACCOUNT_ID === 'string') issuers.push(toml.ACCOUNT_ID);
    return Array.from(new Set(issuers));
  }

  private serializeEnvelope(envelope: xdr.TransactionEnvelope, lines: string[]): void {
    const switchName = envelope.switch().name;
    lines.push(`type: ${typeName(switchName)}`);
    if (switchName === 'envelopeTypeTxV0') {
      const value = envelope.value() as xdr.TransactionV0Envelope;
      this.serializeStruct(value, '', lines);
    } else if (switchName === 'envelopeTypeTx') {
      const value = envelope.value() as xdr.TransactionV1Envelope;
      this.serializeStruct(value, '', lines);
    } else if (switchName === 'envelopeTypeTxFeeBump') {
      const value = envelope.value() as xdr.FeeBumpTransactionEnvelope;
      this.serializeStruct(value, 'feeBump', lines);
    }
  }

  private serializeStruct(value: any, path: string, lines: string[]): void {
    if (!value || !value._attributes) return;
    for (const [name, fieldValue] of Object.entries(value._attributes as Record<string, unknown>)) {
      const fieldPath = path ? `${path}.${name}` : name;
      if (fieldValue === undefined) {
        lines.push(`${fieldPath}._present: false`);
      } else if (isUnion(fieldValue)) {
        this.serializeUnion(fieldValue, fieldPath, lines);
      } else if (Array.isArray(fieldValue)) {
        lines.push(`${fieldPath}.len: ${fieldValue.length}`);
        fieldValue.forEach((item, index) => {
          const itemPath = `${fieldPath}[${index}]`;
          if (isUnion(item)) this.serializeUnion(item, itemPath, lines);
          else if (isStruct(item)) this.serializeStruct(item, itemPath, lines);
          else lines.push(`${itemPath}: ${serializePrimitive(item)}`);
        });
      } else if (isStruct(fieldValue)) {
        this.serializeStruct(fieldValue, fieldPath, lines);
      } else {
        lines.push(`${fieldPath}: ${serializePrimitive(fieldValue)}`);
      }
    }
  }

  private serializeUnion(union: any, path: string, lines: string[]): void {
    const unionName = union.constructor?.unionName as string;
    const switchName = unionSwitchName(union);
    if (unionName === 'FeeBumpTransactionInnerTx') {
      lines.push(`${path}.type: ${typeName(switchName)}`);
      const value = union.value();
      if (value) this.serializeStruct(value, path, lines);
      return;
    }
    if (/Ext$/.test(unionName)) {
      const switchValue = union.switch().value ?? union.switch().name;
      lines.push(`${path}.v: ${typeof switchValue === 'number' ? switchValue : 0}`);
      return;
    }
    if (unionName === 'MuxedAccount' || unionName === 'PublicKey') {
      if (switchName === 'keyTypeEd25519' || switchName === 'publicKeyTypeEd25519') {
        lines.push(`${path}: ${strKeyFromPublicKey(union)}`);
        return;
      }
      if (switchName === 'keyTypeMuxedEd25519') {
        lines.push(`${path}: ${strKeyFromPublicKey(union)}`);
        return;
      }
    }
    if (unionName === 'SignerKey') {
      lines.push(`${path}: ${strKeyFromSigner(union)}`);
      return;
    }
    if (unionName === 'Asset' || unionName === 'TrustLineAsset') {
      lines.push(`${path}: ${assetString(union, this.networkPassphrase)}`);
      return;
    }
    lines.push(`${path}.type: ${typeName(switchName)}`);
    const armName = unionArmName(union);
    const value = union.value();
    if (value === undefined) return;
    if (typeof armName === 'string') {
      const armPath = `${path}.${armName}`;
      if (isUnion(value)) this.serializeUnion(value, armPath, lines);
      else if (isStruct(value)) this.serializeStruct(value, armPath, lines);
      else if (Buffer.isBuffer(value)) lines.push(`${armPath}: ${value.toString('hex')}`);
      else lines.push(`${armPath}: ${serializePrimitive(value)}`);
    } else if (isStruct(value)) {
      this.serializeStruct(value, path, lines);
    }
  }

  private buildEnvelope(map: LineMap, typeRaw: string): xdr.TransactionEnvelope {
    let switchName: string;
    if (typeRaw === 'ENVELOPE_TYPE_TX_V0') switchName = 'envelopeTypeTxV0';
    else if (typeRaw === 'ENVELOPE_TYPE_TX') switchName = 'envelopeTypeTx';
    else if (typeRaw === 'ENVELOPE_TYPE_TX_FEE_BUMP') switchName = 'envelopeTypeTxFeeBump';
    else if (/^EnvelopeType#/.test(typeRaw)) {
      const value = Number(typeRaw.split('#')[1]);
      switchName = (xdr.EnvelopeType as any)._byValue?.get(value)?.name ?? '';
    } else switchName = '';
    if (!switchName) throw new Error(`Unknown TransactionEnvelope type "${typeRaw}".`);

    if (switchName === 'envelopeTypeTxV0') {
      const tx = this.buildStruct(xdr.TransactionV0, map, 'tx') as xdr.TransactionV0;
      const signatures = this.buildSignatures(map, 'signatures');
      return new (xdr.TransactionEnvelope as any)(
        'envelopeTypeTxV0',
        new xdr.TransactionV0Envelope({ tx, signatures }),
      );
    }
    if (switchName === 'envelopeTypeTx') {
      const tx = this.buildStruct(xdr.Transaction, map, 'tx') as xdr.Transaction;
      const signatures = this.buildSignatures(map, 'signatures');
      return new (xdr.TransactionEnvelope as any)(
        'envelopeTypeTx',
        new xdr.TransactionV1Envelope({ tx, signatures }),
      );
    }
    const tx = this.buildFeeBumpTransaction(map);
    const signatures = this.buildSignatures(map, 'feeBump.signatures');
    return new (xdr.TransactionEnvelope as any)(
      'envelopeTypeTxFeeBump',
      new xdr.FeeBumpTransactionEnvelope({ tx, signatures }),
    );
  }

  private buildFeeBumpTransaction(map: LineMap): xdr.FeeBumpTransaction {
    const feeSource = parseMuxed(rawValue(map, 'feeBump.tx.feeSource'));
    const feeValue = integerValue(
      rawValue(map, 'feeBump.tx.fee', '0'),
      lineValue(map, 'feeBump.tx.fee')?.line ?? 1,
      'feeBump.tx.fee',
      0n,
      9223372036854775807n,
    );
    const innerType = rawValue(map, 'feeBump.tx.innerTx.type', 'ENVELOPE_TYPE_TX');
    let innerTx: any;
    if (innerType === 'ENVELOPE_TYPE_TX_V0') {
      const tx = this.buildStruct(xdr.TransactionV0, map, 'feeBump.tx.innerTx');
      innerTx = new (xdr.FeeBumpTransactionInnerTx as any)(
        'envelopeTypeTxV0',
        new xdr.TransactionV0Envelope({
          tx,
          signatures: this.buildSignatures(map, 'feeBump.tx.innerTx.signatures'),
        }),
      );
    } else {
      const tx = this.buildStruct(xdr.Transaction, map, 'feeBump.tx.innerTx.tx');
      innerTx = new (xdr.FeeBumpTransactionInnerTx as any)(
        'envelopeTypeTx',
        new xdr.TransactionV1Envelope({
          tx,
          signatures: this.buildSignatures(map, 'feeBump.tx.innerTx.signatures'),
        }),
      );
    }
    return new xdr.FeeBumpTransaction({
      feeSource,
      fee: xdr.Int64.fromString(feeValue.toString()),
      innerTx,
      ext: new xdr.FeeBumpTransactionExt(0),
    });
  }

  private buildSignatures(map: LineMap, path: string): xdr.DecoratedSignature[] {
    const lenLine = lineValue(map, `${path}.len`);
    if (!lenLine) return [];
    const len = Number(integerValue(lenLine.value, lenLine.line, `${path}.len`, 0n, 20n));
    const signatures: xdr.DecoratedSignature[] = [];
    for (let i = 0; i < len; i++) {
      const hintRaw = rawValue(map, `${path}[${i}].hint`, '00000000');
      const signatureRaw = rawValue(map, `${path}[${i}].signature`, '00');
      if (!/^(?:[0-9a-fA-F]{2})+$/.test(hintRaw))
        throw new Error(`Invalid signature hint at ${path}[${i}].hint.`);
      if (!/^(?:[0-9a-fA-F]{2})+$/.test(signatureRaw))
        throw new Error(`Invalid signature at ${path}[${i}].signature.`);
      signatures.push(
        new xdr.DecoratedSignature({
          hint: Buffer.from(hintRaw, 'hex'),
          signature: Buffer.from(signatureRaw, 'hex'),
        }),
      );
    }
    return signatures;
  }

  private buildStruct(type: any, map: LineMap, path: string): any {
    const attrs: Record<string, unknown> = {};
    for (const [name, fieldType] of type._fields as Array<[string, any]>) {
      const fieldPath = path ? `${path}.${name}` : name;
      const present = lineValue(map, `${fieldPath}._present`);
      if (present && present.value === 'false') {
        attrs[name] = undefined;
        continue;
      }
      if (fieldType.constructor?.name === 'Option') {
        attrs[name] = this.buildType(fieldType._childType, map, fieldPath);
        continue;
      }
      if (typeof fieldType._childType !== 'undefined') {
        const lenLine = lineValue(map, `${fieldPath}.len`);
        const len = lenLine
          ? Number(
              integerValue(
                lenLine.value,
                lenLine.line,
                `${fieldPath}.len`,
                0n,
                BigInt(fieldType._maxLength ?? 100),
              ),
            )
          : 0;
        const values: unknown[] = [];
        for (let i = 0; i < len; i++)
          values.push(this.buildType(fieldType._childType, map, `${fieldPath}[${i}]`));
        attrs[name] = values;
      } else if (fieldType._length !== undefined) {
        const line = lineValue(map, fieldPath);
        attrs[name] = line
          ? Buffer.from(line.value === '0' ? '' : line.value, 'hex')
          : Buffer.alloc(fieldType._length);
      } else if (fieldType.unionName) {
        attrs[name] = this.buildUnion(fieldType, map, fieldPath);
      } else if (fieldType._fields) {
        const present = lineValue(map, `${fieldPath}._present`);
        if (present && present.value === 'false') attrs[name] = undefined;
        else attrs[name] = this.buildStruct(fieldType, map, fieldPath);
      } else {
        const line = lineValue(map, fieldPath);
        attrs[name] = line
          ? buildPrimitive(fieldType, line.value, map, fieldPath)
          : this.defaultPrimitive(fieldType);
      }
    }
    return new type(attrs);
  }

  private buildType(type: any, map: LineMap, path: string): any {
    if (typeof type._childType !== 'undefined') {
      return this.buildFixedArray(type, map, path);
    }
    if (type._length !== undefined) {
      const line = lineValue(map, path);
      return line
        ? Buffer.from(line.value === '0' ? '' : line.value, 'hex')
        : Buffer.alloc(type._length);
    }
    if (type.unionName) return this.buildUnion(type, map, path);
    if (type._fields) return this.buildStruct(type, map, path);
    const line = lineValue(map, path);
    return line ? buildPrimitive(type, line.value, map, path) : this.defaultPrimitive(type);
  }

  private buildFixedArray(type: any, map: LineMap, path: string): unknown[] {
    const values: unknown[] = [];
    for (let i = 0; i < type._length; i++)
      values.push(this.buildType(type._childType, map, `${path}[${i}]`));
    return values;
  }

  private buildUnion(type: any, map: LineMap, path: string): any {
    const unionName = type.unionName as string;
    const typeLine = lineValue(map, `${path}.type`);
    let switchName: string | undefined;
    if (/Ext$/.test(unionName)) {
      const line = lineValue(map, `${path}.v`);
      const value = line ? Number(line.value) : 0;
      if (!Number.isSafeInteger(value) || value < 0)
        throw new Error(`Invalid extension value at "${path}.v".`);
      return new (type as any)(value);
    } else if (unionName === 'MuxedAccount') {
      const line = lineValue(map, path);
      if (line) return parseMuxed(line.value);
      switchName = 'keyTypeEd25519';
    } else if (unionName === 'PublicKey') {
      const line = lineValue(map, path);
      if (line) {
        if (!StrKey.isValidEd25519PublicKey(line.value))
          throw new Error(`Invalid public key "${line.value}".`);
        return new (type as any)('publicKeyTypeEd25519', StrKey.decodeEd25519PublicKey(line.value));
      }
      switchName = 'publicKeyTypeEd25519';
    } else if (unionName === 'SignerKey') {
      const line = lineValue(map, path);
      if (line) return parseSigner(line.value);
      switchName = 'signerKeyTypeEd25519';
    } else if (unionName === 'Asset' || unionName === 'TrustLineAsset') {
      const line = lineValue(map, path);
      if (line) return parseAsset(line.value, type);
      switchName = 'assetTypeNative';
    } else {
      if (!typeLine) {
        const first = Array.from(type._switches?.keys?.() ?? []).find((key: any) => key?.name);
        switchName = (first as any)?.name;
      } else {
        switchName = this.matchUnionSwitch(type, typeLine.value);
      }
      if (!switchName) throw new Error(`Missing or unknown union discriminant at "${path}.type".`);
    }

    let arm: any = undefined;
    for (const [enumValue, armValue] of type._switches as Map<any, any>) {
      if (enumValue.name === switchName) {
        arm = armValue;
        break;
      }
    }
    if (typeof arm === 'string') {
      const armType = type._arms?.[arm];
      if (armType && typeof armType !== 'object') {
        const armValue = this.buildType(armType, map, `${path}.${arm}`);
        return new (type as any)(switchName, armValue);
      }
      if (armType && armType._fields) {
        const armValue = this.buildStruct(armType, map, `${path}.${arm}`);
        return new (type as any)(switchName, armValue);
      }
      if (armType) {
        const armValue = this.buildType(armType, map, `${path}.${arm}`);
        return new (type as any)(switchName, armValue);
      }
      const line = lineValue(map, `${path}.${arm}`);
      return line ? new (type as any)(switchName, line.value) : new (type as any)(switchName);
    }
    if (typeof arm === 'function') return new (type as any)(switchName);
    return new (type as any)(switchName);
  }

  private matchUnionSwitch(type: any, raw: string): string | undefined {
    for (const enumValue of type._switches?.keys?.() ?? []) {
      if (enumValue.name === raw || typeName(enumValue.name) === raw) return enumValue.name;
    }
    if (raw.includes('#')) {
      const value = Number(raw.split('#')[1]);
      for (const enumValue of type._switches?.keys?.() ?? []) {
        if (enumValue.value === value) return enumValue.name;
      }
    }
    return undefined;
  }

  private defaultPrimitive(type: any): unknown {
    const name = primitiveName(type);
    if (name === 'UnsignedInt' || name === 'Int' || name === 'Float' || name === 'Double') return 0;
    if (name === 'UnsignedHyper') return xdr.Uint64.fromString('0');
    if (name === 'Hyper') return xdr.Int64.fromString('0');
    if (name === 'Bool') return false;
    if (name === 'String') return '';
    if (name === 'Opaque' || name === 'VarOpaque') return Buffer.alloc(0);
    if (type._members instanceof Map) return type._members.keys().next().value;
    return undefined;
  }
}
