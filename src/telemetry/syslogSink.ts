/**
 * RFC 5424 structured syslog and systemd-journald JSON sink for compliance
 * daemons and enterprise SIEM pipelines (Splunk, QRadar, Graylog, Loki).
 *
 * Diagnostics and daemon alerts are rendered either as RFC 5424 messages or
 * as single-line journald JSON records, and an optional transport delivers
 * RFC 5424 messages over UDP or TCP (with RFC 6587 octet counting on TCP).
 * Socket factories are injectable so tests and callers can replace the
 * network without opening a real socket.
 */
import { Buffer } from 'node:buffer';
import { createSocket } from 'node:dgram';
import { createConnection } from 'node:net';
import { hostname as osHostname } from 'node:os';
import type { Diagnostic, LintResult, Position } from '../types.js';

/** RFC 5424 severity names. */
const SEVERITY_CODE_TABLE = {
  emergency: 0,
  alert: 1,
  critical: 2,
  error: 3,
  warning: 4,
  notice: 5,
  info: 6,
  debug: 7,
} as const;

/** RFC 5424 severity names. */
export type SyslogSeverityName = keyof typeof SEVERITY_CODE_TABLE;

/** A severity name or its RFC 5424 numeric code (0-7). */
export type SyslogSeverityInput = SyslogSeverityName | number;

/** RFC 5424 facility names. */
const FACILITY_CODE_TABLE = {
  kern: 0,
  user: 1,
  mail: 2,
  daemon: 3,
  auth: 4,
  syslog: 5,
  lpr: 6,
  news: 7,
  uucp: 8,
  cron: 9,
  authpriv: 10,
  ftp: 11,
  ntp: 12,
  audit: 13,
  alert: 14,
  clock: 15,
  local0: 16,
  local1: 17,
  local2: 18,
  local3: 19,
  local4: 20,
  local5: 21,
  local6: 22,
  local7: 23,
} as const;

/** RFC 5424 facility names. */
export type SyslogFacilityName = keyof typeof FACILITY_CODE_TABLE;

/** A facility name or its RFC 5424 numeric code (0-23). */
export type SyslogFacilityInput = SyslogFacilityName | number;

/** Numeric code for every RFC 5424 severity name. */
export const SYSLOG_SEVERITY_CODES: Readonly<Record<SyslogSeverityName, number>> =
  SEVERITY_CODE_TABLE;

/** Numeric code for every RFC 5424 facility name. */
export const SYSLOG_FACILITIES: Readonly<Record<SyslogFacilityName, number>> = FACILITY_CODE_TABLE;

const SEVERITY_BY_NAME = new Map<string, number>(Object.entries(SEVERITY_CODE_TABLE));
const FACILITY_BY_NAME = new Map<string, number>(Object.entries(FACILITY_CODE_TABLE));

/** Default structured-data enterprise id for stellar-toml-lint. */
export const DEFAULT_SD_ID = 'stellar@32473';

/** Default APP-NAME and journald SYSLOG_IDENTIFIER. */
export const DEFAULT_SYSLOG_APP_NAME = 'stellar-toml-lint';

/** Default payload cap, in UTF-8 bytes, before transport framing. */
export const DEFAULT_SYSLOG_MAX_BYTES = 8192;

/** Resolves an RFC 5424 severity name or code to its numeric code. */
export function resolveSyslogSeverity(severity: SyslogSeverityInput): number {
  if (typeof severity === 'number') {
    if (!Number.isInteger(severity) || severity < 0 || severity > 7) {
      throw new RangeError(`Syslog severity must be an integer between 0 and 7 (got ${severity})`);
    }
    return severity;
  }
  const code = SEVERITY_BY_NAME.get(severity);
  if (code === undefined) throw new RangeError(`Unknown syslog severity "${severity}"`);
  return code;
}

/** Resolves an RFC 5424 facility name or code to its numeric code. */
export function resolveSyslogFacility(facility: SyslogFacilityInput): number {
  if (typeof facility === 'number') {
    if (!Number.isInteger(facility) || facility < 0 || facility > 23) {
      throw new RangeError(`Syslog facility must be an integer between 0 and 23 (got ${facility})`);
    }
    return facility;
  }
  const code = FACILITY_BY_NAME.get(facility);
  if (code === undefined) throw new RangeError(`Unknown syslog facility "${facility}"`);
  return code;
}

/**
 * Replaces every control character (including CR/LF) and Unicode line
 * separator with a space so untrusted values cannot inject log lines.
 */
export function sanitizeControlCharacters(value: string): string {
  return value.replace(/[\p{Cc}\u2028\u2029]/gu, ' ');
}

/** Escapes an RFC 5424 SD-PARAM value (`"`, `\`, and `]`). */
export function escapeSdParam(value: string): string {
  return sanitizeControlCharacters(value)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\]/g, '\\]');
}

/** Validates an RFC 5424 STRUCTURED-DATA SD-NAME. */
export function validateSdId(sdId: string): string {
  if (sdId.length < 1 || sdId.length > 32) {
    throw new RangeError('SD-ID must be between 1 and 32 ASCII characters');
  }
  for (const char of sdId) {
    const code = char.charCodeAt(0);
    if (code < 33 || code > 126 || char === '"' || char === '=' || char === ']') {
      throw new RangeError(`Invalid SD-ID "${sdId}"`);
    }
  }
  return sdId;
}

/**
 * Formats a timestamp for RFC 5424, returning NILVALUE `-` when missing or
 * invalid. Dates use RFC 3339 UTC; valid timestamp strings keep their offset.
 */
export function formatSyslogTimestamp(value: Date | string | undefined): string {
  if (value === undefined) return '-';
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? '-' : value.toISOString();
  }
  const text = value.trim();
  if (!RFC3339_TIMESTAMP.test(text) || Number.isNaN(Date.parse(text))) return '-';
  return text;
}

const RFC3339_TIMESTAMP =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/;

/** Formats one RFC 5424 header field, falling back to NILVALUE `-`. */
export function formatHeaderField(
  value: string | undefined,
  maxLength: number,
  fallback = '-',
): string {
  if (value === undefined) return fallback;
  const trimmed = value.trim();
  if (trimmed === '' || trimmed === '-') return '-';
  const printable = trimmed.replace(/[^!-~]/g, '_');
  return printable.slice(0, maxLength);
}

/** One diagnostic or daemon alert formatted into syslog/journald fields. */
export interface SyslogEvent {
  message: string;
  severity: SyslogSeverityInput;
  ruleId?: string;
  category?: string;
  domain?: string;
  file?: string;
  path?: string;
  position?: Position;
  helpUri?: string;
  fixable?: boolean;
  /** Per-event timestamp override. */
  timestamp?: Date | string;
}

/** Formatting options shared by the RFC 5424 and journald renderers. */
export interface SyslogFormatOptions {
  facility?: SyslogFacilityInput;
  hostname?: string;
  appName?: string;
  procId?: string;
  msgId?: string;
  sdId?: string;
  domain?: string;
  timestamp?: Date | string;
}

/** Options for journald JSON output. */
export interface JournaldFormatOptions {
  appName?: string;
  domain?: string;
}

interface Rfc5424RenderOptions {
  facility: number;
  hostname?: string;
  appName: string;
  procId?: string;
  msgId?: string;
  sdId: string;
  timestamp?: Date | string;
}

function formatStructuredData(sdId: string, event: SyslogEvent): string {
  const params: string[] = [];
  const add = (name: string, value: string): void => {
    params.push(`${name}="${escapeSdParam(value)}"`);
  };
  if (event.ruleId !== undefined) add('rule', event.ruleId);
  if (event.category !== undefined) add('category', event.category);
  if (event.domain !== undefined) add('domain', event.domain);
  if (event.file !== undefined) add('file', event.file);
  if (event.path !== undefined) add('path', event.path);
  if (event.position !== undefined) {
    add('line', String(event.position.line));
    add('column', String(event.position.column));
  }
  if (event.helpUri !== undefined) add('helpUri', event.helpUri);
  if (event.fixable !== undefined) add('fixable', String(event.fixable));
  if (params.length === 0) return '-';
  return `[${sdId} ${params.join(' ')}]`;
}

function renderRfc5424(event: SyslogEvent, options: Rfc5424RenderOptions): string {
  const severity = resolveSyslogSeverity(event.severity);
  const priority = options.facility * 8 + severity;
  const timestamp = formatSyslogTimestamp(event.timestamp ?? options.timestamp);
  const hostname = formatHeaderField(options.hostname, 255);
  const appName = formatHeaderField(options.appName, 48, DEFAULT_SYSLOG_APP_NAME);
  const procId = formatHeaderField(options.procId, 128);
  const msgId = formatHeaderField(options.msgId, 32);
  const structuredData = formatStructuredData(options.sdId, event);
  const message = sanitizeControlCharacters(event.message);
  const messageSuffix = message === '' ? '' : ` ${message}`;
  return `<${priority}>1 ${timestamp} ${hostname} ${appName} ${procId} ${msgId} ${structuredData}${messageSuffix}`;
}

/**
 * Formats one diagnostic or alert as a single RFC 5424 syslog message.
 *
 * Fields omitted from `options` render as NILVALUE `-`; `APP-NAME` defaults to
 * `stellar-toml-lint`. Pass explicit options to supply host, process id, or
 * message id from the caller.
 */
export function formatRfc5424(event: SyslogEvent, options: SyslogFormatOptions = {}): string {
  return renderRfc5424(event, {
    facility: resolveSyslogFacility(options.facility ?? 'local0'),
    hostname: options.hostname,
    appName: options.appName ?? DEFAULT_SYSLOG_APP_NAME,
    procId: options.procId,
    msgId: options.msgId,
    sdId: validateSdId(options.sdId ?? DEFAULT_SD_ID),
    timestamp: options.timestamp,
  });
}

function journaldField(value: string | undefined, fallback: string): string {
  if (value === undefined || value === '') return fallback;
  return sanitizeControlCharacters(value);
}

function renderJournaldRecord(event: SyslogEvent, options: JournaldFormatOptions): string {
  const record = {
    PRIORITY: String(resolveSyslogSeverity(event.severity)),
    SYSLOG_IDENTIFIER: journaldField(options.appName, DEFAULT_SYSLOG_APP_NAME),
    CODE_FILE: journaldField(event.file, '-'),
    STELLAR_RULE_ID: journaldField(event.ruleId, '-'),
    STELLAR_DOMAIN: journaldField(event.domain ?? options.domain, '-'),
    MESSAGE: sanitizeControlCharacters(event.message),
  };
  return JSON.stringify(record);
}

/** Formats one diagnostic or alert as one compact journald JSON line. */
export function formatJournaldRecord(
  event: SyslogEvent,
  options: JournaldFormatOptions = {},
): string {
  return renderJournaldRecord(event, options);
}

/** Context supplied when converting a diagnostic into a syslog event. */
export interface DiagnosticContext {
  file?: string;
  domain?: string;
  timestamp?: Date | string;
}

/** Converts a linter diagnostic into a syslog event. */
export function diagnosticEvent(
  diagnostic: Diagnostic,
  context: DiagnosticContext = {},
): SyslogEvent {
  return {
    message: diagnostic.message,
    severity: diagnostic.severity,
    ruleId: diagnostic.rule,
    category: diagnostic.category,
    domain: context.domain,
    file: context.file,
    path: diagnostic.path,
    position: diagnostic.position,
    helpUri: diagnostic.helpUri,
    fixable: diagnostic.fix !== undefined,
    timestamp: context.timestamp,
  };
}

/**
 * Formats an entire lint result as newline-delimited RFC 5424 messages.
 * Clean results produce no output.
 */
export function formatSyslog(
  result: LintResult,
  filename = 'stellar.toml',
  options: SyslogFormatOptions = {},
): string {
  if (result.diagnostics.length === 0) return '';
  const timestamp = options.timestamp ?? new Date();
  const sink = new StructuredSyslogSink({ ...options, timestamp });
  const lines = result.diagnostics.map((diagnostic) =>
    sink.formatDiagnostic(diagnostic, { file: filename }),
  );
  return `${lines.join('\n')}\n`;
}

/**
 * Formats an entire lint result as newline-delimited journald JSON records.
 * Clean results produce no output.
 */
export function formatJournald(
  result: LintResult,
  filename = 'stellar.toml',
  options: JournaldFormatOptions = {},
): string {
  if (result.diagnostics.length === 0) return '';
  const sink = new StructuredSyslogSink({
    appName: options.appName,
    domain: options.domain,
  });
  const lines = result.diagnostics.map((diagnostic) =>
    sink.formatDiagnosticJournald(diagnostic, { file: filename }),
  );
  return `${lines.join('\n')}\n`;
}

/** Transport protocols supported by {@link StructuredSyslogSink}. */
export type SyslogTransportProtocol = 'udp' | 'tcp';

/** Minimal UDP socket contract, injectable for tests and custom transports. */
export interface SyslogUdpSocket {
  send(message: Uint8Array, port: number, host: string): Promise<void>;
  close(): void;
}

/** Minimal TCP socket contract, injectable for tests and custom transports. */
export interface SyslogTcpSocket {
  write(message: Uint8Array): Promise<void>;
  end(): void;
}

/** Creates a UDP socket for one send operation. */
export type SyslogUdpSocketFactory = () => SyslogUdpSocket;

/** Connects a TCP socket for one send operation. */
export type SyslogTcpSocketFactory = (host: string, port: number) => Promise<SyslogTcpSocket>;

/** Optional UDP/TCP syslog delivery configuration. */
export interface SyslogTransportOptions {
  protocol: SyslogTransportProtocol;
  host?: string;
  port?: number;
  /** Maximum UTF-8 payload bytes before transport framing. */
  maxMessageBytes?: number;
  udpSocketFactory?: SyslogUdpSocketFactory;
  tcpSocketFactory?: SyslogTcpSocketFactory;
}

interface ResolvedTransport {
  protocol: SyslogTransportProtocol;
  host: string;
  port: number;
  maxMessageBytes: number;
  udpSocketFactory: SyslogUdpSocketFactory;
  tcpSocketFactory: SyslogTcpSocketFactory;
}

/**
 * Wraps a callback-style socket operation in a promise, rejecting when the
 * callback receives an error.
 */
export function socketCallbackPromise(
  invoke: (done: (error?: Error | null) => void) => void,
): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    invoke((error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

function defaultUdpSocketFactory(): SyslogUdpSocket {
  const socket = createSocket('udp4');
  return {
    send: (message, port, host) =>
      socketCallbackPromise((done) => {
        socket.send(Buffer.from(message), port, host, done);
      }),
    close: () => {
      socket.close();
    },
  };
}

function defaultTcpSocketFactory(host: string, port: number): Promise<SyslogTcpSocket> {
  return new Promise((resolve, reject) => {
    const socket = createConnection({ host, port });
    socket.once('error', reject);
    socket.once('connect', () => {
      resolve({
        write: (message) =>
          socketCallbackPromise((done) => {
            socket.write(Buffer.from(message), done);
          }),
        end: () => {
          socket.end();
        },
      });
    });
  });
}

function resolveTransport(
  options: SyslogTransportOptions | undefined,
): ResolvedTransport | undefined {
  if (options === undefined) return undefined;
  if (options.protocol !== 'udp' && options.protocol !== 'tcp') {
    throw new RangeError(`Unsupported syslog transport protocol "${String(options.protocol)}"`);
  }
  const port = options.port ?? 514;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new RangeError('Syslog transport port must be an integer between 1 and 65535');
  }
  const maxMessageBytes = options.maxMessageBytes ?? DEFAULT_SYSLOG_MAX_BYTES;
  if (!Number.isInteger(maxMessageBytes) || maxMessageBytes < 1) {
    throw new RangeError('Syslog maxMessageBytes must be a positive integer');
  }
  return {
    protocol: options.protocol,
    host: options.host ?? '127.0.0.1',
    port,
    maxMessageBytes,
    udpSocketFactory: options.udpSocketFactory ?? defaultUdpSocketFactory,
    tcpSocketFactory: options.tcpSocketFactory ?? defaultTcpSocketFactory,
  };
}

/** Result of performing UTF-8-aware truncation. */
export interface Utf8Truncation {
  text: string;
  bytes: number;
  truncated: boolean;
}

function wellFormed(value: string): string {
  return value.replace(
    /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g,
    '\uFFFD',
  );
}

/**
 * Truncates `value` to at most `maxBytes` UTF-8 octets without splitting a
 * multi-byte code point, replacing lone surrogates with U+FFFD first.
 */
export function truncateUtf8(value: string, maxBytes: number): Utf8Truncation {
  if (!Number.isInteger(maxBytes) || maxBytes < 1) {
    throw new RangeError('maxBytes must be a positive integer');
  }
  const normalized = wellFormed(value);
  let text = '';
  let bytes = 0;
  for (const char of normalized) {
    const size = Buffer.byteLength(char, 'utf8');
    if (bytes + size > maxBytes) {
      return { text, bytes, truncated: true };
    }
    text += char;
    bytes += size;
  }
  return { text, bytes, truncated: false };
}

/**
 * Frames a non-empty payload using RFC 6587 octet counting:
 * `MSG-LEN SP SYSLOG-MSG`, where `MSG-LEN` is the UTF-8 payload byte length.
 */
export function octetCountFrame(message: string | Uint8Array): Buffer {
  const payload =
    typeof message === 'string' ? Buffer.from(wellFormed(message), 'utf8') : Buffer.from(message);
  if (payload.length === 0) {
    throw new RangeError('RFC 6587 octet-counted frame cannot carry an empty message');
  }
  return Buffer.concat([Buffer.from(`${payload.length} `, 'ascii'), payload]);
}

/** Outcome of sending one syslog message through a transport. */
export interface SyslogSendResult {
  protocol: SyslogTransportProtocol;
  /** The UTF-8 message payload after truncation. */
  message: string;
  /** UTF-8 byte length of {@link message}. */
  byteLength: number;
  truncated: boolean;
  /** True when RFC 6587 octet-counted framing was prepended (TCP). */
  framed: boolean;
}

/** Options for {@link StructuredSyslogSink}. */
export interface StructuredSyslogSinkOptions extends SyslogFormatOptions {
  clock?: () => Date;
  transport?: SyslogTransportOptions;
}

/**
 * Formats diagnostics and daemon alerts as RFC 5424 syslog or journald JSON,
 * and optionally sends RFC 5424 messages over UDP or TCP.
 */
export class StructuredSyslogSink {
  private readonly formatOptions: Rfc5424RenderOptions;
  private readonly domain: string | undefined;
  private readonly clock: () => Date;
  private readonly transport: ResolvedTransport | undefined;

  constructor(options: StructuredSyslogSinkOptions = {}) {
    this.formatOptions = {
      facility: resolveSyslogFacility(options.facility ?? 'local0'),
      hostname: options.hostname ?? osHostname(),
      appName: options.appName ?? DEFAULT_SYSLOG_APP_NAME,
      procId: options.procId ?? String(process.pid),
      msgId: options.msgId ?? '-',
      sdId: validateSdId(options.sdId ?? DEFAULT_SD_ID),
      timestamp: options.timestamp,
    };
    this.domain = options.domain;
    this.clock = options.clock ?? (() => new Date());
    this.transport = resolveTransport(options.transport);
  }

  /** Formats a diagnostic or daemon alert as one RFC 5424 message. */
  format(event: SyslogEvent): string {
    const timestamp = event.timestamp ?? this.formatOptions.timestamp ?? this.clock();
    const domain = event.domain ?? this.domain;
    return renderRfc5424({ ...event, domain, timestamp }, this.formatOptions);
  }

  /** Formats a diagnostic or daemon alert as one journald JSON line. */
  formatJournald(event: SyslogEvent): string {
    return renderJournaldRecord(event, {
      appName: this.formatOptions.appName,
      domain: this.domain,
    });
  }

  /** Formats a linter diagnostic as one RFC 5424 message. */
  formatDiagnostic(diagnostic: Diagnostic, context: DiagnosticContext = {}): string {
    return this.format(this.eventFor(diagnostic, context));
  }

  /** Formats a linter diagnostic as one journald JSON line. */
  formatDiagnosticJournald(diagnostic: Diagnostic, context: DiagnosticContext = {}): string {
    return this.formatJournald(this.eventFor(diagnostic, context));
  }

  /** Formats and sends an advisory/daemon event over the configured transport. */
  async send(event: SyslogEvent): Promise<SyslogSendResult> {
    return this.sendRaw(this.format(event));
  }

  /** Formats and sends a diagnostic over the configured transport. */
  async sendDiagnostic(
    diagnostic: Diagnostic,
    context: DiagnosticContext = {},
  ): Promise<SyslogSendResult> {
    return this.sendRaw(this.formatDiagnostic(diagnostic, context));
  }

  /**
   * Truncates a raw RFC 5424 message safely at a UTF-8 boundary and delivers
   * it. UDP sends one raw datagram; TCP writes an RFC 6587 octet-counted
   * frame. Throws when no transport was configured or the payload cannot fit
   * in any code point budget.
   */
  async sendRaw(message: string): Promise<SyslogSendResult> {
    const transport = this.transport;
    if (transport === undefined) {
      throw new Error('Syslog transport is not configured');
    }
    if (message === '') {
      throw new RangeError('Cannot send an empty syslog message');
    }
    const truncated = truncateUtf8(sanitizeControlCharacters(message), transport.maxMessageBytes);
    if (truncated.text.length === 0) {
      throw new RangeError('Syslog message cannot fit within maxMessageBytes');
    }
    if (transport.protocol === 'udp') {
      const socket = transport.udpSocketFactory();
      try {
        await socket.send(Buffer.from(truncated.text, 'utf8'), transport.port, transport.host);
      } finally {
        socket.close();
      }
    } else {
      const socket = await transport.tcpSocketFactory(transport.host, transport.port);
      try {
        await socket.write(octetCountFrame(truncated.text));
      } finally {
        socket.end();
      }
    }
    return {
      protocol: transport.protocol,
      message: truncated.text,
      byteLength: truncated.bytes,
      truncated: truncated.truncated,
      framed: transport.protocol === 'tcp',
    };
  }

  private eventFor(diagnostic: Diagnostic, context: DiagnosticContext): SyslogEvent {
    return diagnosticEvent(diagnostic, {
      file: context.file,
      domain: context.domain ?? this.domain,
      timestamp: context.timestamp,
    });
  }
}
