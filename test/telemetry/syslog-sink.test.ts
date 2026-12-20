import { describe, expect, it } from 'vitest';
import { Buffer } from 'node:buffer';
import { createServer, type AddressInfo } from 'node:net';
import { createSocket as createUdpSocket } from 'node:dgram';
import { hostname as osHostname } from 'node:os';
import {
  DEFAULT_SD_ID,
  DEFAULT_SYSLOG_APP_NAME,
  SYSLOG_FACILITIES,
  SYSLOG_SEVERITY_CODES,
  StructuredSyslogSink,
  diagnosticEvent,
  escapeSdParam,
  formatHeaderField,
  formatJournald,
  formatJournaldRecord,
  formatRfc5424,
  formatSyslog,
  formatSyslogTimestamp,
  octetCountFrame,
  resolveSyslogFacility,
  resolveSyslogSeverity,
  sanitizeControlCharacters,
  socketCallbackPromise,
  truncateUtf8,
  validateSdId,
} from '../../src/telemetry/syslogSink.js';
import type { SyslogTcpSocket, SyslogUdpSocket } from '../../src/telemetry/syslogSink.js';
import type { Diagnostic, LintResult } from '../../src/types.js';

const baseDiagnostic: Diagnostic = {
  rule: 'network/passphrase',
  severity: 'error',
  category: 'network',
  message: 'bad\npassphrase',
  path: 'NETWORK_PASSPHRASE',
  position: { line: 5, column: 1 },
  helpUri: 'https://example/spec',
  suggestion: 'fix it',
  fix: { value: 'correct' },
};

function result(diagnostics: Diagnostic[]): LintResult {
  return {
    diagnostics,
    ok: diagnostics.every((diagnostic) => diagnostic.severity !== 'error'),
    counts: {
      error: diagnostics.filter((diagnostic) => diagnostic.severity === 'error').length,
      warning: diagnostics.filter((diagnostic) => diagnostic.severity === 'warning').length,
      info: diagnostics.filter((diagnostic) => diagnostic.severity === 'info').length,
    },
  };
}

class FakeUdpSocket implements SyslogUdpSocket {
  readonly sent: { message: Uint8Array; port: number; host: string }[] = [];
  closed = 0;
  failWith: Error | undefined;

  async send(message: Uint8Array, port: number, host: string): Promise<void> {
    this.sent.push({ message, port, host });
    if (this.failWith !== undefined) throw this.failWith;
  }

  close(): void {
    this.closed++;
  }
}

class FakeTcpSocket implements SyslogTcpSocket {
  readonly written: Uint8Array[] = [];
  ended = 0;
  failWith: Error | undefined;

  async write(message: Uint8Array): Promise<void> {
    this.written.push(message);
    if (this.failWith !== undefined) throw this.failWith;
  }

  end(): void {
    this.ended++;
  }
}

function addressPort(address: AddressInfo | string | null): number {
  if (address === null || typeof address === 'string') throw new Error('expected an IP port');
  return address.port;
}

describe('RFC 5424 severity and facility codes', () => {
  it('resolves names and numeric codes', () => {
    expect(resolveSyslogSeverity('emergency')).toBe(0);
    expect(resolveSyslogSeverity('error')).toBe(3);
    expect(resolveSyslogSeverity('debug')).toBe(7);
    expect(resolveSyslogSeverity(4)).toBe(4);
    expect(resolveSyslogFacility('kern')).toBe(0);
    expect(resolveSyslogFacility('local0')).toBe(16);
    expect(resolveSyslogFacility('local7')).toBe(23);
    expect(resolveSyslogFacility(0)).toBe(0);
    expect(SYSLOG_SEVERITY_CODES.info).toBe(6);
    expect(SYSLOG_FACILITIES.local0).toBe(16);
  });

  it('rejects invalid severity and facility inputs', () => {
    expect(() => resolveSyslogSeverity(-1)).toThrow(RangeError);
    expect(() => resolveSyslogSeverity(8)).toThrow(RangeError);
    expect(() => resolveSyslogSeverity(1.5)).toThrow(RangeError);
    expect(() => resolveSyslogSeverity('bogus' as never)).toThrow(/Unknown syslog severity/);
    expect(() => resolveSyslogFacility(-1)).toThrow(RangeError);
    expect(() => resolveSyslogFacility(24)).toThrow(RangeError);
    expect(() => resolveSyslogFacility(2.5)).toThrow(RangeError);
    expect(() => resolveSyslogFacility('bogus' as never)).toThrow(/Unknown syslog facility/);
  });
});

describe('RFC 5424 field helpers', () => {
  it('sanitizes control characters and escapes SD-PARAM values', () => {
    expect(sanitizeControlCharacters('a\r\nb\tc\u0000d\u2028e')).toBe('a  b c d e');
    expect(escapeSdParam('a"b\\c]d\ne')).toBe('a\\"b\\\\c\\]d e');
  });

  it('validates SD-IDs', () => {
    expect(validateSdId(DEFAULT_SD_ID)).toBe(DEFAULT_SD_ID);
    expect(validateSdId('a'.repeat(32))).toBe('a'.repeat(32));
    expect(() => validateSdId('')).toThrow(/1 and 32/);
    expect(() => validateSdId('a'.repeat(33))).toThrow(/1 and 32/);
    for (const bad of ['a b', 'a=b', 'a"b', 'a]b', 'é']) {
      expect(() => validateSdId(bad)).toThrow(/Invalid SD-ID/);
    }
  });

  it('formats header fields with fallback, ASCII sanitization, trimming, and truncation', () => {
    expect(formatHeaderField(undefined, 10)).toBe('-');
    expect(formatHeaderField(undefined, 10, 'fallback')).toBe('fallback');
    expect(formatHeaderField('', 10)).toBe('-');
    expect(formatHeaderField('   ', 10)).toBe('-');
    expect(formatHeaderField('-', 10)).toBe('-');
    expect(formatHeaderField('  bad host\nname  ', 255)).toBe('bad_host_name');
    expect(formatHeaderField('abcdef', 3)).toBe('abc');
    expect(formatHeaderField('é', 10)).toBe('_');
  });

  it('formats valid and invalid timestamps and preserves offsets', () => {
    const date = new Date('2026-12-17T11:30:00.123Z');
    expect(formatSyslogTimestamp(date)).toBe('2026-12-17T11:30:00.123Z');
    expect(formatSyslogTimestamp('2026-12-17T11:30:00+02:00')).toBe('2026-12-17T11:30:00+02:00');
    expect(formatSyslogTimestamp(' 2026-12-17T11:30:00.123456Z ')).toBe(
      '2026-12-17T11:30:00.123456Z',
    );
    expect(formatSyslogTimestamp(undefined)).toBe('-');
    expect(formatSyslogTimestamp(new Date('invalid'))).toBe('-');
    expect(formatSyslogTimestamp('2026-12-17 11:30:00')).toBe('-');
    expect(formatSyslogTimestamp('2026-99-99T11:30:00Z')).toBe('-');
  });
});

describe('formatRfc5424', () => {
  it('computes PRI = facility * 8 + severity and emits header fields', () => {
    const line = formatRfc5424(
      {
        severity: 'error',
        message: 'bad passphrase',
        ruleId: 'network/passphrase',
        category: 'network',
        domain: 'anchor.example',
        file: 'stellar.toml',
        path: 'NETWORK_PASSPHRASE',
        position: { line: 5, column: 22 },
        helpUri: 'https://example/spec',
        fixable: true,
      },
      {
        facility: 16,
        hostname: 'anchor-host',
        appName: 'stellar-toml-lint',
        procId: '4242',
        msgId: 'LINT',
        sdId: DEFAULT_SD_ID,
        timestamp: '2026-12-17T11:30:00.000Z',
      },
    );
    expect(line).toBe(
      '<131>1 2026-12-17T11:30:00.000Z anchor-host stellar-toml-lint 4242 LINT [stellar@32473 rule="network/passphrase" category="network" domain="anchor.example" file="stellar.toml" path="NETWORK_PASSPHRASE" line="5" column="22" helpUri="https://example/spec" fixable="true"] bad passphrase',
    );
    expect(formatRfc5424({ severity: 4, message: 'info' }, { facility: 3 })).toMatch(/^<28>1 /);
    expect(formatRfc5424({ severity: 'info', message: 'info' })).toMatch(/^<134>1 /);
  });

  it('renders NILVALUE "-" for absent or invalid header fields and empty messages', () => {
    expect(formatRfc5424({ severity: 'info', message: 'hello' })).toBe(
      '<134>1 - - stellar-toml-lint - - - hello',
    );
    expect(formatRfc5424({ severity: 'info', message: '' })).toBe(
      '<134>1 - - stellar-toml-lint - - -',
    );
    expect(
      formatRfc5424(
        { severity: 'info', message: 'm' },
        { hostname: '-', appName: '', procId: '', msgId: '-', timestamp: new Date('invalid') },
      ),
    ).toBe('<134>1 - - - - - - m');
  });

  it('escapes SD parameters and strips control characters from header, SD, and message', () => {
    const line = formatRfc5424(
      {
        severity: 'error',
        message: 'line1\r\nline2\u2028line3',
        path: 'a"b\\c]d',
        domain: 'anchor]\nexample',
        fixable: false,
      },
      {
        hostname: 'host\nname',
        appName: 'app\tname',
        procId: 'p\nid',
        msgId: 'm\r\nid',
      },
    );
    expect(line).toBe(
      '<131>1 - host_name app_name p_id m__id [stellar@32473 domain="anchor\\] example" path="a\\"b\\\\c\\]d" fixable="false"] line1  line2 line3',
    );
  });
});

describe('journald JSON records', () => {
  it('emits required fields and sanitizes values', () => {
    const raw = formatJournaldRecord(
      {
        severity: 'warning',
        message: 'one\ntwo\rthree',
        file: 'C:\\anchors\\stellar.toml',
        ruleId: 'network/passphrase',
        domain: 'anchor.example',
      },
      { appName: 'stellar-toml-lint' },
    );
    expect(raw).not.toMatch(/[\r\n]/);
    expect(JSON.parse(raw)).toEqual({
      PRIORITY: '4',
      SYSLOG_IDENTIFIER: 'stellar-toml-lint',
      CODE_FILE: 'C:\\anchors\\stellar.toml',
      STELLAR_RULE_ID: 'network/passphrase',
      STELLAR_DOMAIN: 'anchor.example',
      MESSAGE: 'one two three',
    });
  });

  it('falls back to defaults and NILVALUE "-" for missing or blank fields', () => {
    expect(JSON.parse(formatJournaldRecord({ severity: 'error', message: 'boom' }))).toEqual({
      PRIORITY: '3',
      SYSLOG_IDENTIFIER: DEFAULT_SYSLOG_APP_NAME,
      CODE_FILE: '-',
      STELLAR_RULE_ID: '-',
      STELLAR_DOMAIN: '-',
      MESSAGE: 'boom',
    });
    expect(
      JSON.parse(
        formatJournaldRecord(
          { severity: 'info', message: 'x', file: '', ruleId: '', domain: '' },
          { appName: '', domain: 'fallback.example' },
        ),
      ),
    ).toEqual({
      PRIORITY: '6',
      SYSLOG_IDENTIFIER: DEFAULT_SYSLOG_APP_NAME,
      CODE_FILE: '-',
      STELLAR_RULE_ID: '-',
      STELLAR_DOMAIN: '-',
      MESSAGE: 'x',
    });
    expect(
      JSON.parse(
        formatJournaldRecord({ severity: 'info', message: 'x' }, { domain: 'fallback.example' }),
      ).STELLAR_DOMAIN,
    ).toBe('fallback.example');
    expect(
      JSON.parse(
        formatJournaldRecord(
          { severity: 'info', message: 'm', file: 'a\nb', ruleId: 'r\rr', domain: 'd\u2028d' },
          { appName: 'app\nname' },
        ),
      ),
    ).toMatchObject({
      SYSLOG_IDENTIFIER: 'app name',
      CODE_FILE: 'a b',
      STELLAR_RULE_ID: 'r r',
      STELLAR_DOMAIN: 'd d',
    });
  });
});

describe('formatSyslog and formatJournald reporters', () => {
  it('render newline-delimited records for diagnostics and nothing for clean results', () => {
    const clean = result([]);
    expect(formatSyslog(clean)).toBe('');
    expect(formatJournald(clean)).toBe('');

    const diagnostics: Diagnostic[] = [
      baseDiagnostic,
      {
        ...baseDiagnostic,
        rule: 'general/version',
        severity: 'warning',
        category: 'general',
        message: 'warn',
        path: undefined,
        position: undefined,
        helpUri: undefined,
        fix: undefined,
      },
    ];
    const syslog = formatSyslog(result(diagnostics), 'stellar.toml', {
      facility: 'daemon',
      hostname: 'anchor',
      appName: 'lint',
      procId: '1',
      msgId: 'M',
      sdId: 'stellar@1',
      domain: 'anchor.example',
      timestamp: '2026-12-17T11:30:00.000Z',
    });
    const lines = syslog.trimEnd().split('\n');
    expect(lines).toHaveLength(2);
    expect(lines[0]).toBe(
      '<27>1 2026-12-17T11:30:00.000Z anchor lint 1 M [stellar@1 rule="network/passphrase" category="network" domain="anchor.example" file="stellar.toml" path="NETWORK_PASSPHRASE" line="5" column="1" helpUri="https://example/spec" fixable="true"] bad passphrase',
    );
    expect(lines[1]).toContain('rule="general/version"');
    expect(lines[1]).toContain('fixable="false"');
    expect(lines[1]).not.toContain('path=');
    expect(formatSyslog(result([baseDiagnostic]))).toMatch(/^<131>1 \d{4}-\d{2}-\d{2}T/);

    const journald = formatJournald(result(diagnostics), 'stellar.toml', {
      appName: 'lint',
      domain: 'anchor.example',
    });
    const records = journald
      .trimEnd()
      .split('\n')
      .map((line) => JSON.parse(line) as Record<string, string>);
    expect(records).toHaveLength(2);
    expect(records[0]).toMatchObject({
      PRIORITY: '3',
      SYSLOG_IDENTIFIER: 'lint',
      CODE_FILE: 'stellar.toml',
      STELLAR_RULE_ID: 'network/passphrase',
      STELLAR_DOMAIN: 'anchor.example',
      MESSAGE: 'bad passphrase',
    });
    expect(records[1]).toMatchObject({ PRIORITY: '4', STELLAR_RULE_ID: 'general/version' });
    expect(JSON.parse(formatJournald(result([baseDiagnostic])).trim())).toMatchObject({
      SYSLOG_IDENTIFIER: DEFAULT_SYSLOG_APP_NAME,
      CODE_FILE: 'stellar.toml',
      STELLAR_DOMAIN: '-',
    });
  });

  it('converts diagnostics into events with optional metadata', () => {
    const event = diagnosticEvent(baseDiagnostic, {
      file: 'stellar.toml',
      domain: 'anchor.example',
      timestamp: '2026-12-17T11:30:00.000Z',
    });
    expect(event).toMatchObject({
      message: 'bad\npassphrase',
      severity: 'error',
      ruleId: 'network/passphrase',
      category: 'network',
      domain: 'anchor.example',
      file: 'stellar.toml',
      path: 'NETWORK_PASSPHRASE',
      position: { line: 5, column: 1 },
      helpUri: 'https://example/spec',
      fixable: true,
    });
    const bare = diagnosticEvent({
      rule: 'general/version',
      severity: 'info',
      category: 'general',
      message: 'bare',
    });
    expect(bare.fixable).toBe(false);
    expect(bare.file).toBeUndefined();
  });
});

describe('StructuredSyslogSink formatting', () => {
  it('uses runtime defaults and supports explicit overrides plus timestamps', () => {
    const fixed = new Date('2026-12-17T12:00:00.000Z');
    const defaultSink = new StructuredSyslogSink();
    expect(defaultSink.format({ severity: 'info', message: 'live' })).toMatch(
      /^<134>1 \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z /,
    );
    const clockSink = new StructuredSyslogSink({ clock: () => fixed });
    expect(clockSink.format({ severity: 'warning', message: 'hello' })).toBe(
      `<132>1 2026-12-17T12:00:00.000Z ${osHostname()} stellar-toml-lint ${process.pid} - - hello`,
    );

    const custom = new StructuredSyslogSink({
      facility: 'user',
      hostname: 'h',
      appName: 'a',
      procId: 'p',
      msgId: 'm',
      sdId: 'stellar@1',
      domain: 'd',
      timestamp: new Date('2026-01-02T03:04:05.000Z'),
      clock: () => fixed,
    });
    expect(custom.format({ severity: 'critical', message: 'e', ruleId: 'r', fixable: false })).toBe(
      '<10>1 2026-01-02T03:04:05.000Z h a p m [stellar@1 rule="r" domain="d" fixable="false"] e',
    );
    expect(
      custom.format({
        severity: 'error',
        message: 'event time',
        timestamp: '2026-02-03T04:05:06+01:00',
      }),
    ).toBe('<11>1 2026-02-03T04:05:06+01:00 h a p m [stellar@1 domain="d"] event time');
    expect(
      custom.format({ severity: 'error', message: 'event domain', domain: 'override.example' }),
    ).toContain('domain="override.example"');
  });

  it('formats diagnostic syslog and journald records with domain fallback', () => {
    const sink = new StructuredSyslogSink({
      facility: 'local1',
      hostname: 'h',
      appName: 'app',
      procId: 'p',
      sdId: 'stellar@2',
      domain: 'sink.example',
      clock: () => new Date('2026-12-17T11:30:00.000Z'),
    });
    const syslog = sink.formatDiagnostic(baseDiagnostic, { file: 'stellar.toml' });
    expect(syslog).toBe(
      '<139>1 2026-12-17T11:30:00.000Z h app p - [stellar@2 rule="network/passphrase" category="network" domain="sink.example" file="stellar.toml" path="NETWORK_PASSPHRASE" line="5" column="1" helpUri="https://example/spec" fixable="true"] bad passphrase',
    );
    const overridden = sink.formatDiagnostic(baseDiagnostic, {
      file: 'f',
      domain: 'override.example',
      timestamp: '2026-03-04T05:06:07Z',
    });
    expect(overridden).toContain('domain="override.example"');
    expect(overridden).toContain('2026-03-04T05:06:07Z');

    const journald = sink.formatDiagnosticJournald(baseDiagnostic, { file: 'stellar.toml' });
    expect(JSON.parse(journald)).toMatchObject({
      PRIORITY: '3',
      SYSLOG_IDENTIFIER: 'app',
      CODE_FILE: 'stellar.toml',
      STELLAR_RULE_ID: 'network/passphrase',
      STELLAR_DOMAIN: 'sink.example',
      MESSAGE: 'bad passphrase',
    });
    expect(
      JSON.parse(
        sink.formatDiagnosticJournald(baseDiagnostic, { file: 'f', domain: 'override.example' }),
      ).STELLAR_DOMAIN,
    ).toBe('override.example');

    expect(
      JSON.parse(
        sink.formatJournald({ severity: 'notice', message: 'hi', domain: 'event.example' }),
      ),
    ).toMatchObject({
      PRIORITY: '5',
      SYSLOG_IDENTIFIER: 'app',
      CODE_FILE: '-',
      STELLAR_RULE_ID: '-',
      STELLAR_DOMAIN: 'event.example',
      MESSAGE: 'hi',
    });
    expect(
      JSON.parse(sink.formatJournald({ severity: 'notice', message: 'hi' })).STELLAR_DOMAIN,
    ).toBe('sink.example');
  });
});

describe('UTF-8 truncation and RFC 6587 octet counting', () => {
  it('truncates only on complete UTF-8 code points and normalizes lone surrogates', () => {
    expect(truncateUtf8('hello', 5)).toEqual({ text: 'hello', bytes: 5, truncated: false });
    expect(truncateUtf8('hello', 4)).toEqual({ text: 'hell', bytes: 4, truncated: true });
    expect(truncateUtf8('a😀b', 5)).toEqual({ text: 'a😀', bytes: 5, truncated: true });
    expect(truncateUtf8('a😀b', 4)).toEqual({ text: 'a', bytes: 1, truncated: true });
    expect(truncateUtf8('a😀b', 6)).toEqual({ text: 'a😀b', bytes: 6, truncated: false });
    expect(truncateUtf8('x\uD800y', 10)).toEqual({
      text: 'x\uFFFDy',
      bytes: 5,
      truncated: false,
    });
    expect(truncateUtf8('', 1)).toEqual({ text: '', bytes: 0, truncated: false });
    expect(() => truncateUtf8('x', 0)).toThrow(/positive integer/);
    expect(() => truncateUtf8('x', 1.5)).toThrow(/positive integer/);
  });

  it('frames string and byte payloads with RFC 6587 octet counting', () => {
    expect(octetCountFrame('hello').toString('utf8')).toBe('5 hello');
    expect(octetCountFrame('é').toString('hex')).toBe(Buffer.from('2 é', 'utf8').toString('hex'));
    expect(octetCountFrame(Buffer.from('ab')).toString('utf8')).toBe('2 ab');
    expect(octetCountFrame('\uD800').toString('utf8')).toBe('3 \uFFFD');
    expect(() => octetCountFrame('')).toThrow(/empty message/);
    expect(() => octetCountFrame(Buffer.alloc(0))).toThrow(/empty message/);
  });

  it('promisifies socket callbacks and propagates errors or synchronous throws', async () => {
    await expect(socketCallbackPromise((done) => done())).resolves.toBeUndefined();
    const error = new Error('send failed');
    await expect(socketCallbackPromise((done) => done(error))).rejects.toBe(error);
    await expect(
      socketCallbackPromise(() => {
        throw error;
      }),
    ).rejects.toBe(error);
  });
});

describe('StructuredSyslogSink transport', () => {
  it('validates transport configuration', () => {
    expect(() => new StructuredSyslogSink({ transport: { protocol: 'sctp' as never } })).toThrow(
      /Unsupported syslog transport protocol/,
    );
    expect(() => new StructuredSyslogSink({ transport: { protocol: 'udp', port: 0 } })).toThrow(
      /port must be/,
    );
    expect(() => new StructuredSyslogSink({ transport: { protocol: 'udp', port: 1.5 } })).toThrow(
      /port must be/,
    );
    expect(() => new StructuredSyslogSink({ transport: { protocol: 'udp', port: 70000 } })).toThrow(
      /port must be/,
    );
    expect(
      () => new StructuredSyslogSink({ transport: { protocol: 'udp', maxMessageBytes: 0 } }),
    ).toThrow(/maxMessageBytes/);
    expect(
      () => new StructuredSyslogSink({ transport: { protocol: 'udp', maxMessageBytes: 1.5 } }),
    ).toThrow(/maxMessageBytes/);
  });

  it('rejects missing transports and empty or unfittable raw messages', async () => {
    const noTransport = new StructuredSyslogSink();
    await expect(noTransport.sendRaw('hello')).rejects.toThrow(/not configured/);
    const empty = new StructuredSyslogSink({
      transport: { protocol: 'udp', udpSocketFactory: () => new FakeUdpSocket() },
    });
    await expect(empty.sendRaw('')).rejects.toThrow(/empty syslog message/);
    const tiny = new StructuredSyslogSink({
      transport: {
        protocol: 'udp',
        maxMessageBytes: 1,
        udpSocketFactory: () => new FakeUdpSocket(),
      },
    });
    await expect(tiny.sendRaw('😀')).rejects.toThrow(/cannot fit/);
  });

  it('delivers raw UDP datagrams through an injected socket and default target', async () => {
    const socket = new FakeUdpSocket();
    const sink = new StructuredSyslogSink({
      transport: { protocol: 'udp', udpSocketFactory: () => socket },
    });
    const outcome = await sink.sendRaw('hello');
    expect(outcome).toEqual({
      protocol: 'udp',
      message: 'hello',
      byteLength: 5,
      truncated: false,
      framed: false,
    });
    expect(socket.sent).toHaveLength(1);
    expect(Buffer.from(socket.sent[0]?.message ?? []).toString('utf8')).toBe('hello');
    expect(socket.sent[0]).toMatchObject({ port: 514, host: '127.0.0.1' });
    expect(socket.closed).toBe(1);

    const truncSocket = new FakeUdpSocket();
    const truncSink = new StructuredSyslogSink({
      transport: {
        protocol: 'udp',
        host: 'log.example',
        port: 5140,
        maxMessageBytes: 5,
        udpSocketFactory: () => truncSocket,
      },
    });
    const truncated = await truncSink.sendRaw('hello world');
    expect(truncated).toEqual({
      protocol: 'udp',
      message: 'hello',
      byteLength: 5,
      truncated: true,
      framed: false,
    });
    expect(truncSocket.sent[0]).toMatchObject({ port: 5140, host: 'log.example' });

    const failedSocket = new FakeUdpSocket();
    failedSocket.failWith = new Error('udp down');
    const failedSink = new StructuredSyslogSink({
      transport: { protocol: 'udp', udpSocketFactory: () => failedSocket },
    });
    await expect(failedSink.sendRaw('hello')).rejects.toThrow('udp down');
    expect(failedSocket.closed).toBe(1);
  });

  it('sends RFC 6587 octet-counted frames over injected TCP with UTF-8 truncation', async () => {
    const socket = new FakeTcpSocket();
    const connections: [string, number][] = [];
    const sink = new StructuredSyslogSink({
      hostname: 'h',
      procId: 'p',
      facility: 'local0',
      transport: {
        protocol: 'tcp',
        host: 'log.example',
        port: 601,
        maxMessageBytes: 1000,
        tcpSocketFactory: async (host, port) => {
          connections.push([host, port]);
          return socket;
        },
      },
    });
    const sent = await sink.send({
      severity: 'warning',
      message: 'tcp alert',
      ruleId: 'daemon/alert',
    });
    expect(connections).toEqual([['log.example', 601]]);
    expect(sent).toEqual({
      protocol: 'tcp',
      message: sent.message,
      byteLength: Buffer.byteLength(sent.message, 'utf8'),
      truncated: false,
      framed: true,
    });
    const frame = Buffer.from(socket.written[0] ?? []).toString('utf8');
    expect(frame).toBe(`${Buffer.byteLength(sent.message, 'utf8')} ${sent.message}`);
    expect(socket.ended).toBe(1);

    const diagSocket = new FakeTcpSocket();
    const diagSink = new StructuredSyslogSink({
      timestamp: '2026-12-17T11:30:00.000Z',
      domain: 'anchor.example',
      transport: {
        protocol: 'tcp',
        tcpSocketFactory: async () => diagSocket,
      },
    });
    await diagSink.sendDiagnostic(baseDiagnostic, { file: 'stellar.toml' });
    expect(Buffer.from(diagSocket.written[0] ?? []).toString('utf8')).toContain(
      'rule="network/passphrase"',
    );
    expect(diagSocket.ended).toBe(1);

    const utf8Socket = new FakeTcpSocket();
    const utf8Sink = new StructuredSyslogSink({
      transport: {
        protocol: 'tcp',
        maxMessageBytes: 5,
        tcpSocketFactory: async () => utf8Socket,
      },
    });
    const truncated = await utf8Sink.sendRaw('a😀b');
    expect(truncated).toMatchObject({
      protocol: 'tcp',
      message: 'a😀',
      byteLength: 5,
      truncated: true,
      framed: true,
    });
    expect(Buffer.from(utf8Socket.written[0] ?? []).toString('utf8')).toBe('5 a😀');
    expect(utf8Socket.ended).toBe(1);

    const failedSocket = new FakeTcpSocket();
    failedSocket.failWith = new Error('tcp down');
    const failedSink = new StructuredSyslogSink({
      transport: {
        protocol: 'tcp',
        tcpSocketFactory: async () => failedSocket,
      },
    });
    await expect(failedSink.sendRaw('hello')).rejects.toThrow('tcp down');
    expect(failedSocket.ended).toBe(1);

    const refused = new StructuredSyslogSink({
      transport: {
        protocol: 'tcp',
        tcpSocketFactory: async () => {
          throw new Error('connect failed');
        },
      },
    });
    await expect(refused.sendRaw('hello')).rejects.toThrow('connect failed');
  });

  it('delivers through the default UDP and TCP socket adapters', async () => {
    const udpServer = createUdpSocket('udp4');
    await new Promise<void>((resolve) => udpServer.bind(0, '127.0.0.1', () => resolve()));
    const udpPort = addressPort(udpServer.address());
    const receivedUdp = new Promise<string>((resolve) =>
      udpServer.once('message', (message) => resolve(message.toString('utf8'))),
    );
    const udpSink = new StructuredSyslogSink({
      timestamp: '2026-12-17T11:30:00.000Z',
      transport: { protocol: 'udp', host: '127.0.0.1', port: udpPort },
    });
    const udpResult = await udpSink.send({
      severity: 'warning',
      message: 'udp alert',
      ruleId: 'daemon/udp',
    });
    expect(udpResult.framed).toBe(false);
    const datagram = await receivedUdp;
    expect(datagram).toContain('udp alert');
    expect(datagram).toContain('rule="daemon/udp"');
    await new Promise<void>((resolve) => udpServer.close(() => resolve()));

    const chunks: Buffer[] = [];
    let resolveTcpData: (() => void) | undefined;
    const tcpData = new Promise<void>((resolve) => {
      resolveTcpData = resolve;
    });
    const tcpServer = createServer((connection) => {
      connection.on('data', (chunk: Buffer) => {
        chunks.push(chunk);
        const text = Buffer.concat(chunks).toString('utf8');
        if (text.includes('tcp adapter alert')) resolveTcpData?.();
      });
    });
    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', () => resolve()));
    const tcpAddress = tcpServer.address();
    if (tcpAddress === null || typeof tcpAddress === 'string') {
      throw new Error('expected an IP port');
    }
    const tcpSink = new StructuredSyslogSink({
      timestamp: '2026-12-17T11:30:00.000Z',
      transport: { protocol: 'tcp', host: '127.0.0.1', port: tcpAddress.port },
    });
    const tcpResult = await tcpSink.send({ severity: 'error', message: 'tcp adapter alert' });
    await tcpData;
    const wire = Buffer.concat(chunks).toString('utf8');
    expect(wire).toBe(`${Buffer.byteLength(tcpResult.message, 'utf8')} ${tcpResult.message}`);
    expect(tcpResult.framed).toBe(true);
    await new Promise<void>((resolve) => tcpServer.close(() => resolve()));

    const closedServer = createServer();
    await new Promise<void>((resolve) => closedServer.listen(0, '127.0.0.1', () => resolve()));
    const closedAddress = closedServer.address();
    if (closedAddress === null || typeof closedAddress === 'string') {
      throw new Error('expected an IP port');
    }
    const closedPort = closedAddress.port;
    await new Promise<void>((resolve) => closedServer.close(() => resolve()));
    const refusedSink = new StructuredSyslogSink({
      transport: { protocol: 'tcp', host: '127.0.0.1', port: closedPort },
    });
    await expect(refusedSink.sendRaw('<134>1 - - stellar-toml-lint - - - hello')).rejects.toThrow();
  });
});
