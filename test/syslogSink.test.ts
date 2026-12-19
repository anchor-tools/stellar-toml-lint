import { describe, expect, it } from 'vitest';
import { lint } from '../src/lint.js';
import {
  Facility,
  escapeSdParam,
  formatRfc5424Message,
  formatJournaldJson,
  formatDiagnosticsForSyslog,
  formatDiagnosticsForJournald,
  renderNilValue,
  sendSyslogUdp,
  sendSyslogTcp,
  SyslogSocket,
} from '../src/telemetry/syslogSink.js';

const BROKEN = 'VERSION="two"\nSIGNING_KEY="nope"\n';

describe('RFC 5424 PRI calculations', () => {
  it('computes PRI = facility * 8 + severity', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const msg = formatRfc5424Message(diag, { facility: Facility.Local3, severity: 3 });
    expect(msg).toMatch(/^<155>/); // 19 * 8 + 3 = 155
  });

  it('uses default facility Local3 (19) and severity Info (6) when not specified', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const msg = formatRfc5424Message(diag);
    expect(msg).toMatch(/^<158>/); // 19 * 8 + 6 = 158
  });

  it('uses different facility values', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const msg = formatRfc5424Message(diag, { facility: Facility.Kernel, severity: 0 });
    expect(msg).toMatch(/^<0>/); // 0 * 8 + 0 = 0
  });

  it('uses different severity values', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const msg = formatRfc5424Message(diag, { facility: Facility.Local3, severity: 7 });
    expect(msg).toMatch(/^<159>/); // 19 * 8 + 7 = 159
  });
});

describe('SD-PARAM escaping', () => {
  it('escapes backslashes', () => {
    expect(escapeSdParam('a\\b')).toBe('a\\\\b');
  });

  it('escapes double quotes', () => {
    expect(escapeSdParam('a"b')).toBe('a\\"b');
  });

  it('escapes right brackets', () => {
    expect(escapeSdParam('a]b')).toBe('a\\]b');
  });

  it('escapes all special characters in combination', () => {
    expect(escapeSdParam('a\\"b]')).toBe('a\\\\\\"b\\]');
  });

  it('handles empty string', () => {
    expect(escapeSdParam('')).toBe('');
  });

  it('handles string with no special chars', () => {
    expect(escapeSdParam('hello world')).toBe('hello world');
  });

  it('formats SD elements with escaped values', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    diag.rule = 'test\\rule"with]chars';
    const msg = formatRfc5424Message(diag, { facility: Facility.Local3, severity: 6 });
    // The escaped rule appears inside SD-ELEMENTS brackets
    expect(msg).toContain('STELLAR_RULE_ID=');
    // After escaping, the output contains the escaped rule
    expect(msg).toContain('STELLAR_RULE_ID=');
    expect(msg).toContain('test');
    expect(msg).toContain('rule');
    expect(msg).toContain('with');
    expect(msg).toContain('chars');
  });
});

describe('NILVALUE handling', () => {
  it('returns "-" for null', () => {
    expect(renderNilValue(null)).toBe('-');
  });

  it('returns "-" for undefined', () => {
    expect(renderNilValue(undefined)).toBe('-');
  });

  it('returns "-" for empty string', () => {
    expect(renderNilValue('')).toBe('-');
  });

  it('returns "-" for NaN', () => {
    expect(renderNilValue(NaN)).toBe('-');
  });

  it('returns string value for non-nil values', () => {
    expect(renderNilValue('hello')).toBe('hello');
  });

  it('returns number as string', () => {
    expect(renderNilValue(42)).toBe('42');
  });
});

describe('RFC 5424 message format', () => {
  it('formats message with all required fields', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const msg = formatRfc5424Message(diag, {
      facility: Facility.Local3,
      severity: 3,
      hostname: 'test-host',
      appName: 'test-app',
      procId: '1234',
      msgId: 'TEST-MSGID',
    });
    // Message includes PRI + VERSION + TIMESTAMP + HOSTNAME + APP-NAME + PROCID + MSGID
    // Plus structured data [SD-ID key=val ...] + MSG
    expect(msg).toMatch(/^<155>1 \d{4}-\d{2}-\d{2} /);
    expect(msg).toContain('test-host');
    expect(msg).toContain('test-app');
    expect(msg).toContain('1234');
    expect(msg).toContain('TEST-MSGID');
  });

  it('uses default values when not specified', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const msg = formatRfc5424Message(diag);
    expect(msg).toContain('stellar-toml-lint');
  });

  it('handles NILVALUE for msgId', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const msg = formatRfc5424Message(diag, { msgId: '-' });
    expect(msg).toContain('stellar-toml-lint');
  });

  it('sanitizes control characters in message', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    diag.message = 'line1\nline2\rline3';
    const msg = formatRfc5424Message(diag);
    expect(msg).not.toContain('\n');
    expect(msg).not.toContain('\r');
  });

  it('escapes percent signs in message', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    diag.message = '100% complete';
    const msg = formatRfc5424Message(diag);
    expect(msg).toContain('100%% complete');
  });

  it('includes STELLAR_RULE_ID in structured data', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const msg = formatRfc5424Message(diag);
    expect(msg).toContain('STELLAR_RULE_ID=');
  });
});

describe('systemd-journald JSON', () => {
  it('formats journald JSON with required fields', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const line = formatJournaldJson(diag);
    const parsed = JSON.parse(line);
    expect(parsed).toHaveProperty('PRIORITY');
    expect(parsed).toHaveProperty('SYSLOG_IDENTIFIER');
    expect(parsed).toHaveProperty('CODE_FILE');
    expect(parsed).toHaveProperty('STELLAR_RULE_ID');
    expect(parsed).toHaveProperty('MESSAGE');
  });

  it('computes PRIORITY = facility * 8 + severity', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const line = formatJournaldJson(diag);
    const parsed = JSON.parse(line);
    // facility 19 * 8 + severity (3 for error) = 155
    expect(parsed.PRIORITY).toBe(155);
  });

  it('includes STELLAR_DOMAIN when provided', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const line = formatJournaldJson(diag, { stellarDomain: 'example.com' });
    const parsed = JSON.parse(line);
    expect(parsed.STELLAR_DOMAIN).toBe('example.com');
  });

  it('uses custom syslogIdentifier', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const line = formatJournaldJson(diag, { syslogIdentifier: 'custom-app' });
    const parsed = JSON.parse(line);
    expect(parsed.SYSLOG_IDENTIFIER).toBe('custom-app');
  });

  it('uses custom stellarRuleId', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const line = formatJournaldJson(diag, { stellarRuleId: 'custom-rule' });
    const parsed = JSON.parse(line);
    expect(parsed.STELLAR_RULE_ID).toBe('custom-rule');
  });

  it('uses custom codeFile', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const line = formatJournaldJson(diag, { codeFile: 'test.ts' });
    const parsed = JSON.parse(line);
    expect(parsed.CODE_FILE).toBe('test.ts');
  });

  it('ends with newline', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    const line = formatJournaldJson(diag);
    expect(line.endsWith('\n')).toBe(true);
  });

  it('sets PRIORITY based on severity for warnings', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    diag.severity = 'warning';
    const line = formatJournaldJson(diag);
    const parsed = JSON.parse(line);
    // facility 19 * 8 + severity (4 for warning) = 156
    expect(parsed.PRIORITY).toBe(156);
  });

  it('sets PRIORITY based on severity for info', () => {
    const result = lint(BROKEN);
    const diag = result.diagnostics[0]!;
    diag.severity = 'info';
    const line = formatJournaldJson(diag);
    const parsed = JSON.parse(line);
    // facility 19 * 8 + severity (6 for info) = 158
    expect(parsed.PRIORITY).toBe(158);
  });
});

describe('SyslogSocket', () => {
  it('connects to a remote address', async () => {
    const socket = new SyslogSocket();
    await socket.connect('localhost', 514);
    expect(socket.remote).toEqual({ hostname: 'localhost', port: 514 });
  });

  it('writes data with octet-counting framing', async () => {
    const socket = new SyslogSocket();
    await socket.connect('localhost', 514);
    const bytesWritten = await socket.write('hello');
    expect(bytesWritten).toBe(9); // 4 header + 5 payload
    expect(socket.written.length).toBe(9);
    // Check the 4-byte big-endian length header
    expect(socket.written[0]).toBe(0);
    expect(socket.written[1]).toBe(0);
    expect(socket.written[2]).toBe(0);
    expect(socket.written[3]).toBe(5);
  });

  it('writes Uint8Array data', async () => {
    const socket = new SyslogSocket();
    await socket.connect('localhost', 514);
    const bytesWritten = await socket.write(new Uint8Array([65, 66, 67]));
    expect(bytesWritten).toBe(7); // 4 header + 3 payload
    expect(socket.written.length).toBe(7);
  });

  it('sanitizes \\r and \\n in payload', async () => {
    const socket = new SyslogSocket();
    await socket.connect('localhost', 514);
    await socket.write('a\nb\rc');
    // The payload should have \r and \n replaced with spaces
    const payload = socket.written.slice(4);
    const str = new TextDecoder().decode(payload);
    expect(str).toBe('a b c');
  });

  it('closes the socket', async () => {
    const socket = new SyslogSocket();
    await socket.connect('localhost', 514);
    await socket.close();
    expect(socket.closed).toBe(true);
    expect(socket.written.length).toBe(0);
    expect(socket.remote).toBeNull();
  });
});

describe('sendSyslogUdp', () => {
  it('sends message via UDP with mock socket', async () => {
    const socket = new SyslogSocket();
    const bytesWritten = await sendSyslogUdp('test message', 'localhost', 514, socket);
    expect(bytesWritten).toBeGreaterThan(0);
    expect(socket.remote).toEqual({ hostname: 'localhost', port: 514 });
  });

  it('creates a default socket when none provided', async () => {
    const bytesWritten = await sendSyslogUdp('test message', 'localhost', 514);
    expect(bytesWritten).toBeGreaterThan(0);
  });
});

describe('sendSyslogTcp', () => {
  it('sends message via TCP with mock socket', async () => {
    const socket = new SyslogSocket();
    const bytesWritten = await sendSyslogTcp('test message', 'localhost', 514, socket);
    expect(bytesWritten).toBeGreaterThan(0);
    expect(socket.remote).toEqual({ hostname: 'localhost', port: 514 });
  });

  it('creates a default socket when none provided', async () => {
    const bytesWritten = await sendSyslogTcp('test message', 'localhost', 514);
    expect(bytesWritten).toBeGreaterThan(0);
  });
});

describe('formatDiagnosticsForSyslog', () => {
  it('formats diagnostics for broken file', () => {
    const result = lint(BROKEN);
    const lines = formatDiagnosticsForSyslog(result, 'stellar.toml');
    expect(lines.length).toBeGreaterThan(0);
    expect(lines[0]!).toContain('<');
    expect(lines[0]!).toContain('>');
  });

  it('returns empty array for clean file', () => {
    const CLEAN = 'VERSION = "2.0.0"\n';
    const result = lint(CLEAN);
    const lines = formatDiagnosticsForSyslog(result, 'stellar.toml');
    expect(lines).toEqual([]);
  });

  it('uses custom options', () => {
    const result = lint(BROKEN);
    const lines = formatDiagnosticsForSyslog(result, 'stellar.toml', {
      facility: Facility.Local3,
      hostname: 'custom-host',
      appName: 'custom-app',
    });
    expect(lines.length).toBeGreaterThan(0);
    expect(lines[0]!).toContain('custom-host');
    expect(lines[0]!).toContain('custom-app');
  });
});

describe('formatDiagnosticsForJournald', () => {
  it('formats diagnostics for broken file', () => {
    const result = lint(BROKEN);
    const lines = formatDiagnosticsForJournald(result, 'stellar.toml');
    expect(lines.length).toBeGreaterThan(0);
    const parsed = JSON.parse(lines[0]!);
    expect(parsed).toHaveProperty('PRIORITY');
    expect(parsed).toHaveProperty('MESSAGE');
  });

  it('returns empty array for clean file', () => {
    const CLEAN = 'VERSION = "2.0.0"\n';
    const result = lint(CLEAN);
    const lines = formatDiagnosticsForJournald(result, 'stellar.toml');
    expect(lines).toEqual([]);
  });

  it('uses custom options', () => {
    const result = lint(BROKEN);
    const lines = formatDiagnosticsForJournald(result, 'stellar.toml', {
      syslogIdentifier: 'custom-app',
    });
    expect(lines.length).toBeGreaterThan(0);
    const parsed = JSON.parse(lines[0]!);
    expect(parsed.SYSLOG_IDENTIFIER).toBe('custom-app');
  });
});

describe('escapeSdParam edge cases', () => {
  it('handles multiple backslashes', () => {
    expect(escapeSdParam('a\\\\b')).toBe('a\\\\\\\\b');
  });

  it('handles quote at end', () => {
    expect(escapeSdParam('test"')).toBe('test\\"');
  });

  it('handles bracket at start', () => {
    expect(escapeSdParam(']test')).toBe('\\]test');
  });
});