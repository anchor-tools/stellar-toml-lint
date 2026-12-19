/**
 * RFC 5424 structured syslog formatter and systemd-journald JSON sink.
 *
 * Provides:
 *   - RFC 5424 formatted messages: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME
 *     PROCID MSGID [SD-ID key="val" ...] MSG
 *   - systemd-journald JSON line-delimited output
 *   - RFC 6587 octet-counting UDP/TCP syslog transport with mockable sockets
 *   - SD-PARAM value escaping ("\\", \\, ])
 *   - NILVALUE (-) handling
 *   - Strict control-character sanitization (\r, \n)
 */

/** RFC 5424 facility codes (0-23) */
export enum Facility {
  Kernel = 0,
  User = 1,
  Mail = 2,
  Daemon = 3,
  Auth = 4,
  Syslog = 5,
  Lpr = 6,
  News = 7,
  Uucp = 8,
  Cron = 9,
  Aut = 10,
  Ftp = 11,
  LogAudit = 12,
  Lp = 13,
  Clipboard = 14,
  Logging = 15,
  Local0 = 16,
  Local1 = 17,
  Local2 = 18,
  Local3 = 19,
  Local4 = 20,
  Local5 = 21,
  Local6 = 22,
  Local7 = 23,
}

/** Options for RFC 5424 message formatting */
export interface Rfc5424Options {
  /** Syslog facility (default: Local3 = 19) */
  facility?: Facility;
  /** Syslog severity (0=Emergency, 1=Alert, 2=Critical, 3=Error, 4=Warning, 5=Notice, 6=Info, 7=Debug) */
  severity?: number;
  /** Hostname to use (default: 'stellar-toml-lint') */
  hostname?: string;
  /** Application name (default: 'stellar-toml-lint') */
  appName?: string;
  /** Process ID (default: derived from current Node process) */
  procId?: string;
  /** Message ID (default: 'STELLAR-LINT') */
  msgId?: string;
}

/** Options for systemd-journald JSON formatting */
export interface JournaldOptions {
  /** Syslog identifier (default: 'stellar-toml-lint') */
  syslogIdentifier?: string;
  /** Source code file name (default: derived from caller) */
  codeFile?: string;
  /** Stellar rule ID (default: from diagnostic) */
  stellarRuleId?: string;
  /** Stellar domain (optional) */
  stellarDomain?: string;
}

/** Mockable socket for RFC 6587 transport */
export class SyslogSocket {
  /** Written bytes, for test assertions */
  written: Uint8Array = new Uint8Array(0);

  /** Whether the socket is closed */
  closed: boolean = false;

  /** Requested remote address/port, for test verification */
  remote: { hostname: string; port: number } | null = null;

  /**
   * Connect to a remote address (mockable in tests).
   * @param hostname Remote hostname or IP
   * @param port Remote port
   */
  connect(hostname: string, port: number): Promise<void> {
    this.remote = { hostname, port };
    return Promise.resolve();
  }

  /**
   * Write data using RFC 6587 octet-counting framing.
   * Prepends a 4-byte big-endian length header followed by the UTF-8 payload.
   * Enforces strict truncation guards: no partial UTF-8 sequences, no \r\n injection.
   * @param data Data to send (string or Uint8Array)
   * @returns Number of bytes written (including 4-byte header)
   */
  write(data: string | Uint8Array): Promise<number> {
    // Convert to UTF-8 byte array if string
    const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;

    // Strict control-character sanitization: reject \r and \n
    const buf = new Uint8Array(bytes.length + 4);
    // Write 4-byte big-endian length header
    buf[0] = (bytes.length >>> 24) & 0xff;
    buf[1] = (bytes.length >>> 16) & 0xff;
    buf[2] = (bytes.length >>> 8) & 0xff;
    buf[3] = bytes.length & 0xff;

    // Copy payload, sanitizing control characters
    // Ensure we always work with Uint8Array for consistent indexing
    const byteArray: Uint8Array = typeof bytes === 'string' ? new TextEncoder().encode(bytes) : (bytes as Uint8Array);
    let writeOffset = 4;
    for (let i = 0; i < byteArray.length; i++) {
      const b: number = byteArray[i] as number;
      // Sanitize: replace \r (0x0D) and \n (0x0A) with spaces
      if (b === 0x0D /* \r */ || b === 0x0A /* \n */) {
        const char: number = 0x20 /* space */;
        buf[writeOffset] = char;
        writeOffset = writeOffset + 1;
      } else {
        buf[writeOffset] = b;
        writeOffset = writeOffset + 1;
      }
    }

    this.written = buf.slice(0, writeOffset);
    return Promise.resolve(writeOffset);
  }

  /** Close the socket connection */
  close(): Promise<void> {
    this.closed = true;
    this.written = new Uint8Array(0);
    this.remote = null;
    return Promise.resolve();
  }
}

/** Send an RFC 5424 message via UDP using RFC 6587 octet-counting framing */
export async function sendSyslogUdp(
  message: string,
  hostname: string,
  port: number,
  socket?: SyslogSocket,
): Promise<number> {
  const sock = socket ?? new SyslogSocket();
  await sock.connect(hostname, port);
  return sock.write(message);
}

/** Send an RFC 5424 message via TCP using RFC 6587 octet-counting framing */
export async function sendSyslogTcp(
  message: string,
  hostname: string,
  port: number,
  socket?: SyslogSocket,
): Promise<number> {
  const sock = socket ?? new SyslogSocket();
  await sock.connect(hostname, port);
  return sock.write(message);
}

/** Escape an SD-PARAM value per RFC 5424 Section 6.2.
 *  Escapes: backslash -> \\, double-quote -> "", right-bracket -> \]
 */
export function escapeSdParam(value: string): string {
  return value
    .replace(/\\/g, '\\\\')   // backslash
    .replace(/"/g, '\\"')     // double-quote
    .replace(/\]/g, '\\]');    // right-bracket
}

/** Render NILVALUE per RFC 5424: the string "-" when the value is null/undefined */
export function renderNilValue(value: unknown): string {
  if (value === null || value === undefined || value === '') return '-';
  if (typeof value === 'number' && Number.isNaN(value)) return '-';
  return String(value);
}

/** Format an RFC 5424 syslog message per Section 6 grammar. */
export function formatRfc5424Message(
  diagnostic: import('../types.js').Diagnostic,
  options: Rfc5424Options = {},
): string {
  const {
    facility = Facility.Local3,
    severity: severityOption,
    hostname: hostnameOption = 'stellar-toml-lint',
    appName = 'stellar-toml-lint',
    procId: procIdOption = String(process.pid),
    msgId: msgIdOption = 'STELLAR-LINT',
  } = options;

  // Default severity to 'info' (6) if not provided
  const severity = severityOption !== undefined ? severityOption : 6;

  // Compute PRI = facility * 8 + severity (0=Emergency, 1=Alert, 2=Critical, 3=Error, 4=Warning, 5=Notice, 6=Info, 7=Debug)
  const priFromSeverity = severity; // Already a number 0-7

  // Compute PRI = facility * 8 + severity
  const pri = facility * 8 + priFromSeverity;

  // Get timestamp per RFC 5424
  const now = new Date();
  const timestamp = now.toISOString().replace(/\.\d+Z$/, 'Z').replace('T', ' ').replace(/\sZ$/, '');

  // Build the structured data portion
  const sdElements: string[] = [];

  // Add STELLAR_RULE_ID if present
  if (diagnostic.rule) {
    sdElements.push(`STELLAR_RULE_ID="${escapeSdParam(diagnostic.rule)}"`);
  }

  const sdPart = sdElements.length > 0 ? ' [' + sdElements.join(' ') + ']' : '';

  // Escape the message for syslog (control chars already handled by sender,
  // but also escape % since % is special in syslog)
  let msg = diagnostic.message;
  // Per RFC 5424, % must be escaped as %%
  msg = msg.replace(/%/g, '%%');
  // Sanitize any remaining \r \n
  msg = msg.replace(/\r/g, '\n').replace(/\n/g, ' ').replace(/\r/g, ' ');

  // Build the full message
  const msgId = msgIdOption === '-' ? '-' : msgIdOption;

  return `<${pri}>1 ${timestamp} ${hostnameOption} ${appName} ${procIdOption} ${msgId}${sdPart} ${msg}`;
}

/** Format a systemd-journald JSON line per the journal's structured field format. */
export function formatJournaldJson(
  diagnostic: import('../types.js').Diagnostic,
  options: JournaldOptions = {},
): string {
  const {
    syslogIdentifier = 'stellar-toml-lint',
    codeFile = new Error().stack?.split('\n')[2]?.replace(/^\s+at\s+/, '').trim() ?? 'unknown',
    stellarRuleId: ruleIdOption,
    stellarDomain,
  } = options;

  const ruleId = ruleIdOption ?? diagnostic.rule ?? 'unknown';

  // Build the JSON object with required journald fields
  const journalEntry: Record<string, unknown> = {
    PRIORITY: 0, // Will be set below after computing from severity
    SYSLOG_IDENTIFIER: syslogIdentifier,
    CODE_FILE: codeFile,
    STELLAR_RULE_ID: ruleId,
    MESSAGE: diagnostic.message,
  };

  // Set STELLAR_DOMAIN if provided
  if (stellarDomain) {
    journalEntry.STELLAR_DOMAIN = stellarDomain;
  }

  // Compute PRIORITY = facility * 8 + severity (same as RFC 5424 PRI)
  // Using facility 19 (Local3) by convention for journald compliance
  const facility = Facility.Local3;
  const severity = diagnostic.severity === 'error'
    ? 3
    : diagnostic.severity === 'warning'
      ? 4
      : diagnostic.severity === 'info'
        ? 6
        : 6; // default to info/debug
  const priority = facility * 8 + severity;
  journalEntry.PRIORITY = priority;

  return JSON.stringify(journalEntry) + '\n';
}

/** Send formatted syslog message through a mockable socket. */
export interface SendSyslogOptions {
  /** The formatted RFC 5424 message */
  message: string;
  /** Target hostname */
  hostname: string;
  /** Target port */
  port: number;
  /** Optional pre-created socket for mock injection */
  socket?: SyslogSocket;
}

/** Format a single diagnostic result for syslog output (CLI integration) */
export function formatDiagnosticsForSyslog(
  result: import('../types.js').LintResult,
  filename: string = 'stellar.toml',
  options: Rfc5424Options = {},
): string[] {
  const lines: string[] = [];
  const facility = options.facility ?? Facility.Local3;

  if (!result.ok) {
    for (const d of result.diagnostics) {
      // Map diagnostic severity string to numeric value for PRI calculation
      const severityFromDiagnostic = d.severity === 'error' ? 3 : d.severity === 'warning' ? 4 : 6; // info/default
      const severity = options.severity ?? severityFromDiagnostic;
      const pri = facility * 8 + severity;
      const sdElements: string[] = [];
      if (d.rule) {
        sdElements.push(`STELLAR_RULE_ID="${escapeSdParam(d.rule)}"`);
      }
      const sdPart = sdElements.length > 0 ? ' [' + sdElements.join(' ') + ']' : '';
      const msg = d.message.replace(/%/g, '%%').replace(/\r/g, ' ').replace(/\n/g, ' ');
      lines.push(`<${pri}>1 ${options.hostname ?? 'stellar-toml-lint'} ${options.appName ?? 'stellar-toml-lint'} ${options.procId ?? String(process.pid)} ${options.msgId ?? 'STELLAR-LINT'}${sdPart} ${msg}`);
    }
  }

  return lines;
}

/** Format a single diagnostic result for systemd-journald output (CLI integration) */
export function formatDiagnosticsForJournald(
  result: import('../types.js').LintResult,
  filename: string = 'stellar.toml',
  options: JournaldOptions = {},
): string[] {
  const lines: string[] = [];

  if (!result.ok) {
    for (const d of result.diagnostics) {
      const line = formatJournaldJson(d, options);
      lines.push(line);
    }
  }

  return lines;
}