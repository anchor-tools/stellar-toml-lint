import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { parse as parseToml } from 'smol-toml';

export type ForensicEventType =
  | 'SIGNING_KEY_CHANGED'
  | 'ISSUER_MODIFIED'
  | 'ASSET_REMOVED'
  | 'ENDPOINT_DOWNGRADED_HTTP'
  | 'VALIDATOR_DROPPED'
  | 'PRINCIPAL_CHANGED';

export type ForensicEventSeverity = 'critical' | 'high' | 'medium';

export type TimelineFormat = 'markdown' | 'json' | 'table';

export interface ForensicEvent {
  type: ForensicEventType;
  severity: ForensicEventSeverity;
  field: string;
  previousValue?: string;
  currentValue?: string;
  description: string;
  silentSwap: boolean;
  silentSwapReason?: string;
}

export interface SemanticDiffEntry {
  kind: 'added' | 'removed' | 'modified';
  path: string;
  previousValue?: unknown;
  currentValue?: unknown;
}

export interface RevisionSnapshot {
  revisionId: string;
  timestamp: string;
  author?: string;
  commitMessage?: string;
  source: 'git' | 'archive';
  rawContent: string;
  parsed: Record<string, unknown> | null;
  parseError?: string;
}

export interface TimelineEntry {
  revisionId: string;
  previousRevisionId: string | null;
  timestamp: string;
  author?: string;
  commitMessage?: string;
  source: 'git' | 'archive';
  version?: string;
  previousVersion?: string;
  diffs: SemanticDiffEntry[];
  events: ForensicEvent[];
  silentSwapDetected: boolean;
  parseError?: string;
}

export interface TimelineForensicsReport {
  target: string;
  source: 'git' | 'archive';
  revisionCount: number;
  totalEvents: number;
  silentSwapCount: number;
  eventCounts: Record<ForensicEventType, number>;
  entries: TimelineEntry[];
}

export interface GitTimelineOptions {
  since?: string;
  until?: string;
  maxCount?: number;
  cwd?: string;
}

const ENDPOINT_TOP_LEVEL_KEYS = [
  'FEDERATION_SERVER',
  'AUTH_SERVER',
  'TRANSFER_SERVER',
  'TRANSFER_SERVER_SEP0024',
  'KYC_SERVER',
  'WEB_AUTH_ENDPOINT',
  'DIRECT_PAYMENT_SERVER',
  'ANCHOR_QUOTE_SERVER',
  'HORIZON_URL',
  'URI_REQUEST_SIGNING_KEY',
] as const;

const ENDPOINT_DOC_KEYS = [
  'ORG_URL',
  'ORG_LOGO',
  'ORG_LICENSE',
  'ORG_TERMS_OF_SERVICE',
  'ORG_PRIVACY_POLICY',
] as const;

const CONVENTIONAL_SECURITY_PATTERN =
  /^(?:feat|fix|security|chore|refactor|ops)(?:\((?:security|keys?|signing|issuer|assets?|endpoints?|toml|release|validators?|principals?)\))?!?:|BREAKING CHANGE/i;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

function asRecordArray(value: unknown): Record<string, unknown>[] {
  if (!Array.isArray(value)) return [];
  return value.filter(isRecord);
}

function safeParseToml(content: string): {
  parsed: Record<string, unknown> | null;
  error?: string;
} {
  try {
    const result = parseToml(content);
    return { parsed: isRecord(result) ? result : {} };
  } catch (err) {
    return {
      parsed: null,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

function isHttpDowngrade(prev: string | undefined, curr: string | undefined): boolean {
  if (!prev || !curr) return false;
  return prev.toLowerCase().startsWith('https://') && curr.toLowerCase().startsWith('http://');
}

function stableJson(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map(stableJson).join(',')}]`;
  }
  if (isRecord(value)) {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function computeSemanticDiffs(
  prev: Record<string, unknown>,
  curr: Record<string, unknown>,
  prefix = '',
): SemanticDiffEntry[] {
  const diffs: SemanticDiffEntry[] = [];
  const allKeys = new Set([...Object.keys(prev), ...Object.keys(curr)]);

  for (const key of [...allKeys].sort()) {
    const path = prefix ? `${prefix}.${key}` : key;
    const hasPrev = Object.prototype.hasOwnProperty.call(prev, key);
    const hasCurr = Object.prototype.hasOwnProperty.call(curr, key);

    if (!hasPrev && hasCurr) {
      diffs.push({ kind: 'added', path, currentValue: curr[key] });
      continue;
    }
    if (hasPrev && !hasCurr) {
      diffs.push({ kind: 'removed', path, previousValue: prev[key] });
      continue;
    }

    const prevVal = prev[key];
    const currVal = curr[key];

    if (isRecord(prevVal) && isRecord(currVal)) {
      diffs.push(...computeSemanticDiffs(prevVal, currVal, path));
    } else if (stableJson(prevVal) !== stableJson(currVal)) {
      diffs.push({
        kind: 'modified',
        path,
        previousValue: prevVal,
        currentValue: currVal,
      });
    }
  }

  return diffs;
}

function hasVersionBump(prev: Record<string, unknown>, curr: Record<string, unknown>): boolean {
  const prevVer = asString(prev.VERSION);
  const currVer = asString(curr.VERSION);
  return Boolean(prevVer && currVer && prevVer !== currVer);
}

function hasMatchingCommitIntent(commitMessage: string | undefined): boolean {
  if (!commitMessage) return false;
  return CONVENTIONAL_SECURITY_PATTERN.test(commitMessage.trim());
}

function classifyEvents(
  prev: Record<string, unknown>,
  curr: Record<string, unknown>,
  commitMessage: string | undefined,
  source: 'git' | 'archive',
): ForensicEvent[] {
  const events: ForensicEvent[] = [];
  const versionBumped = hasVersionBump(prev, curr);
  const commitExplainsChange =
    source === 'archive' ? versionBumped : hasMatchingCommitIntent(commitMessage);

  const checkSilentSwap = (
    isCritical: boolean,
  ): { silentSwap: boolean; silentSwapReason?: string } => {
    if (!isCritical) return { silentSwap: false };
    if (versionBumped || commitExplainsChange) {
      return { silentSwap: false };
    }
    return {
      silentSwap: true,
      silentSwapReason:
        source === 'git'
          ? 'Critical key/endpoint changed without a matching conventional commit scope or VERSION bump'
          : 'Critical key/endpoint changed without a VERSION bump',
    };
  };

  // 1. SIGNING_KEY_CHANGED
  const prevSigningKey = asString(prev.SIGNING_KEY);
  const currSigningKey = asString(curr.SIGNING_KEY);
  if (prevSigningKey !== currSigningKey && (prevSigningKey || currSigningKey)) {
    const swap = checkSilentSwap(true);
    events.push({
      type: 'SIGNING_KEY_CHANGED',
      severity: 'critical',
      field: 'SIGNING_KEY',
      previousValue: prevSigningKey,
      currentValue: currSigningKey,
      description: `SIGNING_KEY changed from ${prevSigningKey ?? '<unset>'} to ${currSigningKey ?? '<unset>'}`,
      ...swap,
    });
  }

  // 2. ENDPOINT_DOWNGRADED_HTTP (top-level + DOCUMENTATION)
  for (const key of ENDPOINT_TOP_LEVEL_KEYS) {
    const prevUrl = asString(prev[key]);
    const currUrl = asString(curr[key]);
    if (isHttpDowngrade(prevUrl, currUrl)) {
      const swap = checkSilentSwap(true);
      events.push({
        type: 'ENDPOINT_DOWNGRADED_HTTP',
        severity: 'critical',
        field: key,
        previousValue: prevUrl,
        currentValue: currUrl,
        description: `${key} downgraded from HTTPS to HTTP (${prevUrl} -> ${currUrl})`,
        ...swap,
      });
    }
  }

  const prevDoc = isRecord(prev.DOCUMENTATION) ? prev.DOCUMENTATION : {};
  const currDoc = isRecord(curr.DOCUMENTATION) ? curr.DOCUMENTATION : {};
  for (const key of ENDPOINT_DOC_KEYS) {
    const prevUrl = asString(prevDoc[key]);
    const currUrl = asString(currDoc[key]);
    if (isHttpDowngrade(prevUrl, currUrl)) {
      const swap = checkSilentSwap(true);
      events.push({
        type: 'ENDPOINT_DOWNGRADED_HTTP',
        severity: 'high',
        field: `DOCUMENTATION.${key}`,
        previousValue: prevUrl,
        currentValue: currUrl,
        description: `DOCUMENTATION.${key} downgraded from HTTPS to HTTP (${prevUrl} -> ${currUrl})`,
        ...swap,
      });
    }
  }

  // 3. CURRENCIES: ISSUER_MODIFIED & ASSET_REMOVED
  const prevCurrencies = asRecordArray(prev.CURRENCIES);
  const currCurrencies = asRecordArray(curr.CURRENCIES);

  const currByCode = new Map<string, Set<string>>();
  for (const c of currCurrencies) {
    const code = asString(c.code);
    if (!code) continue;
    const issuers = currByCode.get(code) ?? new Set<string>();
    issuers.add(asString(c.issuer) ?? '');
    currByCode.set(code, issuers);
  }

  for (const prevAsset of prevCurrencies) {
    const code = asString(prevAsset.code);
    if (!code) continue;
    const prevIssuer = asString(prevAsset.issuer) ?? '';
    const currIssuers = currByCode.get(code);

    if (!currIssuers) {
      events.push({
        type: 'ASSET_REMOVED',
        severity: 'high',
        field: `CURRENCIES[${code}]`,
        previousValue: prevIssuer ? `${code}:${prevIssuer}` : code,
        description: `Asset ${code}${prevIssuer ? ` (${prevIssuer})` : ''} was removed`,
        silentSwap: false,
      });
    } else if (!currIssuers.has(prevIssuer)) {
      const nextIssuer = [...currIssuers][0] ?? '';
      const swap = checkSilentSwap(true);
      events.push({
        type: 'ISSUER_MODIFIED',
        severity: 'critical',
        field: `CURRENCIES[${code}].issuer`,
        previousValue: prevIssuer || '<unset>',
        currentValue: nextIssuer || '<unset>',
        description: `Asset ${code} issuer modified from ${prevIssuer || '<unset>'} to ${nextIssuer || '<unset>'}`,
        ...swap,
      });
    }
  }

  // 4. VALIDATOR_DROPPED
  const prevValidators = asRecordArray(prev.VALIDATORS);
  const currValidators = asRecordArray(curr.VALIDATORS);
  const currValidatorKeys = new Set(
    currValidators.map((v) => asString(v.PUBLIC_KEY) ?? asString(v.ALIAS) ?? stableJson(v)),
  );

  for (const prevVal of prevValidators) {
    const id = asString(prevVal.PUBLIC_KEY) ?? asString(prevVal.ALIAS) ?? stableJson(prevVal);
    if (!currValidatorKeys.has(id)) {
      events.push({
        type: 'VALIDATOR_DROPPED',
        severity: 'high',
        field: `VALIDATORS[${id}]`,
        previousValue: id,
        description: `Validator ${asString(prevVal.ALIAS) ?? id} was dropped`,
        silentSwap: false,
      });
    }
  }

  // 5. PRINCIPAL_CHANGED
  const prevPrincipals = asRecordArray(prev.PRINCIPALS);
  const currPrincipals = asRecordArray(curr.PRINCIPALS);
  if (stableJson(prevPrincipals) !== stableJson(currPrincipals)) {
    const prevNames = prevPrincipals.map((p) => asString(p.name) ?? asString(p.email) ?? 'unknown');
    const currNames = currPrincipals.map((p) => asString(p.name) ?? asString(p.email) ?? 'unknown');
    events.push({
      type: 'PRINCIPAL_CHANGED',
      severity: 'medium',
      field: 'PRINCIPALS',
      previousValue: prevNames.join(', ') || '<none>',
      currentValue: currNames.join(', ') || '<none>',
      description: `PRINCIPALS updated (${prevNames.join(', ') || '<none>'} -> ${currNames.join(', ') || '<none>'})`,
      silentSwap: false,
    });
  }

  return events;
}

function emptyEventCounts(): Record<ForensicEventType, number> {
  return {
    SIGNING_KEY_CHANGED: 0,
    ISSUER_MODIFIED: 0,
    ASSET_REMOVED: 0,
    ENDPOINT_DOWNGRADED_HTTP: 0,
    VALIDATOR_DROPPED: 0,
    PRINCIPAL_CHANGED: 0,
  };
}

export class TomlTimelineForensics {
  /**
   * Walk the Git commit history of a `stellar.toml` file using safe `execFileSync`
   * (no shell interpolation) and compute semantic diffs + forensic events.
   */
  analyzeGitHistory(filePath: string, options: GitTimelineOptions = {}): TimelineForensicsReport {
    const rawAbsFile = isAbsolute(filePath)
      ? filePath
      : resolve(options.cwd ?? process.cwd(), filePath);
    // `native` resolves Windows short (8.3) names and junctions consistently,
    // so the file and repository root compare equal across platforms.
    const absFile = realpathSync.native(rawAbsFile);
    const repoRoot = realpathSync.native(
      execFileSync('git', ['rev-parse', '--show-toplevel'], {
        cwd: options.cwd ?? dirname(absFile),
        encoding: 'utf8',
      }).trim(),
    );

    const relPath = relative(repoRoot, absFile).replaceAll('\\', '/');
    const logArgs = ['log', '--reverse', '--follow', '--format=%H%x1f%aI%x1f%an%x1f%s%x1e'];
    if (options.since) logArgs.push(`--since=${options.since}`);
    if (options.until) logArgs.push(`--until=${options.until}`);
    if (options.maxCount !== undefined && options.maxCount > 0) {
      logArgs.push(`-n`, String(options.maxCount));
    }
    logArgs.push('--', relPath);

    const logOutput = execFileSync('git', logArgs, {
      cwd: repoRoot,
      encoding: 'utf8',
    });

    const records = logOutput
      .split('\x1e')
      .map((r) => r.trim())
      .filter((r) => r.length > 0);

    const snapshots: RevisionSnapshot[] = [];
    for (const record of records) {
      const [hash, timestamp, author, commitMessage] = record.split('\x1f');
      if (!hash) continue;

      const rawContent = execFileSync('git', ['show', `${hash}:${relPath}`], {
        cwd: repoRoot,
        encoding: 'utf8',
      });
      const { parsed, error } = safeParseToml(rawContent);
      snapshots.push({
        revisionId: hash,
        timestamp: timestamp ?? '',
        author: author ?? '',
        commitMessage: commitMessage ?? '',
        source: 'git',
        rawContent,
        parsed,
        parseError: error,
      });
    }

    return this.analyzeSnapshots(relPath, 'git', snapshots);
  }

  /**
   * Walk an ordered directory of archived `.toml` snapshots (sorted lexicographically)
   * and compute semantic diffs + forensic events between consecutive snapshots.
   */
  analyzeArchiveDirectory(dirPath: string): TimelineForensicsReport {
    const absDir = resolve(dirPath);
    const files = readdirSync(absDir)
      .filter((name) => name.toLowerCase().endsWith('.toml'))
      .sort();

    const snapshots: RevisionSnapshot[] = files.map((fileName) => {
      const rawContent = readFileSync(join(absDir, fileName), 'utf8');
      const { parsed, error } = safeParseToml(rawContent);
      return {
        revisionId: fileName,
        timestamp: fileName.replace(/\.toml$/i, ''),
        source: 'archive',
        rawContent,
        parsed,
        parseError: error,
      };
    });

    return this.analyzeSnapshots(absDir, 'archive', snapshots);
  }

  /**
   * Analyze a pre-loaded sequence of snapshots in chronological order.
   */
  analyzeSnapshots(
    target: string,
    source: 'git' | 'archive',
    snapshots: RevisionSnapshot[],
  ): TimelineForensicsReport {
    const entries: TimelineEntry[] = [];
    const eventCounts = emptyEventCounts();
    let totalEvents = 0;
    let silentSwapCount = 0;

    for (let i = 0; i < snapshots.length; i++) {
      const curr = snapshots[i]!;
      const prev = i > 0 ? snapshots[i - 1]! : null;

      let diffs: SemanticDiffEntry[] = [];
      let events: ForensicEvent[] = [];

      if (prev && prev.parsed && curr.parsed) {
        diffs = computeSemanticDiffs(prev.parsed, curr.parsed);
        events = classifyEvents(prev.parsed, curr.parsed, curr.commitMessage, source);
      }

      for (const ev of events) {
        eventCounts[ev.type] += 1;
        totalEvents += 1;
        if (ev.silentSwap) {
          silentSwapCount += 1;
        }
      }

      entries.push({
        revisionId: curr.revisionId,
        previousRevisionId: prev ? prev.revisionId : null,
        timestamp: curr.timestamp,
        author: curr.author,
        commitMessage: curr.commitMessage,
        source,
        version: curr.parsed ? asString(curr.parsed.VERSION) : undefined,
        previousVersion: prev?.parsed ? asString(prev.parsed.VERSION) : undefined,
        diffs,
        events,
        silentSwapDetected: events.some((e) => e.silentSwap),
        parseError: curr.parseError,
      });
    }

    return {
      target,
      source,
      revisionCount: snapshots.length,
      totalEvents,
      silentSwapCount,
      eventCounts,
      entries,
    };
  }

  /**
   * Render a forensic timeline report in Markdown, JSON, or terminal table format.
   */
  formatReport(report: TimelineForensicsReport, format: TimelineFormat = 'table'): string {
    if (format === 'json') {
      return JSON.stringify(report, null, 2);
    }
    if (format === 'markdown') {
      return formatTimelineMarkdown(report);
    }
    return formatTimelineTable(report);
  }
}

export function formatTimelineMarkdown(report: TimelineForensicsReport): string {
  const lines: string[] = [
    `# stellar.toml Timeline Forensics Report`,
    '',
    `- **Target:** \`${report.target}\``,
    `- **Source:** ${report.source}`,
    `- **Revisions analyzed:** ${report.revisionCount}`,
    `- **High-risk events:** ${report.totalEvents}`,
    `- **Silent swap anomalies:** ${report.silentSwapCount}`,
    '',
    '| Revision | Timestamp | Commit / Label | Events | Silent Swap |',
    '| --- | --- | --- | --- | --- |',
  ];

  for (const entry of report.entries) {
    const shortRev = entry.source === 'git' ? entry.revisionId.slice(0, 8) : entry.revisionId;
    const label = (entry.commitMessage ?? '(archive snapshot)').replaceAll('|', '\\|');
    const eventSummary =
      entry.events.length > 0
        ? entry.events.map((e) => `\`${e.type}\``).join(', ')
        : entry.previousRevisionId === null
          ? 'Initial revision'
          : 'No high-risk events';
    const swapFlag = entry.silentSwapDetected ? 'YES' : 'no';
    lines.push(
      `| \`${shortRev}\` | ${entry.timestamp} | ${label} | ${eventSummary} | ${swapFlag} |`,
    );
  }

  return `${lines.join('\n')}\n`;
}

export function formatTimelineTable(report: TimelineForensicsReport): string {
  const lines: string[] = [
    `Timeline Forensics: ${report.target} (${report.source})`,
    `Revisions: ${report.revisionCount} | Events: ${report.totalEvents} | Silent Swaps: ${report.silentSwapCount}`,
    '--------------------------------------------------------------------------------',
    'REV       TIMESTAMP                 EVENTS                            SILENT',
    '--------------------------------------------------------------------------------',
  ];

  for (const entry of report.entries) {
    const shortRev = (entry.source === 'git' ? entry.revisionId.slice(0, 8) : entry.revisionId)
      .padEnd(9)
      .slice(0, 9);
    const ts = entry.timestamp.padEnd(25).slice(0, 25);
    const evText = (
      entry.events.length > 0
        ? entry.events.map((e) => e.type).join(', ')
        : entry.previousRevisionId === null
          ? 'INITIAL'
          : '-'
    )
      .padEnd(33)
      .slice(0, 33);
    const silent = entry.silentSwapDetected ? 'YES' : 'no';
    lines.push(`${shortRev} ${ts} ${evText} ${silent}`);
  }

  return `${lines.join('\n')}\n`;
}
