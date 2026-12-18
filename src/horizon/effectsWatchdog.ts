/**
 * Horizon /accounts/{id}/effects governance-change watchdog.
 *
 * Privileged SDF accounts declared in stellar.toml are watched for signer,
 * threshold, flag, home-domain, and trustline authorization changes. Cursors
 * persist the last processed paging_token so restarts do not duplicate alerts.
 */
import { readFile, writeFile } from 'node:fs/promises';
import { parse } from 'smol-toml';
import { StrKey } from '@stellar/stellar-base';

export interface PrivilegedAccount {
  account: string;
  roles: string[];
}

export interface HorizonEffect {
  id?: string;
  paging_token: string;
  account?: string;
  type: string;
  type_i?: number;
  created_at?: string;
  ledger_attr?: number;
  [key: string]: unknown;
}

export type EffectSeverity = 'CRITICAL' | 'HIGH' | 'INFO';

export interface IncidentAlertEvent {
  id: string;
  type: 'horizon.effect';
  severity: EffectSeverity;
  account: string;
  roles: string[];
  effectType: string;
  pagingToken: string;
  ledger?: number;
  occurredAt?: string;
  timestamp: string;
  summary: string;
  effect: HorizonEffect;
}

export interface IncidentWebhookDispatcherOptions {
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  headers?: Record<string, string>;
}

/** Minimal incident webhook dispatcher using the alert event JSON shape. */
export class IncidentWebhookDispatcher {
  private readonly webhookUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly headers: Record<string, string>;

  constructor(webhookUrl: string, options: IncidentWebhookDispatcherOptions = {}) {
    this.webhookUrl = webhookUrl;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 10_000;
    this.headers = options.headers ?? {};
  }

  async dispatch(event: IncidentAlertEvent): Promise<void> {
    const response = await this.fetchImpl(this.webhookUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...this.headers },
      body: JSON.stringify(event),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!response.ok) {
      throw new Error(`Incident webhook returned HTTP ${response.status}`);
    }
  }
}

export interface EffectsCursorStore {
  load(): Promise<Record<string, string>>;
  save(cursors: Record<string, string>): Promise<void>;
}

export class MemoryCursorStore implements EffectsCursorStore {
  private cursors: Record<string, string>;

  constructor(initial: Record<string, string> = {}) {
    this.cursors = { ...initial };
  }

  async load(): Promise<Record<string, string>> {
    return { ...this.cursors };
  }

  async save(cursors: Record<string, string>): Promise<void> {
    this.cursors = { ...cursors };
  }
}

export class FileCursorStore implements EffectsCursorStore {
  private readonly path: string;

  constructor(path: string) {
    this.path = path;
  }

  async load(): Promise<Record<string, string>> {
    let text: string;
    try {
      text = await readFile(this.path, 'utf8');
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return {};
      throw error;
    }
    const parsed: unknown = JSON.parse(text);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new Error(`Cursor file ${this.path} must contain a JSON object`);
    }
    const cursors: Record<string, string> = {};
    for (const [key, value] of Object.entries(parsed)) {
      if (typeof value !== 'string') {
        throw new Error(`Cursor file ${this.path} has a non-string cursor for ${key}`);
      }
      cursors[key] = value;
    }
    return cursors;
  }

  async save(cursors: Record<string, string>): Promise<void> {
    await writeFile(this.path, `${JSON.stringify(cursors, null, 2)}\n`, 'utf8');
  }
}

export interface HorizonEffectsWatchdogOptions {
  horizonUrl?: string;
  fetchImpl?: typeof fetch;
  cursorStore?: EffectsCursorStore;
  dispatcher?: { dispatch(event: IncidentAlertEvent): Promise<void> };
  onAlert?: (event: IncidentAlertEvent) => void | Promise<void>;
  signal?: AbortSignal;
  pollLimit?: number;
  now?: () => Date;
}

export interface WatchError {
  account: string;
  message: string;
}

export interface HorizonEffectsWatchResult {
  ok: boolean;
  accountsChecked: number;
  effectsProcessed: number;
  alerts: IncidentAlertEvent[];
  cursors: Record<string, string>;
  errors: WatchError[];
}

const CRITICAL_EFFECTS = new Set([
  'signer_created',
  'signer_updated',
  'signer_removed',
  'account_thresholds_updated',
  'account_flags_updated',
  'account_home_domain_updated',
]);

const HIGH_EFFECTS = new Set(['account_removed', 'trustline_flags_updated']);

const INFO_EFFECTS = new Set([
  'trustline_created',
  'trustline_updated',
  'trustline_removed',
  'trustline_authorized',
  'trustline_deauthorized',
  'trustline_authorized_to_maintain_liabilities',
  'trustline_capability_updated',
]);

/** Extracts SDF signing, issuer, and ACCOUNTS keys from a stellar.toml source. */
export function collectPrivilegedAccounts(tomlSource: string): PrivilegedAccount[] {
  let parsed: Record<string, unknown>;
  try {
    parsed = parse(tomlSource);
  } catch {
    return [];
  }

  const seen = new Map<string, Set<string>>();
  const add = (value: unknown, role: string): void => {
    if (typeof value !== 'string' || !StrKey.isValidEd25519PublicKey(value)) return;
    const roles = seen.get(value) ?? new Set<string>();
    roles.add(role);
    seen.set(value, roles);
  };

  add(parsed.SIGNING_KEY, 'SIGNING_KEY');
  if (Array.isArray(parsed.ACCOUNTS)) {
    parsed.ACCOUNTS.forEach((account, index) => add(account, `ACCOUNTS[${index}]`));
  }
  if (Array.isArray(parsed.CURRENCIES)) {
    parsed.CURRENCIES.forEach((currency, index) => {
      if (isRecord(currency)) add(currency.issuer, `CURRENCIES[${index}].issuer`);
    });
  }

  return [...seen.entries()].map(([account, roles]) => ({
    account,
    roles: [...roles],
  }));
}

/** Classifies a Horizon effect. Unknown routine effects return `null`. */
export function classifyEffect(effect: HorizonEffect): EffectSeverity | null {
  if (CRITICAL_EFFECTS.has(effect.type)) return 'CRITICAL';
  if (effect.type === 'data_removed') {
    return isConfigMemoRequired(effect) ? 'HIGH' : 'INFO';
  }
  if (HIGH_EFFECTS.has(effect.type)) return 'HIGH';
  if (INFO_EFFECTS.has(effect.type)) return 'INFO';
  return null;
}

export class HorizonEffectsWatchdog {
  private readonly accounts: PrivilegedAccount[];
  private readonly accountRoles = new Map<string, string[]>();
  private readonly horizonUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly cursorStore: EffectsCursorStore;
  private readonly dispatcher?: { dispatch(event: IncidentAlertEvent): Promise<void> };
  private readonly onAlert?: (event: IncidentAlertEvent) => void | Promise<void>;
  private readonly signal?: AbortSignal;
  private readonly pollLimit: number;
  private readonly now: () => Date;
  private cursors: Record<string, string> = {};
  private initialized = false;

  constructor(
    stellarTomlOrAccounts: string | PrivilegedAccount[],
    options: HorizonEffectsWatchdogOptions = {},
  ) {
    this.accounts =
      typeof stellarTomlOrAccounts === 'string'
        ? collectPrivilegedAccounts(stellarTomlOrAccounts)
        : stellarTomlOrAccounts;
    for (const entry of this.accounts) {
      this.accountRoles.set(entry.account, entry.roles);
    }
    this.horizonUrl = (options.horizonUrl ?? 'https://horizon.stellar.org').replace(/\/$/, '');
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.cursorStore = options.cursorStore ?? new MemoryCursorStore();
    this.dispatcher = options.dispatcher;
    this.onAlert = options.onAlert;
    this.signal = options.signal;
    this.pollLimit = options.pollLimit ?? 200;
    this.now = options.now ?? (() => new Date());
  }

  async init(): Promise<void> {
    if (this.initialized) return;
    this.cursors = await this.cursorStore.load();
    this.initialized = true;
  }

  getCursors(): Record<string, string> {
    return { ...this.cursors };
  }

  async processEffects(account: string, effects: HorizonEffect[]): Promise<IncidentAlertEvent[]> {
    const result = await this.processEffectsWithCount(account, effects);
    return result.alerts;
  }

  async pollOnce(): Promise<HorizonEffectsWatchResult> {
    await this.init();
    const alerts: IncidentAlertEvent[] = [];
    const errors: WatchError[] = [];
    let effectsProcessed = 0;

    for (const { account } of this.accounts) {
      const query = new URLSearchParams({ order: 'asc', limit: String(this.pollLimit) });
      const cursor = this.cursors[account];
      if (cursor) query.set('cursor', cursor);
      const url = `${this.horizonUrl}/accounts/${encodeURIComponent(account)}/effects?${query.toString()}`;
      try {
        const response = await this.fetchImpl(url, {
          headers: { accept: 'application/json' },
          ...(this.signal ? { signal: this.signal } : {}),
        });
        if (!response.ok) {
          throw new Error(`Horizon returned HTTP ${response.status}`);
        }
        const payload: unknown = await response.json();
        const records = extractEffectRecords(payload);
        const result = await this.processEffectsWithCount(account, records);
        alerts.push(...result.alerts);
        effectsProcessed += result.processed;
      } catch (error) {
        if (this.signal?.aborted) break;
        errors.push({ account, message: errorMessage(error) });
      }
    }

    return {
      ok: errors.length === 0,
      accountsChecked: this.accounts.length,
      effectsProcessed,
      alerts,
      cursors: this.getCursors(),
      errors,
    };
  }

  async watch(signal?: AbortSignal): Promise<HorizonEffectsWatchResult> {
    await this.init();
    const controller = new AbortController();
    const external = signal ?? this.signal;
    const onAbort = (): void => controller.abort();
    if (external) {
      if (external.aborted) controller.abort();
      else external.addEventListener('abort', onAbort, { once: true });
    }

    const alerts: IncidentAlertEvent[] = [];
    const errors: WatchError[] = [];
    let effectsProcessed = 0;

    const tasks = this.accounts.map(async ({ account }) => {
      const query = new URLSearchParams();
      const cursor = this.cursors[account];
      if (cursor) query.set('cursor', cursor);
      const suffix = query.toString() ? `?${query.toString()}` : '';
      const url = `${this.horizonUrl}/accounts/${encodeURIComponent(account)}/effects${suffix}`;
      try {
        const response = await this.fetchImpl(url, {
          headers: { accept: 'text/event-stream' },
          signal: controller.signal,
        });
        if (!response.ok) {
          throw new Error(`Horizon returned HTTP ${response.status}`);
        }
        if (!response.body) {
          throw new Error('Horizon returned an empty SSE body');
        }
        await parseSseStream(response.body, controller.signal, async (effect) => {
          const result = await this.processEffectsWithCount(account, [effect]);
          alerts.push(...result.alerts);
          effectsProcessed += result.processed;
        });
      } catch (error) {
        if (!controller.signal.aborted) {
          errors.push({ account, message: errorMessage(error) });
        }
      }
    });

    try {
      await Promise.all(tasks);
    } finally {
      external?.removeEventListener('abort', onAbort);
      controller.abort();
    }

    return {
      ok: errors.length === 0,
      accountsChecked: this.accounts.length,
      effectsProcessed,
      alerts,
      cursors: this.getCursors(),
      errors,
    };
  }

  private async processEffectsWithCount(
    account: string,
    effects: HorizonEffect[],
  ): Promise<{ alerts: IncidentAlertEvent[]; processed: number }> {
    await this.init();
    const roles = this.accountRoles.get(account) ?? [];
    const alerts: IncidentAlertEvent[] = [];
    let processed = 0;

    for (const effect of effects) {
      if (!isRecord(effect) || typeof effect.paging_token !== 'string') continue;
      const cursor = this.cursors[account];
      if (cursor && comparePagingTokens(effect.paging_token, cursor) <= 0) continue;

      const severity = classifyEffect(effect);
      if (severity) {
        const event: IncidentAlertEvent = {
          id: effect.id ?? `${account}:${effect.paging_token}`,
          type: 'horizon.effect',
          severity,
          account,
          roles,
          effectType: effect.type,
          pagingToken: effect.paging_token,
          ...(typeof effect.ledger_attr === 'number' ? { ledger: effect.ledger_attr } : {}),
          ...(typeof effect.created_at === 'string' ? { occurredAt: effect.created_at } : {}),
          timestamp: this.now().toISOString(),
          summary: summarizeEffect(account, effect, roles, severity),
          effect,
        };
        if (this.dispatcher) await this.dispatcher.dispatch(event);
        if (this.onAlert) await this.onAlert(event);
        alerts.push(event);
      }

      this.cursors[account] = effect.paging_token;
      await this.cursorStore.save(this.cursors);
      processed++;
    }

    return { alerts, processed };
  }
}

async function parseSseStream(
  body: ReadableStream<Uint8Array>,
  signal: AbortSignal,
  onEffect: (effect: HorizonEffect) => Promise<void>,
): Promise<void> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let dataLines: string[] = [];

  const dispatch = async (): Promise<void> => {
    if (dataLines.length === 0) return;
    const data = dataLines.join('\n');
    dataLines = [];
    let parsed: unknown;
    try {
      parsed = JSON.parse(data);
    } catch {
      return;
    }
    if (isRecord(parsed)) await onEffect(parsed as HorizonEffect);
  };

  const handleLine = async (rawLine: string): Promise<void> => {
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
    if (line === '') {
      await dispatch();
    } else if (line.startsWith('data:')) {
      dataLines.push(line.slice(5).trimStart());
    }
  };

  try {
    while (!signal.aborted) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let newline = buffer.indexOf('\n');
      while (newline !== -1) {
        const rawLine = buffer.slice(0, newline);
        buffer = buffer.slice(newline + 1);
        await handleLine(rawLine);
        newline = buffer.indexOf('\n');
      }
    }
    buffer += decoder.decode();
    if (buffer.length > 0) await handleLine(buffer);
    await dispatch();
  } catch (error) {
    if (!signal.aborted) throw error;
  } finally {
    if (signal.aborted) await reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
}

function extractEffectRecords(payload: unknown): HorizonEffect[] {
  if (Array.isArray(payload)) return payload as HorizonEffect[];
  if (isRecord(payload) && isRecord(payload._embedded)) {
    const records = payload._embedded.records;
    if (Array.isArray(records)) return records as HorizonEffect[];
  }
  throw new Error('Horizon effects response has no records array');
}

function isConfigMemoRequired(effect: HorizonEffect): boolean {
  const candidates: unknown[] = [effect.name, effect.key, effect.data, effect.data_name];
  if (isRecord(effect.details)) {
    candidates.push(effect.details.name, effect.details.key, effect.details.data);
  }
  return candidates.some((value) => value === 'config.memo_required');
}

function summarizeEffect(
  account: string,
  effect: HorizonEffect,
  roles: string[],
  severity: EffectSeverity,
): string {
  if (effect.type === 'data_removed' && isConfigMemoRequired(effect)) {
    return `${severity} ${effect.type} removed config.memo_required on ${account}`;
  }
  const roleText = roles.length > 0 ? ` (${roles.join(', ')})` : '';
  return `${severity} ${effect.type} on ${account}${roleText}`;
}

function comparePagingTokens(a: string, b: string): number {
  if (/^\d+$/.test(a) && /^\d+$/.test(b)) {
    const left = BigInt(a);
    const right = BigInt(b);
    return left < right ? -1 : left > right ? 1 : 0;
  }
  return a < b ? -1 : a > b ? 1 : 0;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
