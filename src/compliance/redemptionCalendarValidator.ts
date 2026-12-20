import { errorMessage, isoDate, record, text, timestamp } from './common.js';
import type { ComplianceFinding } from './common.js';

export type SettlementRail = 'FEDWIRE' | 'TARGET2' | 'FPS' | 'PIX';
export interface RedemptionSchedule {
  rail: SettlementRail;
  timezone: string;
  cutoff: string;
  business_day_offset: number;
  holidays: string[];
}
export interface RedemptionCalendarReport {
  ok: boolean;
  findings: ComplianceFinding[];
  schedule?: RedemptionSchedule;
}

function addDays(day: string, n: number): string {
  return new Date(Date.parse(`${day}T00:00:00Z`) + n * 86400000).toISOString().slice(0, 10);
}
function weekday(day: string): number {
  return new Date(`${day}T00:00:00Z`).getUTCDay();
}
function date(year: number, month: number, day: number): string {
  return `${year.toString().padStart(4, '0')}-${month.toString().padStart(2, '0')}-${day.toString().padStart(2, '0')}`;
}
function nthMonday(year: number, month: number, nth: number): string {
  const first = date(year, month, 1);
  return addDays(first, ((8 - weekday(first)) % 7) + (nth - 1) * 7);
}
function easter(year: number): string {
  // Gregorian computus. TARGET closes on Good Friday and Easter Monday.
  const a = year % 19,
    b = Math.floor(year / 100),
    c = year % 100;
  const d = Math.floor(b / 4),
    e = b % 4,
    f = Math.floor((b + 8) / 25);
  const g = Math.floor((b - f + 1) / 3),
    h = (19 * a + b - d - g + 15) % 30;
  const i = Math.floor(c / 4),
    k = c % 4,
    l = (32 + 2 * e + 2 * i - h - k) % 7;
  const m = Math.floor((a + 11 * h + 22 * l) / 451),
    n = h + l - 7 * m + 114;
  return date(year, Math.floor(n / 31), (n % 31) + 1);
}

/** Standard rail closures; explicit anchor holiday dates are additional closures. */
export function railHolidays(rail: SettlementRail, year: number): string[] {
  if (!Number.isInteger(year) || year < 1900 || year > 9998)
    throw new Error('Calendar year must be in 1900–9998');
  const days: string[] = [];
  if (rail === 'FEDWIRE') {
    days.push(
      nthMonday(year, 1, 3),
      nthMonday(year, 2, 3),
      nthMonday(year, 9, 1),
      nthMonday(year, 10, 2),
    );
    const may31 = date(year, 5, 31);
    days.push(addDays(may31, -((weekday(may31) + 6) % 7)));
    const nov1 = date(year, 11, 1);
    days.push(addDays(nov1, ((11 - weekday(nov1)) % 7) + 21));
    for (const [month, day] of [
      [1, 1],
      [6, 19],
      [7, 4],
      [11, 11],
      [12, 25],
    ]) {
      if (month === 6 && year < 2022) continue;
      const holiday = date(year, month!, day!);
      // Reserve Banks observe Sunday on Monday; Saturday does not close Friday.
      days.push(weekday(holiday) === 0 ? addDays(holiday, 1) : holiday);
    }
  } else if (rail === 'TARGET2') {
    days.push(
      date(year, 1, 1),
      date(year, 5, 1),
      date(year, 12, 25),
      date(year, 12, 26),
      addDays(easter(year), -2),
      addDays(easter(year), 1),
    );
  } else if (rail !== 'FPS' && rail !== 'PIX') throw new Error('Unknown settlement rail');
  return [...new Set(days)].sort();
}

function formatter(timezone: string): Intl.DateTimeFormat {
  return new Intl.DateTimeFormat('en-GB', {
    timeZone: timezone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  });
}
function localParts(
  ms: number,
  format: Intl.DateTimeFormat,
): { day: string; minute: number; second: number; naive: number } {
  const parts = Object.fromEntries(format.formatToParts(ms).map((part) => [part.type, part.value]));
  const day = `${parts.year}-${parts.month}-${parts.day}`;
  const minute = Number(parts.hour) * 60 + Number(parts.minute),
    second = Number(parts.second);
  return {
    day,
    minute,
    second,
    naive: Date.parse(`${day}T${parts.hour}:${parts.minute}:${parts.second}Z`),
  };
}

/** Resolve a local cutoff with Intl only: earlier fold; first valid minute after a DST gap. */
function cutoffInstant(day: string, cutoff: string, format: Intl.DateTimeFormat): number {
  const naive = Date.parse(`${day}T${cutoff}:00Z`);
  const offsets = new Set<number>();
  for (const hours of [-36, -12, 0, 12, 36]) {
    const sample = naive + hours * 3600000;
    offsets.add(localParts(sample, format).naive - sample);
  }
  // Covers DST gaps and whole-date skips without guessing a timezone's UTC offset.
  for (let minutes = 0; minutes <= 1440; minutes++) {
    const target = naive + minutes * 60000;
    const matches = [...offsets]
      .map((offset) => target - offset)
      .filter((candidate) => localParts(candidate, format).naive === target);
    if (matches.length) return Math.min(...matches);
  }
  throw new Error('Could not resolve the local settlement cutoff');
}

export class RedemptionSlaCalendarValidator {
  constructor(private readonly now: () => number = Date.now) {}

  validate(
    input: unknown,
    at: string = new Date(this.now()).toISOString(),
  ): RedemptionCalendarReport {
    const findings: ComplianceFinding[] = [];
    const add = (
      path: string,
      message: string,
      severity: ComplianceFinding['severity'] = 'error',
    ): void => {
      findings.push({
        rule: `redemption/${severity === 'warning' ? 'stale-calendar' : 'invalid-schedule'}`,
        path,
        message,
        severity,
      });
    };
    try {
      const value = record(input);
      const rail = text(value.rail);
      if (rail !== 'FEDWIRE' && rail !== 'TARGET2' && rail !== 'FPS' && rail !== 'PIX')
        throw new Error('Unknown settlement rail');
      const timezone = text(value.timezone);
      if (!timezone.includes('/'))
        throw new Error('Use an IANA Area/Location timezone, not an abbreviation');
      const format = formatter(timezone); // Intl rejects nonexistent IANA identifiers.
      const reference = localParts(timestamp(at), format).day;
      const year = Number(reference.slice(0, 4));
      if (year < 1900 || year > 9997) throw new Error('Reference year must be in 1900–9997');
      const cutoff = text(value.cutoff);
      if (!/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(cutoff))
        throw new Error('Cutoff must be a 24-hour HH:MM time');
      const offset = value.business_day_offset;
      if (typeof offset !== 'number' || !Number.isInteger(offset) || offset < 0 || offset > 365)
        throw new Error('business_day_offset must be an integer from 0 to 365');
      if (!Array.isArray(value.holidays)) throw new Error('holidays must be an array of ISO dates');
      const holidays = value.holidays.map(isoDate);
      if (holidays.some((day, i) => i > 0 && day <= holidays[i - 1]!))
        throw new Error('Holiday dates must be strictly increasing without duplicates');
      if (rail === 'FEDWIRE' || rail === 'TARGET2') {
        for (const required of [year, year + 1]) {
          if (!holidays.some((day) => day.startsWith(`${required}-`)))
            add(
              'holidays',
              `Holiday calendar is missing dates for ${required}; built-in standard rail closures still apply`,
              'warning',
            );
        }
      }
      return {
        ok: true,
        findings,
        schedule: { rail, timezone, cutoff, business_day_offset: offset, holidays },
      };
    } catch (error) {
      add('', errorMessage(error));
      return { ok: false, findings };
    }
  }

  /** ETA is the disclosed cutoff on the T+N settlement date, not an intraday rail guarantee. */
  settlementEta(input: unknown, at: string = new Date(this.now()).toISOString()): string {
    const report = this.validate(input, at);
    if (!report.schedule) throw new Error(report.findings.map((f) => f.message).join('; '));
    const schedule = report.schedule,
      format = formatter(schedule.timezone),
      instant = timestamp(at);
    let day = localParts(instant, format).day;
    const closures = new Set(schedule.holidays);
    const cached = new Map<number, Set<string>>();
    const businessDay = (candidate: string): boolean => {
      if (closures.has(candidate)) return false;
      if (schedule.rail === 'FPS' || schedule.rail === 'PIX') return true;
      if (weekday(candidate) === 0 || weekday(candidate) === 6) return false;
      const year = Number(candidate.slice(0, 4));
      if (!cached.has(year)) cached.set(year, new Set(railHolidays(schedule.rail, year)));
      return !cached.get(year)!.has(candidate);
    };
    let steps = 0;
    const nextBusinessDay = (): void => {
      do {
        day = addDays(day, 1);
        if (++steps > 20000)
          throw new Error('No settlement day within the supported search window');
      } while (!businessDay(day));
    };
    if (!businessDay(day) || instant >= cutoffInstant(day, schedule.cutoff, format))
      nextBusinessDay();
    for (let n = 0; n < schedule.business_day_offset; n++) nextBusinessDay();
    return new Date(cutoffInstant(day, schedule.cutoff, format)).toISOString();
  }
}
