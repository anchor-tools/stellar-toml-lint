/** Shared, strict input parsing for the opt-in compliance audits. */
export interface ComplianceFinding {
  rule: string;
  severity: 'error' | 'warning' | 'critical';
  path: string;
  message: string;
}

export function record(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Error('Expected an object');
  }
  return value as Record<string, unknown>;
}

export function text(value: unknown): string {
  if (typeof value !== 'string' || value.trim() === '')
    throw new Error('Expected a nonempty string');
  return value;
}

export function isoDate(value: unknown): string {
  const date = text(value);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new Error('Expected an ISO calendar date');
  const ms = Date.parse(`${date}T00:00:00Z`);
  if (!Number.isFinite(ms) || new Date(ms).toISOString().slice(0, 10) !== date) {
    throw new Error('Invalid calendar date');
  }
  return date;
}

/** Require an explicit offset, valid civil date and time, not Date.parse's rollover syntax. */
export function timestamp(value: unknown): number {
  const s = text(value);
  if (
    !/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,3})?(?:Z|[+-](?:(?:0\d|1[0-3]):[0-5]\d|14:00))$/.test(
      s,
    )
  ) {
    throw new Error('Expected an ISO timestamp with an explicit timezone');
  }
  isoDate(s.slice(0, 10));
  return Date.parse(s);
}

export interface IsoDuration {
  years: number;
  months: number;
  days: number;
  seconds: number;
}

/** Positive ISO 8601 durations; weeks stand alone, fractions occur only on the last unit. */
export function parseIsoDuration(value: unknown): IsoDuration {
  const s = text(value);
  const weeks = /^P(\d+(?:[.,]\d+)?)W$/.exec(s);
  if (weeks) {
    const days = Number(weeks[1]!.replace(',', '.')) * 7;
    if (!Number.isFinite(days) || days <= 0)
      throw new Error('Duration must be positive and finite');
    return { years: 0, months: 0, days, seconds: 0 };
  }
  const match =
    /^P(?:(\d+(?:[.,]\d+)?)Y)?(?:(\d+(?:[.,]\d+)?)M)?(?:(\d+(?:[.,]\d+)?)D)?(?:T(?:(\d+(?:[.,]\d+)?)H)?(?:(\d+(?:[.,]\d+)?)M)?(?:(\d+(?:[.,]\d+)?)S)?)?$/.exec(
      s,
    );
  if (!match || s === 'P' || s.endsWith('T')) throw new Error('Invalid ISO 8601 duration');
  const units = match.slice(1);
  let last = -1;
  units.forEach((u, i) => {
    if (u !== undefined) last = i;
  });
  if (units.some((u, i) => u !== undefined && /[.,]/.test(u) && i !== last)) {
    throw new Error('Only the smallest duration unit may be fractional');
  }
  const [years, months, days, hours, minutes, seconds] = units.map((u) =>
    Number((u ?? '0').replace(',', '.')),
  );
  const result = {
    years: years!,
    months: months!,
    days: days!,
    seconds: hours! * 3600 + minutes! * 60 + seconds!,
  };
  if (
    Object.values(result).some((n) => !Number.isFinite(n)) ||
    Object.values(result).every((n) => n === 0)
  ) {
    throw new Error('Duration must be positive and finite');
  }
  // Fractional years/months have no unambiguous civil-calendar interpretation.
  if (!Number.isSafeInteger(result.years) || !Number.isSafeInteger(result.months)) {
    throw new Error('Calendar years and months must be whole numbers');
  }
  return result;
}

export function fixedDurationSeconds(value: unknown): number {
  const duration = parseIsoDuration(value);
  if (duration.years || duration.months)
    throw new Error('Use fixed days/hours/minutes/seconds, not years or months');
  const seconds = duration.days * 86400 + duration.seconds;
  if (!Number.isFinite(seconds) || seconds > Number.MAX_SAFE_INTEGER)
    throw new Error('Duration is too large');
  return seconds;
}

/** Calendar arithmetic, clamping month ends instead of silently rolling into the next month. */
export function durationEnd(value: unknown, start: number): number {
  const d = parseIsoDuration(value);
  const date = new Date(start);
  const day = date.getUTCDate();
  date.setUTCDate(1);
  date.setUTCFullYear(date.getUTCFullYear() + d.years, date.getUTCMonth() + d.months);
  const lastDay = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + 1, 0)).getUTCDate();
  date.setUTCDate(Math.min(day, lastDay));
  const end = date.getTime() + (d.days * 86400 + d.seconds) * 1000;
  if (!Number.isFinite(end) || Math.abs(end) > 8.64e15)
    throw new Error('Duration exceeds the supported calendar');
  return end;
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
