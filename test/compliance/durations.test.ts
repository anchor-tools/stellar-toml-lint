import { describe, expect, it } from 'vitest';
import {
  durationEnd,
  errorMessage,
  fixedDurationSeconds,
  isoDate,
  parseIsoDuration,
  record,
  text,
  timestamp,
} from '../../src/compliance/common.js';

describe('compliance input parsers', () => {
  it.each(['P5Y', 'P7Y', 'P1Y2M3DT4H5M6.5S', 'P2W', 'P0.5W', 'P1,5D', 'PT0.5H', 'PT30M', 'P1DT0S'])(
    'parses positive ISO durations %s',
    (value) => {
      expect(parseIsoDuration(value)).toBeDefined();
    },
  );
  it.each([
    '',
    'P',
    'PT',
    'P1DT',
    'P1W1D',
    'P-1Y',
    '-P1Y',
    'P1.5Y1M',
    'P1.5Y',
    'P0.5M',
    'P0D',
    'PT0S',
    'P1M1Y',
    'P1d',
    'PT1.2H1M',
    'P1Dextra',
    `P${'9'.repeat(400)}D`,
    `P${'9'.repeat(400)}W`,
    null,
    5,
  ])('rejects invalid/ambiguous duration %s', (value) => {
    expect(() => parseIsoDuration(value)).toThrow();
  });
  it('uses fixed duration arithmetic for refresh SLAs only', () => {
    expect(fixedDurationSeconds('P1D')).toBe(86400);
    expect(fixedDurationSeconds('PT1H30M')).toBe(5400);
    expect(fixedDurationSeconds('P1W')).toBe(604800);
    expect(() => fixedDurationSeconds('P1Y')).toThrow();
    expect(() => fixedDurationSeconds('P1M')).toThrow();
    expect(() => fixedDurationSeconds('P999999999999999D')).toThrow();
  });
  it('compares retention using calendar arithmetic, with leap-day and month-end clamps', () => {
    expect(new Date(durationEnd('P1Y', Date.parse('2024-02-29T12:00:00Z'))).toISOString()).toBe(
      '2025-02-28T12:00:00.000Z',
    );
    expect(new Date(durationEnd('P1M', Date.parse('2026-01-31T12:00:00Z'))).toISOString()).toBe(
      '2026-02-28T12:00:00.000Z',
    );
    expect(new Date(durationEnd('P1DT1H', Date.parse('2026-01-01T00:00:00Z'))).toISOString()).toBe(
      '2026-01-02T01:00:00.000Z',
    );
    expect(() => durationEnd('P999999999Y', 0)).toThrow();
    expect(() => durationEnd('P999999999999D', 0)).toThrow();
  });
  it('validates complete timestamps and calendar dates without rollover', () => {
    expect(timestamp('2024-02-29T14:00:00+02:00')).toBe(Date.parse('2024-02-29T12:00:00Z'));
    expect(isoDate('2024-02-29')).toBe('2024-02-29');
    for (const value of ['2026-02-29', '2026-04-31', '2026-13-01', '2026-1-1'])
      expect(() => isoDate(value)).toThrow();
    for (const value of [
      '2026-01-01T24:00:00Z',
      '2026-01-01T12:00:00',
      '2026-02-30T12:00:00Z',
      '2026-01-01T12:00:00+15:00',
      '2026-01-01T12:00:00+14:59',
    ])
      expect(() => timestamp(value)).toThrow();
    expect(() => record([])).toThrow();
    expect(() => text(' ')).toThrow();
    expect(errorMessage('failure')).toBe('failure');
    expect(errorMessage(new Error('failure'))).toBe('failure');
  });
});
