import { describe, expect, it, vi } from 'vitest';
import {
  RedemptionSlaCalendarValidator,
  railHolidays,
} from '../../src/compliance/redemptionCalendarValidator.js';

const schedule = () => ({
  rail: 'FEDWIRE',
  timezone: 'America/New_York',
  cutoff: '17:00',
  business_day_offset: 0,
  holidays: ['2026-01-01', '2027-01-01'],
});
const validator = new RedemptionSlaCalendarValidator(() => Date.parse('2026-06-01T12:00:00Z'));

describe('RedemptionSlaCalendarValidator', () => {
  it.each([
    ['2026-06-01T16:00:00Z', '2026-06-01T21:00:00.000Z'],
    ['2026-06-01T21:00:00Z', '2026-06-02T21:00:00.000Z'],
    ['2026-06-05T22:00:00Z', '2026-06-08T21:00:00.000Z'],
    ['2026-06-06T12:00:00Z', '2026-06-08T21:00:00.000Z'],
    ['2026-03-06T23:00:00Z', '2026-03-09T21:00:00.000Z'],
    ['2026-10-30T23:00:00Z', '2026-11-02T22:00:00.000Z'],
    ['2026-05-22T22:00:00Z', '2026-05-26T21:00:00.000Z'],
    ['2026-12-31T23:00:00Z', '2027-01-04T22:00:00.000Z'],
    ['2026-07-03T12:00:00Z', '2026-07-03T21:00:00.000Z'],
  ])('settles %s at %s across cutoff/weekends/holidays/DST', (at, expected) => {
    expect(validator.settlementEta(schedule(), at)).toBe(expected);
  });
  it('adds T+N business days after rolling the intake date', () => {
    expect(
      validator.settlementEta({ ...schedule(), business_day_offset: 1 }, '2026-05-22T12:00:00Z'),
    ).toBe('2026-05-26T21:00:00.000Z');
    expect(
      validator.settlementEta({ ...schedule(), business_day_offset: 1 }, '2026-05-22T23:00:00Z'),
    ).toBe('2026-05-27T21:00:00.000Z');
  });
  it('honours explicit regional closures beyond standard rail holidays', () => {
    expect(
      validator.settlementEta(
        { ...schedule(), holidays: ['2026-06-01', '2027-01-01'] },
        '2026-06-01T12:00:00Z',
      ),
    ).toBe('2026-06-02T21:00:00.000Z');
  });
  it('closes TARGET on Good Friday/Easter Monday and May Day', () => {
    const target = { ...schedule(), rail: 'TARGET2', timezone: 'Europe/Berlin', cutoff: '16:00' };
    expect(validator.settlementEta(target, '2026-04-02T16:00:00Z')).toBe(
      '2026-04-07T14:00:00.000Z',
    );
    expect(validator.settlementEta(target, '2026-04-30T16:00:00Z')).toBe(
      '2026-05-04T14:00:00.000Z',
    );
  });
  it.each(['PIX', 'FPS'])('permits weekend settlement for the continuous %s rail', (rail) => {
    expect(
      validator.settlementEta(
        { ...schedule(), rail, timezone: 'Etc/UTC', holidays: [] },
        '2026-06-06T12:00:00Z',
      ),
    ).toBe('2026-06-06T17:00:00.000Z');
    expect(validator.validate({ ...schedule(), rail, holidays: [] }).findings).toEqual([]);
  });
  it('resolves nonexistent spring cutoffs at the first valid minute and ambiguous fall cutoffs at the earlier instant', () => {
    const daily = { ...schedule(), rail: 'PIX', cutoff: '02:30', holidays: [] };
    expect(validator.settlementEta(daily, '2026-03-08T05:00:00Z')).toBe('2026-03-08T07:00:00.000Z');
    daily.cutoff = '01:30';
    expect(validator.settlementEta(daily, '2026-11-01T04:00:00Z')).toBe('2026-11-01T05:30:00.000Z');
    expect(validator.settlementEta(daily, '2026-11-01T06:00:00Z')).toBe('2026-11-02T06:30:00.000Z');
  });
  it('flags missing current/upcoming holiday coverage and retains standard closures', () => {
    const input = { ...schedule(), holidays: [] };
    expect(validator.validate(input).findings).toHaveLength(2);
    expect(validator.validate({ ...input, holidays: ['2026-01-01'] }).findings).toHaveLength(1);
    expect(validator.settlementEta(input, '2026-06-19T12:00:00Z')).toBe('2026-06-22T21:00:00.000Z');
  });
  it.each([
    ['rail', 'ACH'],
    ['timezone', 'EST'],
    ['timezone', 'CST'],
    ['timezone', 'America/Imaginary'],
    ['timezone', 'Europe/Frankfurt'],
    ['cutoff', '24:00'],
    ['cutoff', '12:60'],
    ['cutoff', '1:00'],
    ['business_day_offset', -1],
    ['business_day_offset', 1.5],
    ['business_day_offset', '1'],
    ['business_day_offset', 366],
    ['holidays', null],
    ['holidays', ['2026-02-30']],
    ['holidays', ['2026-01-01', '2026-01-01']],
    ['holidays', ['2027-01-01', '2026-01-01']],
  ])('rejects malformed %s = %s', (key, value) => {
    const input = { ...schedule(), [key as string]: value };
    expect(validator.validate(input).ok).toBe(false);
    expect(() => validator.settlementEta(input)).toThrow();
  });
  it('rejects malformed schedules and timestamps and validates its supported year range', () => {
    expect(validator.validate(null).ok).toBe(false);
    for (const at of [
      'not-a-date',
      '2026-06-01T12:00:00',
      '1899-06-01T12:00:00Z',
      '9998-06-01T12:00:00Z',
    ])
      expect(validator.validate(schedule(), at).ok).toBe(false);
    for (const year of [NaN, 1899, 9999, 2026.5])
      expect(() => railHolidays('FEDWIRE', year)).toThrow();
    expect(() => railHolidays('UNKNOWN' as any, 2026)).toThrow();
  });
  it('generates standard bank calendars and uses Sunday (not Saturday) observance', () => {
    expect(railHolidays('FEDWIRE', 2027)).toContain('2027-07-05');
    expect(railHolidays('FEDWIRE', 2026)).not.toContain('2026-07-03');
    expect(railHolidays('FEDWIRE', 2021)).not.toContain('2021-06-19');
    expect(railHolidays('TARGET2', 2026)).toEqual([
      '2026-01-01',
      '2026-04-03',
      '2026-04-06',
      '2026-05-01',
      '2026-12-25',
      '2026-12-26',
    ]);
    expect(railHolidays('PIX', 2026)).toEqual([]);
  });
  it('bounds the search when disclosed closures leave no settlement days', () => {
    const first = Date.parse('2026-06-01T00:00:00Z');
    const holidays = Array.from({ length: 20002 }, (_, i) =>
      new Date(first + i * 86400000).toISOString().slice(0, 10),
    );
    expect(() =>
      validator.settlementEta({ ...schedule(), holidays }, '2026-06-01T12:00:00Z'),
    ).toThrow('search window');
  });
  it('uses an injected/default clock consistently', () => {
    expect(validator.settlementEta(schedule())).toBe('2026-06-01T21:00:00.000Z');
    const clock = vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-06-01T12:00:00Z'));
    try {
      expect(new RedemptionSlaCalendarValidator().validate(schedule()).ok).toBe(true);
    } finally {
      clock.mockRestore();
    }
  });
});
