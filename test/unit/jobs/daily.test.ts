import { afterEach, describe, expect, it, vi } from 'vitest';
import { DailySchedule, lastDailyOccurrence, msUntilDaily, parseDailyTime } from '#jobs/daily.js';
import { FakeClock } from '#test/fakes/clock.js';

// Planification quotidienne à heure locale fixe (job feeds.refresh, docs/04 §6). Les dates sont construites
// en heure locale : le résultat ne dépend pas du fuseau de la machine de test (hors jour de changement d'heure).

const local = (hour: number, minute: number, second = 0) => new Date(2026, 11, 30, hour, minute, second);

describe('parseDailyTime', () => {
  it('lit HH:MM', () => {
    expect(parseDailyTime('03:00')).toEqual({ hour: 3, minute: 0 });
    expect(parseDailyTime('23:59')).toEqual({ hour: 23, minute: 59 });
  });

  it.each(['3:00', '24:00', '12:60', '03:00:00', '', 'midi'])('refuse %j', (text) => {
    expect(() => parseDailyTime(text)).toThrow();
  });
});

describe('msUntilDaily', () => {
  it('rend le délai jusqu à l heure du jour même si elle est à venir', () => {
    expect(msUntilDaily(local(2, 0), { hour: 3, minute: 0 })).toBe(3_600_000);
  });

  it('rend le délai jusqu au lendemain si l heure est passée ou atteinte', () => {
    expect(msUntilDaily(local(3, 0), { hour: 3, minute: 0 })).toBe(86_400_000);
    expect(msUntilDaily(local(4, 30), { hour: 3, minute: 0 })).toBe(81_000_000);
  });

  it('compte les secondes entamées', () => {
    expect(msUntilDaily(local(2, 59, 30), { hour: 3, minute: 0 })).toBe(30_000);
  });
});

describe('lastDailyOccurrence', () => {
  it('rend l heure du jour même si elle est passée ou atteinte', () => {
    expect(lastDailyOccurrence(local(14, 0), { hour: 3, minute: 0 })).toBe(local(3, 0).getTime());
    expect(lastDailyOccurrence(local(3, 0), { hour: 3, minute: 0 })).toBe(local(3, 0).getTime());
  });

  it('rend celle de la veille si l heure n est pas encore atteinte', () => {
    const yesterday = new Date(2026, 11, 29, 3, 0).getTime();
    expect(lastDailyOccurrence(local(2, 59, 59), { hour: 3, minute: 0 })).toBe(yesterday);
  });
});

describe('DailySchedule', () => {
  afterEach(() => vi.useRealTimers());

  it('appelle la tâche à l heure dite, puis chaque jour, et s arrête', () => {
    vi.useFakeTimers();
    const clock = new FakeClock(local(2, 0));
    const runs: number[] = [];
    const schedule = new DailySchedule({ clock, at: { hour: 3, minute: 0 }, run: () => runs.push(runs.length) });
    schedule.start();
    vi.advanceTimersByTime(3_599_999);
    expect(runs).toHaveLength(0);
    clock.advance(3_600_000);
    vi.advanceTimersByTime(1);
    expect(runs).toHaveLength(1);
    clock.advance(86_400_000);
    vi.advanceTimersByTime(86_400_000);
    expect(runs).toHaveLength(2);
    schedule.stop();
    clock.advance(86_400_000);
    vi.advanceTimersByTime(86_400_000);
    expect(runs).toHaveLength(2);
  });

  it('une tâche qui lève ne casse pas la planification', () => {
    vi.useFakeTimers();
    const clock = new FakeClock(local(2, 0));
    let calls = 0;
    const schedule = new DailySchedule({
      clock,
      at: { hour: 3, minute: 0 },
      run: () => {
        calls++;
        throw new Error('panne');
      },
    });
    schedule.start();
    clock.advance(3_600_000);
    vi.advanceTimersByTime(3_600_000);
    clock.advance(86_400_000);
    vi.advanceTimersByTime(86_400_000);
    expect(calls).toBe(2);
    schedule.stop();
  });
});
