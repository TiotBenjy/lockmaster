import { expect, it } from 'vitest';
import { KeyedSlots } from '#http/keyed-slots.js';

it('plafonne chaque clé séparément et rend les places', () => {
  const slots = new KeyedSlots(2);
  expect([slots.acquire('a'), slots.acquire('a'), slots.acquire('a')]).toEqual([true, true, false]);
  expect(slots.acquire('b')).toBe(true);
  slots.release('a');
  expect([slots.acquire('a'), slots.acquire('a')]).toEqual([true, false]);
});
