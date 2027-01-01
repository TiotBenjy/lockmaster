import { describe, expect, it } from 'vitest';
import { clientOf, recordedAddress } from '#net/client-address.js';

describe('clientOf', () => {
  it.each([
    ['192.0.2.1', '192.0.2.1'],
    ['2001:db8:1:2:3:4:5:6', '2001:db8:1:2::/64'],
    ['2001:db8::1', '2001:db8:0:0::/64'],
    ['::1', '0:0:0:0::/64'],
  ])('%s -> %s', (address, client) => {
    expect(clientOf(address)).toBe(client);
  });
});

describe('recordedAddress', () => {
  it.each([
    ['192.0.2.1', '192.0.2.1'],
    ['::ffff:192.0.2.1', '192.0.2.1'],
    ['fe80::1%eth0', 'fe80::1'],
    ['', null],
    ['inconnu', null],
    ['192.0.2.1\u2028', null],
    ['lkm_x', null],
    [null, null],
  ])('%j -> %j', (address, recorded) => {
    expect(recordedAddress(address)).toBe(recorded);
  });
});
