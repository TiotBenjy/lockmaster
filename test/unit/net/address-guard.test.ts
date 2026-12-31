import { describe, expect, it } from 'vitest';
import { hostAddressOf, isPublicAddress } from '#net/address-guard.js';

// Garde SSRF (docs/02 A11, SEC-13) : seules les adresses publiques routables sont joignables.

describe('isPublicAddress', () => {
  it.each([
    '0.0.0.0',
    '0.1.2.3',
    '10.0.0.1',
    '100.64.0.1',
    '100.127.255.254',
    '127.0.0.1',
    '127.255.255.255',
    '169.254.169.254',
    '172.16.0.1',
    '172.31.255.255',
    '192.0.0.8',
    '192.0.2.1',
    '192.88.99.1',
    '192.168.1.1',
    '198.18.0.1',
    '198.51.100.7',
    '203.0.113.9',
    '224.0.0.1',
    '240.0.0.1',
    '255.255.255.255',
  ])('refuse IPv4 %s', (address) => {
    expect(isPublicAddress(address)).toBe(false);
  });

  it.each([
    '::',
    '::1',
    '::ffff:127.0.0.1',
    '::ffff:8.8.8.8',
    '::ffff:7f00:1',
    '::127.0.0.1',
    '64:ff9b::7f00:1',
    '64:ff9b:1::1',
    '100::1',
    '2001::1',
    '2001:db8::1',
    '2002:7f00:1::1',
    'fc00::1',
    'fd12:3456::1',
    'fe80::1',
    'fec0::1',
    'ff02::1',
    '::ffff:0:7f00:1',
    '5f00::1',
    '3fff::1',
    '4000::1',
    'e000::1',
  ])('refuse IPv6 %s', (address) => {
    expect(isPublicAddress(address)).toBe(false);
  });

  it.each(['8.8.8.8', '1.1.1.1', '104.16.0.1', '172.32.0.1', '100.128.0.1', '2606:4700::1111', '2a00:1450::1'])(
    'accepte %s',
    (address) => {
      expect(isPublicAddress(address)).toBe(true);
    },
  );

  it.each(['', 'localhost', '127.1', '1.2.3', '::g', '999.0.0.1', 'fe80::1%eth0'])('refuse le non-IP %j', (value) => {
    expect(isPublicAddress(value)).toBe(false);
  });
});

describe('hostAddressOf', () => {
  it('lit une adresse IP littérale d une URL, notations décimale et octale comprises', () => {
    expect(hostAddressOf(new URL('https://2130706433/'))).toBe('127.0.0.1');
    expect(hostAddressOf(new URL('https://0177.0.0.1/'))).toBe('127.0.0.1');
    expect(hostAddressOf(new URL('https://0x7f.1/'))).toBe('127.0.0.1');
    expect(hostAddressOf(new URL('https://[::ffff:127.0.0.1]/'))).toBe('::ffff:7f00:1');
  });

  it('rend undefined pour un nom d hôte', () => {
    expect(hostAddressOf(new URL('https://www.cisa.gov/'))).toBeUndefined();
  });
});
