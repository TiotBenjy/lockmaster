import { EventEmitter } from 'node:events';
import { describe, expect, it } from 'vitest';
import { ConnectionLimiter } from '#http/connection-limit.js';
import { createLogger } from '#log';
import { LogCapture } from '#test/helpers/deps.js';

// Regroupement des connexions par client : IPv4 mappée en IPv6 confondue avec l'IPv4, IPv6 par /64 (un
// poste dispose d'un /64 entier), proxys déclarés exemptés, compteur oublié à la dernière fermeture.

class FakeSocket extends EventEmitter {
  destroyed = false;
  readonly remoteAddress: string | undefined;

  constructor(remoteAddress: string | undefined) {
    super();
    this.remoteAddress = remoteAddress;
  }

  destroy(): this {
    this.destroyed = true;
    this.emit('close');
    return this;
  }
}

function limiter(maxPerClient: number, trustedProxies: string[] = []) {
  const logs = new LogCapture();
  const logger = createLogger({ level: 'info', format: 'json' }, logs);
  const connections = new ConnectionLimiter({ maxPerClient, trustedProxies, logger });
  const admit = (address: string | undefined): FakeSocket => {
    const socket = new FakeSocket(address);
    connections.admit(socket);
    return socket;
  };
  return { admit, logs };
}

describe('ConnectionLimiter', () => {
  it.each([
    ['la même IPv4', '192.0.2.1', '192.0.2.1'],
    ['une IPv4 et sa forme mappée en IPv6', '192.0.2.1', '::ffff:192.0.2.1'],
    ['deux IPv6 du même /64', '2001:db8:0:1::1', '2001:db8:0:1:ffff:0:0:2'],
    ['deux IPv6 du même /64, forme abrégée au milieu', '2001:db8::5:6:7:8', '2001:db8:0:0:1::'],
    ['deux IPv6 de lien local avec une zone', 'fe80::1%eth0', 'fe80::2%eth0'],
  ])('confond %s', (_label, first, second) => {
    const { admit } = limiter(1);
    expect(admit(first).destroyed).toBe(false);
    expect(admit(second).destroyed).toBe(true);
  });

  it.each([
    ['deux IPv4', '192.0.2.1', '192.0.2.2'],
    ['deux IPv4 mappées', '::ffff:192.0.2.1', '::ffff:192.0.2.2'],
    ['deux IPv6 de /64 différents', '2001:db8:0:1::1', '2001:db8:0:2::1'],
    ['une IPv4 et une IPv6', '192.0.2.1', '::1'],
  ])('distingue %s', (_label, first, second) => {
    const { admit } = limiter(1);
    expect(admit(first).destroyed).toBe(false);
    expect(admit(second).destroyed).toBe(false);
  });

  it.each([
    ['adresse', '192.0.2.1', '192.0.2.1'],
    ['bloc, client vu en forme mappée', '192.0.2.0/24', '::ffff:192.0.2.9'],
    ['bloc écrit en forme mappée', '::ffff:192.0.2.0/120', '192.0.2.9'],
    ['bloc IPv6', 'fd00::/8', 'fd00::1'],
  ])('exempte un proxy déclaré : %s', (_label, proxy, address) => {
    const { admit } = limiter(1, [proxy]);
    admit(address);
    expect(admit(address).destroyed).toBe(false);
  });

  it('limite toujours une adresse hors des proxys déclarés', () => {
    const { admit } = limiter(1, ['192.0.2.1']);
    admit('192.0.2.2');
    expect(admit('192.0.2.2').destroyed).toBe(true);
  });

  it('coupe une connexion sans adresse distante (déjà fermée par le client)', () => {
    expect(limiter(1).admit(undefined).destroyed).toBe(true);
  });

  it('une connexion refusée ne libère pas de place', () => {
    const { admit } = limiter(1);
    admit('192.0.2.1');
    admit('192.0.2.1');
    expect(admit('192.0.2.1').destroyed).toBe(true);
  });

  it('journalise un refus par épisode, et oublie le client à sa dernière fermeture', () => {
    const { admit, logs } = limiter(1);
    const refusals = () => logs.lines.filter((line) => line['event'] === 'http.connection_refused').length;
    const held = admit('192.0.2.1');
    admit('192.0.2.1');
    admit('192.0.2.1');
    expect(refusals()).toBe(1);
    held.destroy();
    admit('192.0.2.1');
    admit('192.0.2.1');
    expect(refusals()).toBe(2);
  });
});
