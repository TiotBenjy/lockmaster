import type { FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import { buildServer } from '#http/server.js';
import { testConfig, testDeps } from '#test/helpers/deps.js';
import { connectRaw, listenOnLoopback, type RawClient } from '#test/helpers/raw-http.js';

// Connexions TCP simultanées par client (docs/02 §3.6) : 128 par adresse, sauf pour les proxys inverses
// déclarés, dont les connexions portent le trafic de tous les clients.

const MAX_PER_CLIENT = 128;
const PROBE = 'GET /healthz HTTP/1.1\r\nHost: lockmaster\r\n\r\n';

let app: FastifyInstance | undefined;
const clients: RawClient[] = [];
afterEach(async () => {
  for (const client of clients.splice(0)) client.socket.destroy();
  await app?.close();
  app = undefined;
});

async function start(trustedProxies: string[] = []): Promise<number> {
  app = await buildServer(testDeps(testConfig({ http: { trusted_proxies: trustedProxies } })));
  return listenOnLoopback(app);
}

async function open(port: number, count: number, localAddress?: string): Promise<RawClient[]> {
  const opened = await Promise.all(Array.from({ length: count }, () => connectRaw(port, localAddress)));
  clients.push(...opened);
  return opened;
}

async function expectServed(port: number, localAddress?: string): Promise<void> {
  const [client] = await open(port, 1, localAddress);
  client?.send(PROBE);
  expect(await client?.receive('ok')).toMatch(/^HTTP\/1\.1 200 /);
}

/** Vrai si une nouvelle connexion obtient une réponse, faux si le serveur la coupe. */
async function isServed(port: number): Promise<boolean> {
  const [client] = await open(port, 1);
  client?.send(PROBE);
  try {
    await client?.receive('HTTP/1.1 200 ');
    return true;
  } catch {
    return false;
  }
}

describe('limite de connexions par client', () => {
  it('coupe la 129e connexion d une adresse, pas celles d une autre', async () => {
    const port = await start();
    await open(port, MAX_PER_CLIENT);
    const [refused] = await open(port, 1);
    expect(await refused?.closed()).toBe('');
    await expectServed(port, '127.0.0.2');
  });

  it('rend la place d une connexion fermée', async () => {
    const port = await start();
    const opened = await open(port, MAX_PER_CLIENT);
    // Le refus de la 129e prouve que le serveur a bien compté les 128 premières.
    const [refused] = await open(port, 1);
    await refused?.closed();
    opened[0]?.socket.destroy();
    while (!(await isServed(port))) await new Promise((resolve) => setImmediate(resolve));
  });

  it('ne compte pas les connexions d un proxy inverse déclaré', async () => {
    const port = await start(['127.0.0.0/8']);
    await open(port, MAX_PER_CLIENT + 10);
    await expectServed(port);
  });
});
