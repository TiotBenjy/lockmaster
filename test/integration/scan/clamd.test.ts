import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type Server, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, describe, expect, it } from 'vitest';
import { createClamdScanner } from '#scan/clamd.js';
import type { ClamdOptions } from '#scan/types.js';

// Client clamd face à un faux clamd scripté : découpage `zINSTREAM`, et fail closed pour chaque issue
// anormale (refus anticipé, verdict avant la fin, silence, coupure, annulation). Le comportement face à
// un vrai clamd est éprouvé en e2e (test/e2e/scan/clamd.test.ts).

type Reaction =
  | { readonly at: 'end'; readonly reply: string; readonly split?: true }
  | { readonly at: 'end'; readonly close: true }
  | { readonly at: 'bytes'; readonly after: number; readonly reply: string }
  | { readonly at: 'bytes'; readonly after: number; readonly close: true }
  | { readonly at: 'command'; readonly reply: string }
  | { readonly at: 'never' };

interface Received {
  command: string;
  frames: number[];
  payload: Buffer;
  ended: boolean;
}

const dir = mkdtempSync(join(tmpdir(), 'lockmaster-clamd-'));
const servers: Server[] = [];
afterAll(() => rmSync(dir, { recursive: true, force: true }));
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => new Promise((resolve) => server.close(resolve))));
});

let socketCount = 0;

/** Faux clamd : lit la commande et les morceaux, réagit selon `reaction`, rend ce qu'il a reçu. */
async function fakeClamd(reaction: Reaction, transport: 'unix' | 'tcp' = 'unix') {
  const received: Received = { command: '', frames: [], payload: Buffer.alloc(0), ended: false };
  const server = createServer((socket) => serve(socket, reaction, received));
  servers.push(server);
  socketCount += 1;
  const path = join(dir, `clamd-${socketCount}.sock`);
  if (transport === 'unix') await new Promise<void>((resolve) => server.listen(path, resolve));
  else await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const tcpAddress = server.address();
  const port = typeof tcpAddress === 'object' && tcpAddress !== null ? tcpAddress.port : 0;
  const address = transport === 'unix' ? `unix://${path}` : `tcp://127.0.0.1:${port}`;
  return { address, received };
}

function serve(socket: Socket, reaction: Reaction, received: Received): void {
  let buffer = Buffer.alloc(0);
  let replied = false;
  const reply = (text: string, split = false) => {
    if (replied) return;
    replied = true;
    const bytes = Buffer.from(`${text}\0`, 'latin1');
    if (!split) {
      socket.end(bytes);
      return;
    }
    // Réponse découpée en segments TCP distincts : le client doit les assembler.
    socket.write(bytes.subarray(0, 3));
    setTimeout(() => socket.write(bytes.subarray(3, 7)), 20);
    setTimeout(() => socket.end(bytes.subarray(7)), 40);
  };
  socket.on('error', () => undefined);
  socket.on('data', (chunk: Buffer) => {
    buffer = Buffer.concat([buffer, chunk]);
    if (received.command === '') {
      const end = buffer.indexOf(0);
      if (end < 0) return;
      received.command = buffer.subarray(0, end).toString('latin1');
      buffer = buffer.subarray(end + 1);
      if (reaction.at === 'command') return reply(reaction.reply);
    }
    while (buffer.length >= 4 && !received.ended) {
      const length = buffer.readUInt32BE(0);
      if (length === 0) {
        received.ended = true;
        break;
      }
      if (buffer.length < 4 + length) break;
      received.frames.push(length);
      received.payload = Buffer.concat([received.payload, buffer.subarray(4, 4 + length)]);
      buffer = buffer.subarray(4 + length);
    }
    if (reaction.at === 'bytes' && received.payload.length >= reaction.after) {
      if ('close' in reaction) socket.destroy();
      else reply(reaction.reply);
    }
    if (reaction.at === 'end' && received.ended) {
      if ('close' in reaction) socket.destroy();
      else reply(reaction.reply, reaction.split === true);
    }
  });
}

function scanner(address: string, patch: Partial<ClamdOptions> = {}) {
  return createClamdScanner({ address, timeoutMs: 5000, maxStreamBytes: 64 * 1024 * 1024, ...patch });
}

async function* chunks(data: Uint8Array, size: number): AsyncIterable<Uint8Array> {
  for (let offset = 0; offset < data.length; offset += size) yield data.subarray(offset, offset + size);
}

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? (error as Error).message;
  }
}

describe('client clamd : zINSTREAM', () => {
  it('envoie la commande, des morceaux d au plus 64 Kio puis la fin, et rend « propre » sur « stream: OK »', async () => {
    const { address, received } = await fakeClamd({ at: 'end', reply: 'stream: OK' });
    const data = randomBytes(300_000);
    expect(await scanner(address).scan(chunks(data, 100_000))).toEqual({ status: 'clean' });
    expect(received.command).toBe('zINSTREAM');
    expect(received.payload.equals(data)).toBe(true);
    expect(Math.max(...received.frames)).toBeLessThanOrEqual(65_536);
    expect(received.ended).toBe(true);
  });

  it('rend la signature trouvée, en TCP comme en socket Unix', async () => {
    const { address } = await fakeClamd({ at: 'end', reply: 'stream: Win.Test.EICAR_HDB-1 FOUND' }, 'tcp');
    expect(await scanner(address).scan(chunks(randomBytes(10), 10))).toEqual({
      status: 'found',
      signature: 'Win.Test.EICAR_HDB-1',
    });
  });

  it('s arrête au refus anticipé de clamd (taille) : CLAMAV_STREAM_TOO_LARGE', async () => {
    const reaction = { at: 'bytes', after: 100_000, reply: 'INSTREAM size limit exceeded. ERROR' } as const;
    const { address } = await fakeClamd(reaction);
    expect(await codeOf(() => scanner(address).scan(chunks(randomBytes(5_000_000), 65_536)))).toBe(
      'CLAMAV_STREAM_TOO_LARGE',
    );
  });

  it('refuse un verdict « propre » rendu avant la fin du flux (CLAMAV_BAD_RESPONSE)', async () => {
    const { address } = await fakeClamd({ at: 'bytes', after: 100_000, reply: 'stream: OK' });
    expect(await codeOf(() => scanner(address).scan(chunks(randomBytes(5_000_000), 65_536)))).toBe(
      'CLAMAV_BAD_RESPONSE',
    );
  });

  it('échoue si clamd ne répond pas dans le délai (CLAMAV_TIMEOUT)', async () => {
    const { address } = await fakeClamd({ at: 'never' });
    const started = Date.now();
    expect(await codeOf(() => scanner(address, { timeoutMs: 300 }).scan(chunks(randomBytes(10), 10)))).toBe(
      'CLAMAV_TIMEOUT',
    );
    expect(Date.now() - started).toBeLessThan(3000);
  });

  it('échoue si clamd ferme la connexion sans répondre (CLAMAV_UNAVAILABLE)', async () => {
    const { address } = await fakeClamd({ at: 'end', close: true });
    expect(await codeOf(() => scanner(address).scan(chunks(randomBytes(10), 10)))).toBe('CLAMAV_UNAVAILABLE');
  });

  it('échoue si clamd est injoignable (CLAMAV_UNAVAILABLE)', async () => {
    expect(await codeOf(() => scanner(`unix://${join(dir, 'absent.sock')}`).scan(chunks(randomBytes(10), 10)))).toBe(
      'CLAMAV_UNAVAILABLE',
    );
  });

  it('échoue à l annulation pendant l envoi (CLAMAV_ABORTED)', async () => {
    const { address } = await fakeClamd({ at: 'never' });
    const controller = new AbortController();
    async function* slowSource(): AsyncIterable<Uint8Array> {
      yield randomBytes(1000);
      controller.abort();
      await new Promise((resolve) => setTimeout(resolve, 20));
      yield randomBytes(1000);
    }
    expect(await codeOf(() => scanner(address).scan(slowSource(), controller.signal))).toBe('CLAMAV_ABORTED');
  });

  it('assemble une réponse reçue en plusieurs segments', async () => {
    const { address } = await fakeClamd({ at: 'end', reply: 'stream: OK', split: true });
    expect(await scanner(address).scan(chunks(randomBytes(10), 10))).toEqual({ status: 'clean' });
  });

  it('échoue si clamd coupe la connexion au milieu d un long flux (jamais de verdict)', async () => {
    const { address } = await fakeClamd({ at: 'bytes', after: 200_000, close: true });
    expect(await codeOf(() => scanner(address).scan(chunks(randomBytes(8_000_000), 65_536)))).toBe(
      'CLAMAV_UNAVAILABLE',
    );
  });

  it('rend un « trouvé » anticipé et ferme la source sans la lire jusqu au bout', async () => {
    const { address } = await fakeClamd({ at: 'bytes', after: 100_000, reply: 'stream: Test.Early FOUND' });
    let closed = false;
    let produced = 0;
    async function* source(): AsyncIterable<Uint8Array> {
      try {
        for (produced = 0; produced < 2000; produced += 1) yield randomBytes(65_536);
      } finally {
        closed = true;
      }
    }
    const roomy = scanner(address, { maxStreamBytes: 1024 * 1024 * 1024 });
    expect(await roomy.scan(source())).toEqual({ status: 'found', signature: 'Test.Early' });
    expect(closed).toBe(true);
    expect(produced).toBeLessThan(2000);
  });

  it.each(['échéance', 'annulation'] as const)('termine l analyse quand la source se bloque, à l %s', async (stop) => {
    const { address } = await fakeClamd({ at: 'never' });
    const controller = new AbortController();
    async function* stuckSource(): AsyncIterable<Uint8Array> {
      yield randomBytes(1000);
      await new Promise(() => undefined);
    }
    const timeoutMs = stop === 'échéance' ? 300 : 60_000;
    if (stop === 'annulation') setTimeout(() => controller.abort(), 300);
    const started = Date.now();
    const code = await codeOf(() => scanner(address, { timeoutMs }).scan(stuckSource(), controller.signal));
    expect(code).toBe(stop === 'échéance' ? 'CLAMAV_TIMEOUT' : 'CLAMAV_ABORTED');
    expect(Date.now() - started).toBeLessThan(3000);
  });

  it('refuse une réponse illisible (CLAMAV_BAD_RESPONSE)', async () => {
    const { address } = await fakeClamd({ at: 'end', reply: 'stream: peut-être' });
    expect(await codeOf(() => scanner(address).scan(chunks(randomBytes(10), 10)))).toBe('CLAMAV_BAD_RESPONSE');
  });
});

describe('client clamd : santé et version', () => {
  it('accepte PONG et lit la version', async () => {
    const pong = await fakeClamd({ at: 'command', reply: 'PONG' });
    await scanner(pong.address).health();
    expect(pong.received.command).toBe('zPING');
    const version = await fakeClamd({ at: 'command', reply: 'ClamAV 1.4.6/28157/Sun Oct 18 06:24:14 2026' });
    expect(await scanner(version.address).signatureVersion()).toMatchObject({
      engine: '1.4.6',
      databaseVersion: 28_157,
    });
    expect(version.received.command).toBe('zVERSION');
  });

  it('refuse une autre réponse que PONG à la sonde de santé', async () => {
    const { address } = await fakeClamd({ at: 'command', reply: 'PANG' });
    expect(await codeOf(() => scanner(address).health())).toBe('CLAMAV_BAD_RESPONSE');
  });
});
