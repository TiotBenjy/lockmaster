import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type Server, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import { encodeFrame, MAX_FRAME_BYTES } from '#domain/signer-protocol.js';
import { createSignerClient, signerRequest } from '#signer-client/client.js';

// Le client ne doit jamais rester bloqué : signataire qui ferme sans répondre, qui répond goutte à
// goutte, ou message trop gros. Chaque cas se termine par un rejet typé, jamais par une exception
// non gérée qui arrêterait l'application.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

async function fakeSigner(onConnection: (socket: Socket) => void): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), 'lockmaster-client-'));
  const path = join(dir, 'sign.sock');
  // Le client ferme sa socket dès qu'il rejette : une écriture du faux signataire peut alors
  // échouer (EPIPE). Sans écouteur, cette erreur deviendrait une exception non gérée du test.
  const server: Server = createServer((socket) => {
    socket.on('error', () => socket.destroy());
    onConnection(socket);
  });
  await new Promise<void>((resolve) => server.listen(path, resolve));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  cleanups.push(() => new Promise<void>((resolve) => server.close(() => resolve())));
  return path;
}

async function codeOf(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
    return 'aucune erreur';
  } catch (error) {
    return error instanceof LockmasterError ? error.code : String(error);
  }
}

describe('client du signataire', () => {
  it('signataire qui ferme sans répondre : SIGNER_UNAVAILABLE', async () => {
    const path = await fakeSigner((socket) => socket.on('data', () => socket.destroy()));
    expect(await codeOf(createSignerClient({ socketPath: path, timeoutMs: 5000 }).ping())).toBe('SIGNER_UNAVAILABLE');
  });

  it('réponse partielle puis fermeture : SIGNER_UNAVAILABLE', async () => {
    const path = await fakeSigner((socket) => socket.on('data', () => socket.end(Buffer.from([0, 0, 0, 50, 0x7b]))));
    expect(await codeOf(createSignerClient({ socketPath: path, timeoutMs: 5000 }).ping())).toBe('SIGNER_UNAVAILABLE');
  });

  it("réponse goutte à goutte au-delà de l'échéance totale : rejet", async () => {
    const path = await fakeSigner((socket) => {
      const header = Buffer.from([0, 0, 0, 100]);
      let sent = 0;
      const drip = setInterval(() => {
        if (!socket.writable) return clearInterval(drip);
        socket.write(sent < 4 ? header.subarray(sent, sent + 1) : Buffer.from(' '));
        sent += 1;
      }, 50);
      socket.on('close', () => clearInterval(drip));
    });
    const started = Date.now();
    expect(await codeOf(createSignerClient({ socketPath: path, timeoutMs: 400 }).ping())).toBe('SIGNER_UNAVAILABLE');
    expect(Date.now() - started).toBeLessThan(3000);
  });

  it('message de plus de 16 Mio : rejet de la seule requête, sans exception non gérée', async () => {
    const path = await fakeSigner(() => {});
    const huge = { op: 'ping', padding: 'x'.repeat(MAX_FRAME_BYTES) };
    expect(await codeOf(signerRequest({ socketPath: path, timeoutMs: 2000 }, huge))).toBe('SIGNER_FRAME_TOO_LARGE');
  });

  const key = {
    id: '01JKEY',
    kind: 'openpgp',
    purpose: 'repo',
    fingerprint: 'a'.repeat(40),
    publicKey: '-----BEGIN PGP PUBLIC KEY BLOCK-----',
    identity: { repoName: 'debian-12', repoFormat: 'deb', originLabel: 'o', allowedNames: ['*'] },
    state: 'active',
    createdAt: 1,
    expiresAt: null,
  };
  const replying = (response: unknown) =>
    fakeSigner((socket) => socket.on('data', () => socket.end(encodeFrame(response))));

  it('valide les résultats : liste de clés, état, journal', async () => {
    let path = await replying({ ok: true, result: { keys: [key] } });
    expect(await createSignerClient({ socketPath: path, timeoutMs: 5000 }).listKeys()).toEqual([key]);
    const status = { keys: { active: 1, rotating_in: 0, rotating_out: 0, retired: 0 }, journalHead: null };
    path = await replying({ ok: true, result: status });
    expect(await createSignerClient({ socketPath: path, timeoutMs: 5000 }).status()).toEqual(status);
  });

  it('refuse un résultat avec un champ inattendu (clé privée renvoyée par erreur)', async () => {
    const path = await replying({ ok: true, result: { keys: [{ ...key, privateKey: 'secret' }] } });
    expect(await codeOf(createSignerClient({ socketPath: path, timeoutMs: 5000 }).listKeys())).toBe(
      'SIGNER_RESPONSE_INVALID',
    );
  });

  it("transmet le code d'un refus du signataire", async () => {
    const path = await replying({ ok: false, error: { code: 'KEY_NOT_FOUND', message: 'clé inconnue' } });
    expect(await codeOf(createSignerClient({ socketPath: path, timeoutMs: 5000 }).rotateKey('k'))).toBe(
      'KEY_NOT_FOUND',
    );
  });

  it.each([
    ['signature vide', { signature: '' }],
    ['signature en armure', { signature: '-----BEGIN PGP SIGNATURE-----' }],
    ['champ inattendu', { signature: 'wsFz', privateKey: 'secret' }],
  ])('signRpmHeader refuse un résultat mal formé : %s', async (_label, result) => {
    const client = createSignerClient({ socketPath: await replying({ ok: true, result }), timeoutMs: 5000 });
    expect(await codeOf(client.signRpmHeader('k', Uint8Array.of(1, 2, 3), { repo: 'rocky-9' }))).toBe(
      'SIGNER_RESPONSE_INVALID',
    );
  });

  it('signRpmRepomd refuse un résultat qui n est pas une signature en armure', async () => {
    const path = await replying({ ok: true, result: { signature: 'wsFz' } });
    const context = { repo: 'rocky-9', channel: 'stable', generation: 1, arch: 'x86_64' };
    expect(
      await codeOf(createSignerClient({ socketPath: path, timeoutMs: 5000 }).signRpmRepomd('k', 'x', context)),
    ).toBe('SIGNER_RESPONSE_INVALID');
  });
});
