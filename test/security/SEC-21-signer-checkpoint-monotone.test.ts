import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { generateOpenPgpKey } from '../../src/crypto/openpgp.js';
import { encodeFrame } from '../../src/domain/signer-protocol.js';
import { loadSignerConfig } from '../../src/signer/config.js';
import { SignatureJournal } from '../../src/signer/journal.js';
import type { KeyGenerators } from '../../src/signer/operations.js';
import { startSigner } from '../../src/signer/server.js';
import { openSignerDatabase } from '../../src/signer/store.js';
import { LogCapture } from '../helpers/deps.js';
import { rawExchange, signerCli, signerInstallation } from '../helpers/signer.js';

// SEC-21 (docs/11, ADR-0009 amendement du 2026-12-19, suite) : une application compromise ne peut pas
// faire signer un point de contrôle d'audit pour une chaîne réécrite. Par le socket, le signataire refuse
// un seq qui recule, un autre hachage pour un seq déjà signé et un at qui recule ; chaque refus est
// journalisé, sans signature rendue. L'état vient de la base du signataire et survit à son redémarrage.

const generators: KeyGenerators = {
  async openpgp({ name, date }) {
    const key = await generateOpenPgpKey({ name, type: 'ed25519', date, validityDays: 730 });
    return { ...key, expiresAt: date.getTime() + 730 * 86_400_000 };
  },
  apk: () => Promise.reject(new Error('inutile ici')),
};

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

async function installedSigner() {
  const install = signerInstallation('');
  cleanups.push(install.cleanup);
  expect((await signerCli(['init', '--config', install.config])).code).toBe(0);
  const start = async () => {
    const running = await startSigner(loadSignerConfig({ path: install.config, env: {} }), {
      logDestination: new LogCapture(),
      generators,
    });
    let stopped = false;
    const stop = async () => {
      if (stopped) return;
      stopped = true;
      await running.stop();
    };
    cleanups.push(stop);
    return stop;
  };
  const send = async (message: unknown) => {
    const raw = await rawExchange(install.socket, encodeFrame(message));
    return { raw: raw.toString('utf8'), response: JSON.parse(raw.subarray(4).toString('utf8')) };
  };
  const journal = () => {
    const db = openSignerDatabase(join(install.dataDir, 'signer.db'), { create: false });
    try {
      return new SignatureJournal(db).list({ afterSeq: 0, limit: 100 });
    } finally {
      db.close();
    }
  };
  return { start, send, journal };
}

const hash = (char: string) => char.repeat(64);

describe('SEC-21 : points de contrôle d audit monotones, imposés par le signataire', () => {
  it('chaîne réécrite : recul de seq, autre hachage, recul de at refusés et journalisés, même après redémarrage', async () => {
    const { start, send, journal } = await installedSigner();
    let stop = await start();
    const keyId = (await send({ op: 'generate-key', purpose: 'audit' })).response.result.key.id as string;
    const now = Date.now();
    const sign = (checkpoint: { seq: number; hash: string; at: number }) =>
      send({ op: 'sign', keyId, kind: 'audit-checkpoint', checkpoint });

    expect((await sign({ seq: 100, hash: hash('a'), at: now })).response.ok).toBe(true);
    // Relance idempotente : même seq, même hachage.
    expect((await sign({ seq: 100, hash: hash('a'), at: now })).response.ok).toBe(true);

    const rewritten: Array<[string, { seq: number; hash: string; at: number }, string]> = [
      ['seq qui recule', { seq: 99, hash: hash('b'), at: now }, 'SIGNER_CHECK_SEQUENCE'],
      ['même seq, autre hachage', { seq: 100, hash: hash('b'), at: now }, 'SIGNER_CHECK_SEQUENCE'],
      ['at qui recule', { seq: 101, hash: hash('b'), at: now - 3_600_000 }, 'SIGNER_CHECK_DATE'],
    ];
    const check = async () => {
      for (const [label, checkpoint, code] of rewritten) {
        const before = journal().length;
        const refused = await sign(checkpoint);
        expect(refused.response, label).toMatchObject({ ok: false, error: { code } });
        expect(refused.raw, label).not.toContain('PGP SIGNATURE');
        const added = journal().slice(before);
        expect(added, label).toHaveLength(1);
        expect(added[0], label).toMatchObject({ kind: 'audit-checkpoint', keyId, outcome: 'refused', reason: code });
      }
    };
    await check();

    await stop();
    stop = await start();
    await check();

    const signed = journal().filter((entry) => entry.kind === 'audit-checkpoint' && entry.outcome === 'signed');
    expect(signed.map((entry) => entry.request)).toEqual([
      { seq: 100, hash: hash('a'), at: now },
      { seq: 100, hash: hash('a'), at: now },
    ]);
    expect((await sign({ seq: 101, hash: hash('b'), at: now })).response.ok).toBe(true);
  });
});
