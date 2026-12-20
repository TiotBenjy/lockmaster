import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { generateOpenPgpKey } from '../../../src/crypto/openpgp.js';
import { createIdGenerator } from '../../../src/domain/id.js';
import { SignatureJournal } from '../../../src/signer/journal.js';
import { SqliteKeyStore } from '../../../src/signer/keystore-sqlite.js';
import { migrateSignerDatabase } from '../../../src/signer/migrations.js';
import { type KeyGenerators, SignerOperations } from '../../../src/signer/operations.js';
import { RateLimiter } from '../../../src/signer/rate-limit.js';
import { SignerSigning } from '../../../src/signer/signing.js';
import { markSignerDatabase, openSignerDatabase, type SignerDb } from '../../../src/signer/store.js';
import { runTransaction } from '../../../src/system/sqlite-tx.js';
import { FakeRandom } from '../../fakes/random.js';

// Points de contrôle d'audit monotones (SEC-21, ADR-0009 amendement du 2026-12-19, suite) : le signataire
// refuse de signer un point de contrôle qui recule (seq ou at) ou qui donne un autre hachage pour un seq
// déjà signé. L'état vient de son propre journal de signatures : il survit à la réouverture de la base.

const NOW = new Date('2026-11-22T10:00:00Z');
const DAY = 86_400_000;
const SKEW = 5 * 60_000;
const LIMITS = { maxClockSkewMs: SKEW, maxValidUntilDays: 30 };
const MASTER_KEY = Buffer.alloc(32, 7);

const generators: KeyGenerators = {
  async openpgp({ name, date }) {
    const key = await generateOpenPgpKey({
      name,
      type: 'ed25519',
      date: new Date(date.getTime() - DAY),
      validityDays: 730,
    });
    return { ...key, expiresAt: NOW.getTime() + 700 * DAY };
  },
  apk: () => Promise.reject(new Error('inutile ici')),
};

let dir: string;
let db: SignerDb;

function open(): SignerDb {
  db = openSignerDatabase(join(dir, 'signer.db'), { create: true });
  // Marquée comme en production (prepareSignerDatabase) : une base non marquée qui contient des tables
  // est refusée à la réouverture (SIGNER_DB_FOREIGN).
  markSignerDatabase(db);
  migrateSignerDatabase(db, 0);
  return db;
}

function services(clockNow = () => NOW) {
  const clock = { now: clockNow };
  const journal = new SignatureJournal(db);
  const keys = new SqliteKeyStore(db, MASTER_KEY);
  const operations = new SignerOperations({
    keys,
    journal,
    clock,
    newId: createIdGenerator(clock, new FakeRandom('checkpoint')),
    atomic: (fn) => runTransaction(db, fn),
    generators,
  });
  const signing = new SignerSigning({ keys, journal, clock, rate: new RateLimiter(db, 1000), limits: LIMITS });
  return { journal, operations, signing };
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'lkm-checkpoint-'));
  open();
});
afterEach(() => {
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

const hash = (char: string) => char.repeat(64);
const at = (offsetMs = 0) => NOW.getTime() + offsetMs;

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${(error as Error).message}`;
  }
}

async function auditKey(operations: SignerOperations): Promise<string> {
  return (await operations.generateKey({ op: 'generate-key', purpose: 'audit' })).key.id;
}

const checkpoint = (signing: SignerSigning, keyId: string, value: { seq: number; hash: string; at: number }) =>
  signing.sign({ op: 'sign', keyId, kind: 'audit-checkpoint', checkpoint: value });

const signedCheckpoints = (journal: SignatureJournal) =>
  journal
    .list({ afterSeq: 0, limit: 100 })
    .filter((entry) => entry.kind === 'audit-checkpoint' && entry.outcome === 'signed')
    .map((entry) => entry.request);

describe('audit-checkpoint : monotonie imposée par le signataire', () => {
  it('signe une suite croissante et journalise seq, hash et at', async () => {
    const { operations, signing, journal } = services();
    const keyId = await auditKey(operations);
    await checkpoint(signing, keyId, { seq: 10, hash: hash('a'), at: at(-60_000) });
    await checkpoint(signing, keyId, { seq: 20, hash: hash('b'), at: at() });
    expect(signedCheckpoints(journal)).toEqual([
      { seq: 10, hash: hash('a'), at: at(-60_000) },
      { seq: 20, hash: hash('b'), at: at() },
    ]);
  });

  it('refuse un seq qui recule', async () => {
    const { operations, signing, journal } = services();
    const keyId = await auditKey(operations);
    await checkpoint(signing, keyId, { seq: 20, hash: hash('a'), at: at(-60_000) });
    expect(await codeOf(() => checkpoint(signing, keyId, { seq: 19, hash: hash('b'), at: at() }))).toBe(
      'SIGNER_CHECK_SEQUENCE',
    );
    expect(signedCheckpoints(journal)).toHaveLength(1);
  });

  it('refuse le même seq avec un autre hachage', async () => {
    const { operations, signing, journal } = services();
    const keyId = await auditKey(operations);
    await checkpoint(signing, keyId, { seq: 20, hash: hash('a'), at: at(-60_000) });
    expect(await codeOf(() => checkpoint(signing, keyId, { seq: 20, hash: hash('b'), at: at() }))).toBe(
      'SIGNER_CHECK_SEQUENCE',
    );
    expect(signedCheckpoints(journal)).toHaveLength(1);
  });

  it('accepte le même seq avec le même hachage (relance)', async () => {
    const { operations, signing, journal } = services();
    const keyId = await auditKey(operations);
    await checkpoint(signing, keyId, { seq: 20, hash: hash('a'), at: at(-60_000) });
    await checkpoint(signing, keyId, { seq: 20, hash: hash('a'), at: at(-60_000) });
    await checkpoint(signing, keyId, { seq: 20, hash: hash('a'), at: at() });
    expect(signedCheckpoints(journal)).toHaveLength(3);
  });

  it('refuse un at antérieur au dernier point signé, même dans la tolérance d horloge', async () => {
    const { operations, signing, journal } = services();
    const keyId = await auditKey(operations);
    await checkpoint(signing, keyId, { seq: 20, hash: hash('a'), at: at() });
    expect(await codeOf(() => checkpoint(signing, keyId, { seq: 21, hash: hash('b'), at: at(-1) }))).toBe(
      'SIGNER_CHECK_DATE',
    );
    // Même at : accepté (relance, ou deux points dans la même milliseconde).
    await checkpoint(signing, keyId, { seq: 21, hash: hash('b'), at: at() });
    expect(signedCheckpoints(journal)).toHaveLength(2);
  });

  it('trois points successifs reculés de max_clock_skew : la borne basse ne s érode pas', async () => {
    const { operations, signing, journal } = services();
    const keyId = await auditKey(operations);
    await checkpoint(signing, keyId, { seq: 1, hash: hash('a'), at: at() });
    expect(await codeOf(() => checkpoint(signing, keyId, { seq: 2, hash: hash('b'), at: at(-SKEW) }))).toBe(
      'SIGNER_CHECK_DATE',
    );
    expect(await codeOf(() => checkpoint(signing, keyId, { seq: 3, hash: hash('c'), at: at(-2 * SKEW) }))).toBe(
      'SIGNER_CHECK_DATE',
    );
    expect(signedCheckpoints(journal)).toHaveLength(1);
  });

  it("refuse un at hors de la fenêtre max_clock_skew autour de l'horloge du signataire, dès le premier point", async () => {
    const { operations, signing, journal } = services();
    const keyId = await auditKey(operations);
    for (const value of [0, at(-SKEW - 1), at(SKEW + 1)]) {
      expect(await codeOf(() => checkpoint(signing, keyId, { seq: 1, hash: hash('a'), at: value }))).toBe(
        'SIGNER_CHECK_DATE',
      );
    }
    expect(signedCheckpoints(journal)).toEqual([]);
    // Bords de la fenêtre : acceptés.
    await checkpoint(signing, keyId, { seq: 1, hash: hash('a'), at: at(-SKEW) });
    await checkpoint(signing, keyId, { seq: 2, hash: hash('b'), at: at(SKEW) });
  });

  it('refuse une relance même seq et même hachage dont le at est sorti de la fenêtre', async () => {
    let now = NOW;
    const { operations, signing, journal } = services(() => now);
    const keyId = await auditKey(operations);
    await checkpoint(signing, keyId, { seq: 20, hash: hash('a'), at: at() });
    now = new Date(NOW.getTime() + 3_600_000);
    expect(await codeOf(() => checkpoint(signing, keyId, { seq: 20, hash: hash('a'), at: at() }))).toBe(
      'SIGNER_CHECK_DATE',
    );
    await checkpoint(signing, keyId, { seq: 20, hash: hash('a'), at: now.getTime() });
    expect(signedCheckpoints(journal)).toHaveLength(2);
  });

  it('ancienne entrée signée sans hash ni at : demande refusée (fail closed)', async () => {
    const { operations, signing, journal } = services();
    const keyId = await auditKey(operations);
    journal.append({
      at: at(),
      keyId,
      kind: 'audit-checkpoint',
      contentSha256: hash('0'),
      request: { seq: 1 },
      outcome: 'signed',
    });
    expect(await codeOf(() => checkpoint(signing, keyId, { seq: 2, hash: hash('a'), at: at() }))).toBe(
      'SIGNER_LOG_INVALID',
    );
  });

  it('conserve la lignée à la rotation et à la régénération de la clé d audit', async () => {
    const { operations, signing } = services();
    const first = await auditKey(operations);
    await checkpoint(signing, first, { seq: 20, hash: hash('a'), at: at() });
    const rotated = (await operations.rotateKey(first)).key.id;
    expect(await codeOf(() => checkpoint(signing, rotated, { seq: 19, hash: hash('b'), at: at() }))).toBe(
      'SIGNER_CHECK_SEQUENCE',
    );
    operations.retireKey(first);
    operations.retireKey(rotated);
    const regenerated = await auditKey(operations);
    expect(await codeOf(() => checkpoint(signing, regenerated, { seq: 1, hash: hash('c'), at: at() }))).toBe(
      'SIGNER_CHECK_SEQUENCE',
    );
  });

  it('conserve l état après réouverture de la base', async () => {
    const before = services();
    const keyId = await auditKey(before.operations);
    await checkpoint(before.signing, keyId, { seq: 20, hash: hash('a'), at: at() });
    db.close();
    open();
    const after = services();
    expect(await codeOf(() => checkpoint(after.signing, keyId, { seq: 20, hash: hash('b'), at: at() }))).toBe(
      'SIGNER_CHECK_SEQUENCE',
    );
    expect(await codeOf(() => checkpoint(after.signing, keyId, { seq: 19, hash: hash('a'), at: at() }))).toBe(
      'SIGNER_CHECK_SEQUENCE',
    );
    await checkpoint(after.signing, keyId, { seq: 21, hash: hash('b'), at: at() });
  });

  it('deux demandes concurrentes pour le même seq et des hachages différents : une seule est signée', async () => {
    const { operations, signing, journal } = services();
    const keyId = await auditKey(operations);
    const results = await Promise.allSettled([
      checkpoint(signing, keyId, { seq: 5, hash: hash('a'), at: at() }),
      checkpoint(signing, keyId, { seq: 5, hash: hash('b'), at: at() }),
    ]);
    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    expect(signedCheckpoints(journal)).toHaveLength(1);
  });

  it("second contrôle dans la transaction d'ajout : un point signé par une autre connexion pendant la signature l'emporte", async () => {
    const { operations, signing, journal } = services();
    const keyId = await auditKey(operations);
    // Seconde connexion à signer.db (un second processus) : elle journalise un point seq 5 signé pendant
    // que la première connexion attend sa signature.
    const other = openSignerDatabase(join(dir, 'signer.db'), { create: false });
    try {
      const first = checkpoint(signing, keyId, { seq: 5, hash: hash('a'), at: at() });
      new SignatureJournal(other).append({
        at: at(),
        keyId,
        kind: 'audit-checkpoint',
        contentSha256: hash('0'),
        request: { seq: 5, hash: hash('b'), at: at() },
        outcome: 'signed',
      });
      expect(await codeOf(() => first)).toBe('SIGNER_CHECK_SEQUENCE');
    } finally {
      other.close();
    }
    expect(signedCheckpoints(journal)).toEqual([{ seq: 5, hash: hash('b'), at: at() }]);
  });
});

describe('journal : garde exécutée dans la transaction d ajout', () => {
  it('le second contrôle de sign s exécute dans la transaction d ajout, le premier hors transaction', async () => {
    const { operations, signing, journal } = services();
    const keyId = await auditKey(operations);
    const inTransaction: boolean[] = [];
    const read = journal.lastSignedCheckpoint.bind(journal);
    journal.lastSignedCheckpoint = () => {
      inTransaction.push(db.inTransaction);
      return read();
    };
    await checkpoint(signing, keyId, { seq: 1, hash: hash('a'), at: at() });
    expect(inTransaction).toEqual([false, true]);
  });

  it('une garde qui lève empêche l ajout ; elle voit le dernier état de la base, dans la transaction', () => {
    const { journal } = services();
    const seen: Array<number | undefined> = [];
    const inTransaction: boolean[] = [];
    const entry = {
      at: at(),
      keyId: null,
      kind: 'unknown' as const,
      contentSha256: hash('0'),
      request: {},
      outcome: 'refused' as const,
    };
    journal.append(entry);
    expect(() =>
      journal.append(entry, () => {
        seen.push(journal.head()?.seq);
        inTransaction.push(db.inTransaction);
        throw new Error('refus de la garde');
      }),
    ).toThrow('refus de la garde');
    expect(seen).toEqual([1]);
    expect(inTransaction).toEqual([true]);
    expect(journal.head()?.seq).toBe(1);
  });
});
