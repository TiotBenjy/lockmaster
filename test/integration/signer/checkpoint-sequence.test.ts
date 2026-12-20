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
import { openSignerDatabase, type SignerDb } from '../../../src/signer/store.js';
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

  it('refuse un at antérieur au dernier point signé au-delà de la tolérance d horloge', async () => {
    const { operations, signing, journal } = services();
    const keyId = await auditKey(operations);
    await checkpoint(signing, keyId, { seq: 20, hash: hash('a'), at: at() });
    expect(await codeOf(() => checkpoint(signing, keyId, { seq: 21, hash: hash('b'), at: at(-SKEW - 1) }))).toBe(
      'SIGNER_CHECK_DATE',
    );
    // Dans la tolérance d'horloge (max_clock_skew) : accepté.
    await checkpoint(signing, keyId, { seq: 21, hash: hash('b'), at: at(-SKEW) });
    expect(signedCheckpoints(journal)).toHaveLength(2);
  });

  it("refuse un at dans le futur de l'horloge du signataire, qui bloquerait les points suivants", async () => {
    const { operations, signing, journal } = services();
    const keyId = await auditKey(operations);
    expect(await codeOf(() => checkpoint(signing, keyId, { seq: 1, hash: hash('a'), at: at(SKEW + 1) }))).toBe(
      'SIGNER_CHECK_DATE',
    );
    expect(signedCheckpoints(journal)).toEqual([]);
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
});
