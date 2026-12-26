import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { OpenPgpCheckpointVerifier } from '../../src/audit/checkpoint-verifier.js';
import { SqliteAuditLog } from '../../src/audit/sqlite-audit-log.js';
import { verifyAudit } from '../../src/audit/verify.js';
import { detachSign, type GeneratedOpenPgpKey, generateOpenPgpKey } from '../../src/crypto/openpgp.js';
import { type Db, databasePath, openDatabase } from '../../src/db/connection.js';
import { migrateDatabase } from '../../src/db/migrations.js';
import { insertSigningKey } from '../../src/db/repos/signing-keys.js';
import { tx } from '../../src/db/tx.js';
import { auditHash, checkpointPayload } from '../../src/domain/audit.js';

// SEC-21 (piège A7) : un attaquant qui a accès au fichier de la base retire les triggers d'ajout seul et
// réécrit l'audit. `verifyAudit` détecte chaque altération avec le bon code, sur une vraie base fichier,
// avec de vrais points de contrôle OpenPGP signés par la clé d'audit ; une chaîne saine et une chaîne
// purgée selon docs/05 restent valides.

const NOW = 1_800_000_000_000;
const MINUTE = 60_000;
const KEY_ID = 'KAUDITSEC21';
let auditKey: GeneratedOpenPgpKey;
let attackerKey: GeneratedOpenPgpKey;
let replacementKey: GeneratedOpenPgpKey;
let dir: string;
let db: Db;
let log: SqliteAuditLog;

beforeAll(async () => {
  const date = new Date('2026-01-01T00:00:00Z');
  [auditKey, attackerKey, replacementKey] = await Promise.all([
    generateOpenPgpKey({ name: 'Audit', type: 'ed25519', date, validityDays: 730 }),
    generateOpenPgpKey({ name: 'Attaquant', type: 'ed25519', date, validityDays: 730 }),
    generateOpenPgpKey({ name: 'Audit (remplaçante)', type: 'ed25519', date, validityDays: 730 }),
  ]);
}, 60_000);

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'lkm-sec21-chain-'));
  db = openDatabase(databasePath(dir), { create: true });
  migrateDatabase(db, NOW);
  log = new SqliteAuditLog(db);
  tx(db, (t) =>
    insertSigningKey(t, {
      id: KEY_ID,
      kind: 'openpgp',
      purpose: 'audit',
      repoId: null,
      fingerprint: auditKey.fingerprint,
      publicKey: auditKey.publicKey,
      state: 'active',
      createdAt: NOW,
      expiresAt: null,
    }),
  );
});
afterEach(() => {
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

const sql = (statement: string, ...params: unknown[]) => db.prepare(statement).run(...params);
const hashOf = (seq: number) =>
  (db.prepare('SELECT hash FROM audit_event WHERE seq = ?').get(seq) as { hash: string }).hash;
const verify = (anchor?: { seq: number; hash: string }, pinned = true, fingerprints = [auditKey.fingerprint]) =>
  verifyAudit(db, {
    verifier: new OpenPgpCheckpointVerifier(),
    ...(pinned ? { trustedFingerprints: fingerprints } : {}),
    ...(anchor === undefined ? {} : { anchor }),
  });

/** Purge conforme à docs/05 (seule suppression permise par les triggers). */
function purge(upTo: number): void {
  sql("INSERT INTO setting (key, value, updated_at) VALUES ('audit.purge_in_progress', '1', 0)");
  sql('DELETE FROM audit_event WHERE seq <= ?', upTo);
  sql("DELETE FROM setting WHERE key = 'audit.purge_in_progress'");
}

function record(count: number): void {
  for (let index = 0; index < count; index++) {
    tx(db, (t) =>
      log.record(t, { at: NOW + index, actor: 'system', ip: null, action: 'test.event', target: null, details: {} }),
    );
  }
}

async function sign(key: GeneratedOpenPgpKey, seq: number, hash: string, at: number, signedAt = at) {
  const payload = new TextEncoder().encode(checkpointPayload({ seq, hash, at }));
  return detachSign(key.privateKey, payload, new Date(signedAt));
}

async function checkpoint(seq: number, at = NOW + seq * MINUTE, signedAt = at): Promise<void> {
  const hash = hashOf(seq);
  const signature = await sign(auditKey, seq, hash, at, signedAt);
  tx(db, (t) => log.append(t, { seq, hash, at, signature, keyId: KEY_ID }));
}

function dropTriggers(): void {
  for (const name of [
    'audit_no_update',
    'audit_no_delete',
    'audit_event_chain',
    'audit_event_purge',
    'audit_checkpoint_chain',
    'audit_checkpoint_no_update',
    'audit_checkpoint_no_delete',
  ]) {
    db.exec(`DROP TRIGGER ${name}`);
  }
}

describe('SEC-21 : chaîne saine', () => {
  it('une chaîne intacte avec ses points de contrôle signés est valide', async () => {
    record(6);
    await checkpoint(3);
    await checkpoint(6);
    expect(await verify({ seq: 6, hash: hashOf(6) })).toEqual({
      ok: true,
      count: 6,
      head: { seq: 6, hash: hashOf(6) },
      checkpoints: 2,
      anchored: true,
      keysPinned: true,
      uncovered: 0,
    });
  });

  it("une chaîne purgée selon docs/05 (jusqu'à un point de contrôle) puis prolongée est valide", async () => {
    record(6);
    await checkpoint(3);
    const anchor = { seq: 3, hash: hashOf(3) };
    purge(3);
    record(2);
    await checkpoint(8);
    expect(await verify()).toMatchObject({ ok: true, count: 5, checkpoints: 2 });
    expect(await verify(anchor)).toMatchObject({ ok: true, anchored: true });
  });

  it('une queue non couverte est signalée par le résultat, pas tue', async () => {
    record(6);
    await checkpoint(4);
    expect(await verify()).toMatchObject({ ok: true, anchored: false, keysPinned: true, uncovered: 2 });
  });
});

describe('SEC-21 : ancre exportée hors hôte', () => {
  beforeEach(async () => {
    record(6);
    await checkpoint(3);
    await checkpoint(6);
  });

  it("ancre sous la purge, point de l'ancre supprimé : ANCHOR_MISMATCH", async () => {
    const anchor = { seq: 3, hash: hashOf(3) };
    dropTriggers();
    sql('DELETE FROM audit_checkpoint WHERE seq = 3');
    sql('DELETE FROM audit_event');
    expect(await verify(anchor)).toEqual({ ok: false, code: 'ANCHOR_MISMATCH', at: 3 });
  });

  it('ancre de hachage faux sous la première entrée restante : ANCHOR_MISMATCH', async () => {
    purge(3);
    expect(await verify({ seq: 2, hash: 'f'.repeat(64) })).toEqual({ ok: false, code: 'ANCHOR_MISMATCH', at: 2 });
  });

  it("sans épinglage : tables vidées, clé substituée, point 7 forgé, entrée 8 : seule l'ancre le voit", async () => {
    const anchor = { seq: 6, hash: hashOf(6) };
    dropTriggers();
    sql('DELETE FROM audit_checkpoint');
    sql('DELETE FROM audit_event');
    sql('UPDATE signing_key SET fingerprint = ?, public_key = ?', attackerKey.fingerprint, attackerKey.publicKey);
    const forgedHash = 'a'.repeat(64);
    const at = NOW + 7 * MINUTE;
    const signature = await sign(attackerKey, 7, forgedHash, at);
    sql(
      'INSERT INTO audit_checkpoint (seq, hash, signature, at, key_id) VALUES (7, ?, ?, ?, ?)',
      forgedHash,
      signature,
      at,
      KEY_ID,
    );
    record(1);
    expect(hashOf(8)).toMatch(/^[0-9a-f]{64}$/);
    expect(await verify(undefined, false)).toMatchObject({
      ok: true,
      count: 1,
      anchored: false,
      keysPinned: false,
    });
    expect(await verify(anchor, false)).toEqual({ ok: false, code: 'ANCHOR_MISMATCH', at: 6 });
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 7 });
  });

  it("sans épinglage : point forgé au numéro même de l'ancre, avec son hachage : l'ancre seule ne suffit pas", async () => {
    const anchor = { seq: 6, hash: hashOf(6) };
    dropTriggers();
    sql('DELETE FROM audit_checkpoint');
    sql('DELETE FROM audit_event');
    sql('UPDATE signing_key SET fingerprint = ?, public_key = ?', attackerKey.fingerprint, attackerKey.publicKey);
    const at = NOW + 6 * MINUTE;
    const signature = await sign(attackerKey, 6, anchor.hash, at);
    sql(
      'INSERT INTO audit_checkpoint (seq, hash, signature, at, key_id) VALUES (6, ?, ?, ?, ?)',
      anchor.hash,
      signature,
      at,
      KEY_ID,
    );
    record(1);
    // Limite documentée (docs/05) : historique effacé, mais ancre « retrouvée » ; seul l'épinglage le voit.
    expect(await verify(anchor, false)).toMatchObject({ ok: true, anchored: true, keysPinned: false });
    expect(await verify(anchor)).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 6 });
  });

  it('empreintes épinglées sans ancre, points supprimés, chaîne réécrite depuis la genèse : aucune garantie annoncée', async () => {
    dropTriggers();
    sql('DELETE FROM audit_checkpoint');
    sql('DELETE FROM audit_event');
    record(4);
    expect(await verify()).toEqual({
      ok: true,
      count: 4,
      head: { seq: 4, hash: hashOf(4) },
      checkpoints: 0,
      anchored: false,
      keysPinned: true,
      uncovered: 4,
    });
  });
});

describe('SEC-21 : altérations par accès direct au fichier, triggers retirés', () => {
  beforeEach(async () => {
    record(6);
    await checkpoint(3);
    await checkpoint(6);
    dropTriggers();
  });

  it('champ modifié : CHAIN_BROKEN', async () => {
    sql("UPDATE audit_event SET actor = 'cli:attaquant' WHERE seq = 2");
    expect(await verify()).toEqual({ ok: false, code: 'CHAIN_BROKEN', at: 2 });
  });

  it('champ modifié avec hachage recalculé : la chaîne ne se raccroche plus (CHAIN_BROKEN)', async () => {
    const row = db.prepare('SELECT * FROM audit_event WHERE seq = 2').get() as {
      seq: number;
      at: number;
      ip: null;
      action: string;
      target: null;
      details: string;
      prev_hash: string;
    };
    const hash = auditHash({ ...row, actor: 'cli:attaquant', prevHash: row.prev_hash });
    sql("UPDATE audit_event SET actor = 'cli:attaquant', hash = ? WHERE seq = 2", hash);
    expect(await verify()).toEqual({ ok: false, code: 'CHAIN_BROKEN', at: 3 });
  });

  it('entrée supprimée au milieu : SEQ_GAP', async () => {
    sql('DELETE FROM audit_event WHERE seq = 4');
    expect(await verify()).toEqual({ ok: false, code: 'SEQ_GAP', at: 5 });
  });

  it('fin tronquée sous le dernier point de contrôle : TRUNCATED', async () => {
    sql('DELETE FROM audit_event WHERE seq >= 5');
    expect(await verify()).toEqual({ ok: false, code: 'TRUNCATED', at: 6 });
  });

  it('fin tronquée avec le point de contrôle qui la couvre : ancre exportée (ANCHOR_MISMATCH)', async () => {
    const anchor = { seq: 6, hash: hashOf(6) };
    sql('DELETE FROM audit_checkpoint WHERE seq = 6');
    sql('DELETE FROM audit_event WHERE seq >= 5');
    expect(await verify(anchor)).toEqual({ ok: false, code: 'ANCHOR_MISMATCH', at: 6 });
  });

  it('point de contrôle remplacé (autre entrée, même signature) : CHECKPOINT_SIGNATURE', async () => {
    sql('UPDATE audit_checkpoint SET hash = ? WHERE seq = 3', hashOf(2));
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 3 });
  });

  it("signature remplacée par celle d'une autre clé : CHECKPOINT_SIGNATURE", async () => {
    const at = NOW + 3 * MINUTE;
    sql('UPDATE audit_checkpoint SET signature = ? WHERE seq = 3', await sign(attackerKey, 3, hashOf(3), at));
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 3 });
  });

  it("clé d'audit substituée en base (clé et empreinte) puis points re-signés : CHECKPOINT_SIGNATURE", async () => {
    sql('UPDATE signing_key SET fingerprint = ?, public_key = ?', attackerKey.fingerprint, attackerKey.publicKey);
    const at = NOW + 3 * MINUTE;
    sql('UPDATE audit_checkpoint SET signature = ? WHERE seq = 3', await sign(attackerKey, 3, hashOf(3), at));
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 3 });
  });

  it("clé d'audit compromise, révocation effacée de la base, points re-signés : refusés une fois son empreinte retirée", async () => {
    // La révocation est lue dans signing_key.public_key, que l'attaquant réécrit sans changer l'empreinte :
    // révoquer une clé épinglée, c'est retirer son empreinte de la liste (docs/05 §Export et vérification).
    sql('UPDATE audit_event SET details = ? WHERE seq = 2', '{"forge":true}');
    let prev = hashOf(1);
    for (let seq = 2; seq <= 6; seq++) {
      const row = db.prepare('SELECT * FROM audit_event WHERE seq = ?').get(seq) as {
        at: number;
        actor: string;
        ip: string | null;
        action: string;
        target: string | null;
        details: string;
      };
      const hash = auditHash({ prevHash: prev, seq, ...row });
      sql('UPDATE audit_event SET prev_hash = ?, hash = ? WHERE seq = ?', prev, hash, seq);
      prev = hash;
    }
    for (const seq of [3, 6]) {
      const at = NOW + seq * MINUTE;
      sql(
        'UPDATE audit_checkpoint SET hash = ?, signature = ? WHERE seq = ?',
        hashOf(seq),
        await sign(auditKey, seq, hashOf(seq), at),
        seq,
      );
    }
    expect(await verify()).toMatchObject({ ok: true, keysPinned: true });
    expect(await verify(undefined, true, [replacementKey.fingerprint])).toEqual({
      ok: false,
      code: 'CHECKPOINT_SIGNATURE',
      at: 3,
    });
  });

  it('point de contrôle antidaté (at une heure avant la signature) : CHECKPOINT_SIGNATURE', async () => {
    sql('DELETE FROM audit_checkpoint WHERE seq = 6');
    const signedAt = NOW + 6 * MINUTE;
    const at = signedAt - 60 * MINUTE;
    const signature = await sign(auditKey, 6, hashOf(6), at, signedAt);
    sql(
      'INSERT INTO audit_checkpoint (seq, hash, signature, at, key_id) VALUES (6, ?, ?, ?, ?)',
      hashOf(6),
      signature,
      at,
      KEY_ID,
    );
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 6 });
  });
});
