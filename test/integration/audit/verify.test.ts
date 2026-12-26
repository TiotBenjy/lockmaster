import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type VerifyAuditOptions, verifyAudit } from '../../../src/audit/verify.js';
import type { AuditEventTable } from '../../../src/db/schema.js';
import { tx } from '../../../src/db/tx.js';
import { auditHash, checkpointPayload } from '../../../src/domain/audit.js';
import { FakeCheckpointKey, FakeCheckpointVerifier } from '../../fakes/checkpoint-verifier.js';
import { AUDIT_KEY_ID, AuditFixture, NOW } from './helpers.js';

// `lockmaster audit verify` (SEC-21, docs/05) : chaque hachage recalculé depuis les colonnes stockées,
// continuité des numéros, ancrage après purge, points de contrôle signés par une clé d'audit connue et
// datés par leur signature, troncature et ancre externe.

const MINUTE = 60_000;
let audit: AuditFixture;
beforeEach(() => {
  audit = new AuditFixture();
});
afterEach(() => audit.close());

const verify = (options: Partial<VerifyAuditOptions> = {}) =>
  verifyAudit(audit.db, { verifier: new FakeCheckpointVerifier(), ...options });

describe('chaîne intacte', () => {
  it('une chaîne vide est valide', async () => {
    expect(await verify()).toEqual({
      ok: true,
      count: 0,
      head: null,
      checkpoints: 0,
      anchored: false,
      keysPinned: false,
      uncovered: 0,
    });
  });

  it('valide une chaîne et ses points de contrôle, par tranches', async () => {
    const records = audit.record(7, { details: { n: 1 } });
    audit.checkpoint(2);
    audit.checkpoint(7);
    const head = { seq: 7, hash: records[6]?.hash };
    for (const pageSize of [1, 2, 3, 500]) {
      expect(await verify({ pageSize })).toEqual({
        ok: true,
        count: 7,
        head,
        checkpoints: 2,
        anchored: false,
        keysPinned: false,
        uncovered: 0,
      });
    }
    expect(await verify({ anchor: { seq: 4, hash: audit.hashOf(4) } })).toMatchObject({ ok: true, anchored: true });
  });

  it('accepte une chaîne purgée conformément, puis prolongée', async () => {
    audit.record(5);
    audit.checkpoint(3);
    audit.purge(3);
    audit.record(2);
    audit.checkpoint(7);
    expect(await verify({ pageSize: 2 })).toMatchObject({ ok: true, count: 4, checkpoints: 2 });
  });

  it('accepte une chaîne purgée en entier sous le dernier point de contrôle, et sa reprise', async () => {
    audit.record(3);
    audit.checkpoint(3);
    const anchor = { seq: 3, hash: audit.hashOf(3) };
    audit.purge(3);
    expect(await verify({ anchor })).toEqual({
      ok: true,
      count: 0,
      head: null,
      checkpoints: 1,
      anchored: true,
      keysPinned: false,
      uncovered: 0,
    });
    audit.record(1);
    expect(await verify({ anchor })).toMatchObject({ ok: true, count: 1, head: { seq: 4 }, uncovered: 1 });
  });

  it("accepte un point de contrôle d'une clé d'audit retirée depuis", async () => {
    audit.record(2);
    audit.checkpoint(2);
    audit.sql("UPDATE signing_key SET state = 'retired'");
    expect(await verify()).toMatchObject({ ok: true });
  });

  it('tolère un écart de signature dans la limite (5 min par défaut, paramétrable)', async () => {
    audit.record(2);
    audit.checkpoint(1, NOW, NOW + 4 * MINUTE);
    audit.checkpoint(2, NOW, NOW - 4 * MINUTE);
    expect(await verify()).toMatchObject({ ok: true });
    expect(await verify({ toleranceMs: 3 * MINUTE })).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 1 });
  });
});

describe('altérations détectées', () => {
  beforeEach(() => {
    audit.record(6, { details: { n: 1 } });
    audit.checkpoint(3);
    audit.checkpoint(6);
    audit.dropTriggers();
  });

  it.each([
    ['actor', "'cli:root'"],
    ['at', 'at + 1'],
    ['ip', "'192.0.2.1'"],
    ['action', "'package.delete'"],
    ['target', "'p'"],
    ['details', '\'{"n":2}\''],
    ['details', '\'{ "n": 1 }\''],
    ['prev_hash', "replace(prev_hash, substr(prev_hash, 1, 1), 'x')"],
    ['hash', "'0' || substr(hash, 2)"],
  ])('colonne %s modifiée (%s) : CHAIN_BROKEN', async (column, value) => {
    audit.sql(`UPDATE audit_event SET ${column} = ${value} WHERE seq = 4`);
    expect(await verify()).toEqual({ ok: false, code: 'CHAIN_BROKEN', at: 4 });
  });

  /** Réécrit l'acteur de l'entrée `seq` et recalcule son hachage (falsification cohérente localement). */
  function forge(seq: number): void {
    const row = audit.db.prepare('SELECT * FROM audit_event WHERE seq = ?').get(seq) as AuditEventTable;
    const hash = auditHash({ ...row, actor: 'cli:root', prevHash: row.prev_hash });
    audit.sql("UPDATE audit_event SET actor = 'cli:root', hash = ? WHERE seq = ?", hash, seq);
  }

  it("entrée réécrite avec un hachage recalculé : l'entrée suivante ne s'y raccroche plus", async () => {
    forge(4);
    expect(await verify()).toEqual({ ok: false, code: 'CHAIN_BROKEN', at: 5 });
  });

  it('entrée couverte réécrite avec un hachage recalculé en fin de chaîne : CHECKPOINT_MISMATCH', async () => {
    forge(6);
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_MISMATCH', at: 6 });
  });

  it('entrée supprimée au milieu : SEQ_GAP', async () => {
    audit.sql('DELETE FROM audit_event WHERE seq = 4');
    expect(await verify({ pageSize: 3 })).toEqual({ ok: false, code: 'SEQ_GAP', at: 5 });
  });

  it("premières entrées supprimées sans point de contrôle d'ancrage : SEQ_GAP", async () => {
    audit.sql('DELETE FROM audit_event WHERE seq <= 2');
    expect(await verify()).toEqual({ ok: false, code: 'SEQ_GAP', at: 3 });
  });

  it('fin de chaîne tronquée sous le dernier point de contrôle : TRUNCATED', async () => {
    audit.sql('DELETE FROM audit_event WHERE seq >= 5');
    expect(await verify()).toEqual({ ok: false, code: 'TRUNCATED', at: 6 });
  });

  it('fin de chaîne tronquée au-delà du dernier point de contrôle : ancre externe', async () => {
    audit.record(1);
    const anchor = { seq: 7, hash: audit.hashOf(7) };
    expect(await verify({ anchor })).toMatchObject({ ok: true });
    audit.sql('DELETE FROM audit_event WHERE seq = 7');
    expect(await verify()).toMatchObject({ ok: true });
    expect(await verify({ anchor })).toEqual({ ok: false, code: 'ANCHOR_MISMATCH', at: 7 });
    expect(await verify({ anchor: { seq: 5, hash: 'f'.repeat(64) } })).toEqual({
      ok: false,
      code: 'ANCHOR_MISMATCH',
      at: 5,
    });
  });

  it('point de contrôle remplacé, ou sa signature : CHECKPOINT_SIGNATURE', async () => {
    audit.sql("UPDATE audit_checkpoint SET signature = 'forgée' WHERE seq = 3");
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 3 });
  });

  it('point de contrôle déplacé sur une autre entrée : CHECKPOINT_SIGNATURE', async () => {
    audit.sql('UPDATE audit_checkpoint SET hash = ? WHERE seq = 3', audit.hashOf(2));
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 3 });
  });

  it("point de contrôle antidaté (signature d'une autre date que son « at ») : CHECKPOINT_SIGNATURE", async () => {
    audit.sql('DELETE FROM audit_checkpoint WHERE seq = 6');
    audit.checkpoint(6, NOW - 60 * MINUTE, NOW);
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 6 });
  });

  it("point de contrôle d'une clé inconnue, sans clé, ou clé publique substituée : CHECKPOINT_SIGNATURE", async () => {
    audit.sql('UPDATE audit_checkpoint SET key_id = NULL WHERE seq = 3');
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 3 });
    audit.db.pragma('foreign_keys = OFF');
    audit.sql("UPDATE audit_checkpoint SET key_id = 'AUTRE' WHERE seq = 3");
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 3 });
    audit.sql("UPDATE audit_checkpoint SET key_id = 'KAUDITTEST' WHERE seq = 3");
    audit.sql('UPDATE signing_key SET fingerprint = ?', 'e'.repeat(40));
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 3 });
  });

  it('point de contrôle mal formé : CHECKPOINT_SIGNATURE', async () => {
    audit.sql("UPDATE audit_checkpoint SET hash = 'abc' WHERE seq = 3");
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 3 });
  });

  it("premier hachage précédent différent du point de contrôle d'ancrage : CHAIN_BROKEN", async () => {
    audit.sql('DELETE FROM audit_event WHERE seq <= 3');
    audit.sql('UPDATE audit_event SET prev_hash = ? WHERE seq = 4', 'f'.repeat(64));
    expect(await verify()).toEqual({ ok: false, code: 'CHAIN_BROKEN', at: 4 });
  });
});

describe("empreintes de clés d'audit épinglées hors de la base", () => {
  it("refuse un point de contrôle d'une clé substituée en base (clé publique et empreinte)", async () => {
    audit.record(2);
    audit.checkpoint(2);
    const pinned = [audit.key.fingerprint];
    expect(await verify({ trustedFingerprints: pinned })).toMatchObject({ ok: true });
    // L'attaquant remplace la clé d'audit par la sienne et re-signe le point de contrôle.
    const attacker = new FakeCheckpointKey('9'.repeat(40));
    audit.dropTriggers();
    audit.sql('UPDATE signing_key SET fingerprint = ?, public_key = ?', attacker.fingerprint, attacker.publicKey);
    const at = NOW + 2;
    const payload = checkpointPayload({ seq: 2, hash: audit.hashOf(2), at });
    audit.sql('UPDATE audit_checkpoint SET signature = ?', attacker.signSync(payload, new Date(at)));
    expect(await verify()).toMatchObject({ ok: true });
    expect(await verify({ trustedFingerprints: pinned })).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 2 });
  });
});

describe('partage des contrôles avec CheckpointWriter.append', () => {
  it("append n'examine pas la signature (à l'appelant de le faire) : verifyAudit refuse le point", async () => {
    const [record] = audit.record(1);
    if (!record) throw new Error('entrée attendue');
    tx(audit.db, (t) =>
      audit.log.append(t, { seq: 1, hash: record.hash, at: NOW, signature: 'non vérifiée', keyId: AUDIT_KEY_ID }),
    );
    expect(audit.log.lastCheckpoint()?.signature).toBe('non vérifiée');
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 1 });
  });
});

describe('tolérance alignée sur le max_clock_skew du signataire', () => {
  it('un signataire réglé à 1 h : écart de 50 min refusé par défaut, accepté avec toleranceMs = 1 h', async () => {
    audit.record(1);
    audit.checkpoint(1, NOW, NOW + 50 * MINUTE);
    expect(await verify()).toEqual({ ok: false, code: 'CHECKPOINT_SIGNATURE', at: 1 });
    expect(await verify({ toleranceMs: 60 * MINUTE })).toMatchObject({ ok: true, checkpoints: 1 });
  });
});

describe('empreintes épinglées : forme', () => {
  it('une empreinte épinglée en majuscules donne une vérification OK', async () => {
    audit.record(2);
    audit.checkpoint(2);
    const pinned = [audit.key.fingerprint.toUpperCase()];
    expect(await verify({ trustedFingerprints: pinned })).toMatchObject({ ok: true, keysPinned: true, checkpoints: 1 });
  });

  it("refuse une empreinte qui n'en est pas une (AUDIT_VERIFY_OPTIONS)", async () => {
    await expect(verify({ trustedFingerprints: ['abc'] })).rejects.toMatchObject({ code: 'AUDIT_VERIFY_OPTIONS' });
    await expect(verify({ trustedFingerprints: [`${'d'.repeat(39)}g`] })).rejects.toMatchObject({
      code: 'AUDIT_VERIFY_OPTIONS',
    });
  });

  it("refuse une liste d'empreintes vide : rien ne serait épinglé (AUDIT_VERIFY_OPTIONS)", async () => {
    await expect(verify({ trustedFingerprints: [] })).rejects.toMatchObject({ code: 'AUDIT_VERIFY_OPTIONS' });
  });
});

describe('ancre jamais rencontrée', () => {
  it("ancre d'une entrée purgée sans point de contrôle à son numéro : ANCHOR_MISMATCH", async () => {
    audit.record(5);
    audit.checkpoint(3);
    const anchor = { seq: 2, hash: audit.hashOf(2) };
    audit.purge(3);
    expect(await verify({ anchor })).toEqual({ ok: false, code: 'ANCHOR_MISMATCH', at: 2 });
  });

  it("ancre dont l'entrée et le point de contrôle ont disparu, sous un point restant : ANCHOR_MISMATCH", async () => {
    audit.record(6);
    audit.checkpoint(3);
    audit.checkpoint(6);
    audit.dropTriggers();
    audit.sql('DELETE FROM audit_checkpoint WHERE seq = 3');
    audit.sql('DELETE FROM audit_event');
    expect(await verify({ anchor: { seq: 3, hash: 'f'.repeat(64) } })).toEqual({
      ok: false,
      code: 'ANCHOR_MISMATCH',
      at: 3,
    });
  });
});

describe('purge non conforme', () => {
  it('purge arrêtée entre deux points de contrôle (permise par les triggers, contraire à docs/05) : SEQ_GAP', async () => {
    audit.record(6);
    audit.checkpoint(3);
    audit.checkpoint(6);
    audit.purge(2);
    expect(await verify()).toEqual({ ok: false, code: 'SEQ_GAP', at: 3 });
  });
});

describe('options', () => {
  it('refuse une ancre, une tolérance ou une taille de tranche invalides', async () => {
    const codeOf = (options: Partial<VerifyAuditOptions>) =>
      verify(options).then(
        () => 'aucune erreur',
        (error: { code?: string }) => error.code,
      );
    expect(await codeOf({ anchor: { seq: 0, hash: 'f'.repeat(64) } })).toBe('AUDIT_VERIFY_OPTIONS');
    expect(await codeOf({ anchor: { seq: 1, hash: 'xyz' } })).toBe('AUDIT_VERIFY_OPTIONS');
    expect(await codeOf({ toleranceMs: -1 })).toBe('AUDIT_VERIFY_OPTIONS');
    expect(await codeOf({ pageSize: 0 })).toBe('AUDIT_VERIFY_OPTIONS');
    expect(await codeOf({ pageSize: 1001 })).toBe('AUDIT_VERIFY_OPTIONS');
  });

  it("s'interrompt sur signal d'annulation", async () => {
    audit.record(3);
    const controller = new AbortController();
    controller.abort(new Error('annulé'));
    await expect(verify({ signal: controller.signal })).rejects.toThrow('annulé');
  });
});
