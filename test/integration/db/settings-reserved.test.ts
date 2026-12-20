import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '../../../src/db/connection.js';
import { migrateDatabase } from '../../../src/db/migrations.js';
import { all, qb } from '../../../src/db/query.js';
import { getSetting, putSetting } from '../../../src/db/repos/settings.js';
import { LockmasterError } from '../../../src/domain/errors.js';

// SEC-21 : putSetting est le chemin ordinaire des réglages (futur PATCH /settings). Il ne doit pas
// pouvoir ouvrir la purge de l'audit (audit.purge_in_progress lève le trigger audit_no_delete) ni
// écrire une autre clé `audit.*`.

let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, 0);
});
afterEach(() => db.close());

const NOW = 1_800_000_000_000;

function settingKeys(): string[] {
  return all(db, qb.selectFrom('setting').select('key')).map((row) => row.key);
}

describe('réglages réservés (SEC-21)', () => {
  it.each(['audit.purge_in_progress', 'AUDIT.purge_in_progress', 'audit.checkpoint_interval'])(
    'refuse %s avec SETTING_RESERVED sans rien écrire',
    (key) => {
      let caught: unknown;
      try {
        putSetting(db, { key, value: '1', actor: 'A1', now: NOW });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(LockmasterError);
      expect((caught as LockmasterError).code).toBe('SETTING_RESERVED');
      expect(settingKeys()).toEqual([]);
    },
  );

  it("la purge reste fermée : supprimer une entrée d'audit échoue après le refus", () => {
    db.prepare(
      "INSERT INTO audit_event (seq, at, actor, action, details, prev_hash, hash) VALUES (1, 1, 'system', 'test', '{}', ?, ?)",
    ).run('0'.repeat(64), 'b'.repeat(64));
    expect(() => putSetting(db, { key: 'audit.purge_in_progress', value: '1', actor: 'A1', now: NOW })).toThrow(
      LockmasterError,
    );
    expect(() => db.prepare('DELETE FROM audit_event').run()).toThrow(/append-only/);
  });

  it('une clé ordinaire passe toujours', () => {
    putSetting(db, { key: 'review.allow_self_approval', value: '0', actor: 'A1', now: NOW });
    expect(getSetting(db, 'review.allow_self_approval')).toBe('0');
  });
});
