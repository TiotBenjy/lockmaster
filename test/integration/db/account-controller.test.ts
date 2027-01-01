import { afterEach, beforeEach, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';

// Admins qui ont pu ouvrir le compte d'un autre (docs/05 account_controller, SEC-18) : la base refuse elle-même de
// modifier, d'effacer ou de remplacer une ligne. Seule une ligne de plus en lève l'effet.

let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, 0);
  for (const id of ['alice', 'marie']) {
    db.prepare(
      "INSERT INTO account (id, username, password_hash, auth_source, created_at) VALUES (?, ?, 'x', 'local', 0)",
    ).run(id, id);
  }
});
afterEach(() => db.close());

const insert = (adminId: string | null, reason: string, seq: number | null = null) =>
  db
    .prepare("INSERT INTO account_controller (seq, account_id, admin_id, reason, at) VALUES (?, 'marie', ?, ?, 0)")
    .run(seq, adminId, reason);

it('ne se modifie pas et ne s efface pas', () => {
  insert('alice', 'created');
  for (const column of ['seq = 9', "account_id = 'alice'", "admin_id = 'marie'", "reason = 'email'", 'at = 1']) {
    expect(() => db.prepare(`UPDATE account_controller SET ${column}`).run()).toThrow(/append-only/);
  }
  expect(() => db.prepare('DELETE FROM account_controller').run()).toThrow(/append-only/);
});

it('ne se remplace pas, et une ligne ne se glisse pas avant les autres', () => {
  insert('alice', 'created', 5);
  insert('alice', 'password');
  const replace = db.prepare(
    "INSERT OR REPLACE INTO account_controller (seq, account_id, reason, at) VALUES (?, 'marie', 'lifted', 0)",
  );
  for (const seq of [5, 6]) expect(() => replace.run(seq)).toThrow(/append-only/);
  expect(() => insert(null, 'lifted', 3)).toThrow(/append-only/);
  expect(db.prepare('SELECT seq, reason FROM account_controller ORDER BY seq').all()).toEqual([
    { seq: 5, reason: 'created' },
    { seq: 6, reason: 'password' },
  ]);
});

it('nomme un admin pour un contrôle, et aucun pour une reprise ou une levée', () => {
  for (const reason of ['created', 'password', 'email']) {
    expect(() => insert(null, reason)).toThrow(/CHECK/);
    expect(() => insert('marie', reason)).toThrow(/CHECK/);
    expect(insert('alice', reason).changes).toBe(1);
  }
  for (const reason of ['reclaimed', 'lifted']) {
    expect(() => insert('alice', reason)).toThrow(/CHECK/);
    expect(insert(null, reason).changes).toBe(1);
  }
  expect(() => insert('alice', 'autre')).toThrow(/CHECK/);
});
