import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { APP_MIGRATIONS, migrateDatabase } from '#db/migrations.js';
import { applyMigrations } from '#system/sqlite-migrations.js';

// Demandes à 4 yeux (docs/05 access_request, SEC-18) : la base refuse elle-même ce que le service refuse déjà,
// pour qu'une écriture directe ou un défaut du service ne suffise pas à s'approuver soi-même.

const DAY = 86_400_000;
let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, 0);
  for (const id of ['alice', 'bob']) {
    db.prepare(
      "INSERT INTO account (id, username, password_hash, auth_source, created_at) VALUES (?, ?, 'x', 'local', 0)",
    ).run(id, id);
  }
});
afterEach(() => db.close());

interface Row {
  id: string;
  change: string;
  mode: string;
  requested_at: number;
  apply_after: number | null;
  expires_at: number;
  state: string;
  decided_by: string | null;
  decided_at: number | null;
}

function insert(patch: Partial<Row> = {}): void {
  const row: Row = {
    id: 'r1',
    change: '{"kind":"member.add"}',
    mode: 'approval',
    requested_at: 0,
    apply_after: null,
    expires_at: 7 * DAY,
    state: 'pending',
    decided_by: null,
    decided_at: null,
    ...patch,
  };
  db.prepare(
    `INSERT INTO access_request (id, change, summary, state_digest, mode, requested_by, requested_at, apply_after,
       expires_at, state, decided_by, decided_at)
     VALUES (@id, @change, '{}', '${'a'.repeat(64)}', @mode, 'alice', @requested_at, @apply_after, @expires_at,
       @state, @decided_by, @decided_at)`,
  ).run(row);
}

const delayed = { mode: 'delay', apply_after: DAY };
const close = (state: string, by: string | null, at = 1) =>
  db.prepare("UPDATE access_request SET state = ?, decided_by = ?, decided_at = ? WHERE id = 'r1'").run(state, by, at);

describe('création', () => {
  it('naît en attente, sans décision', () => {
    expect(() => insert({ state: 'applied', decided_by: 'bob', decided_at: 1 })).toThrow(/pending/);
    expect(() => insert()).not.toThrow();
  });

  it('impose 24 heures au moins au mode différé, et aucun délai au mode approbation', () => {
    expect(() => insert({ mode: 'delay', apply_after: DAY - 1 })).toThrow(/CHECK/);
    expect(() => insert({ mode: 'delay', apply_after: null })).toThrow(/CHECK/);
    expect(() => insert({ apply_after: DAY })).toThrow(/CHECK/);
    expect(() => insert(delayed)).not.toThrow();
  });

  it("n'admet qu'une demande en attente par changement", () => {
    insert();
    expect(() => insert({ id: 'r2' })).toThrow(/UNIQUE/);
    close('rejected', 'bob');
    expect(() => insert({ id: 'r2' })).not.toThrow();
  });
});

describe('décision', () => {
  it('refuse que le demandeur applique sa demande, ou que personne ne signe', () => {
    insert();
    expect(() => close('applied', 'alice')).toThrow(/CHECK/);
    expect(() => close('applied', null)).toThrow(/CHECK/);
    expect(() => close('rejected', 'alice')).toThrow(/CHECK/);
    expect(close('applied', 'bob').changes).toBe(1);
  });

  it("n'applique seule une demande différée qu'après son délai", () => {
    insert(delayed);
    expect(() => close('applied', null, DAY - 1)).toThrow(/CHECK/);
    expect(() => close('applied', 'alice', DAY)).toThrow(/CHECK/);
    expect(close('applied', null, DAY).changes).toBe(1);
  });

  it("refuse une application après l'expiration", () => {
    insert();
    expect(() => close('applied', 'bob', 7 * DAY)).toThrow(/CHECK/);
    expect(close('expired', null, 7 * DAY).changes).toBe(1);
  });

  it('est définitive ; le contenu est immuable et la demande ne se supprime pas', () => {
    insert();
    for (const column of ['change', 'summary', 'state_digest', 'requested_by', 'expires_at']) {
      const value = column === 'requested_by' ? 'bob' : '"{}"';
      expect(() => db.prepare(`UPDATE access_request SET ${column} = ?`).run(value)).toThrow(/immutable|CHECK/);
    }
    close('rejected', 'bob');
    expect(() => close('applied', 'bob')).toThrow(/final/);
    expect(() => db.prepare('DELETE FROM access_request').run()).toThrow(/append-only/);
  });
});

it("s'applique sur une base au schéma précédent déjà remplie", () => {
  const old = openDatabase(':memory:', { create: true });
  try {
    const index = APP_MIGRATIONS.findIndex((migration) => migration.name === 'access_request');
    applyMigrations(old, APP_MIGRATIONS.slice(0, index), 0);
    old
      .prepare(
        "INSERT INTO account (id, username, password_hash, auth_source, created_at) VALUES ('a', 'a', 'x', 'local', 0)",
      )
      .run();
    migrateDatabase(old, 0);
    expect(old.prepare('SELECT id, created_by, password_set_by, disabled_by_host FROM account').all()).toEqual([
      { id: 'a', created_by: null, password_set_by: null, disabled_by_host: 0 },
    ]);
    expect(old.pragma('foreign_key_check')).toEqual([]);
    expect(old.pragma('integrity_check', { simple: true })).toBe('ok');
  } finally {
    old.close();
  }
});
