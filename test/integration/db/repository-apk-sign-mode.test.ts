import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { APP_MIGRATIONS, migrateDatabase } from '#db/migrations.js';
import { applyMigrations } from '#system/sqlite-migrations.js';

// 0005_repository_apk_sign_mode : un dépôt apk est toujours en mode `preserve` (ADR-0017, décision 4). La
// contrainte tient dans la base, même face à une écriture directe ; les dépôts existants et ce qui les
// référence survivent à la reconstruction de la table.

const BEFORE = 4;

let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
});
afterEach(() => db.close());

const run = (sql: string, ...params: unknown[]) => db.prepare(sql).run(...params);

function insertRepository(name: string, format: string, signMode: string): void {
  run(
    `INSERT INTO repository (id, name, format, distro, sign_mode, allowed_names, origin_label, require_auth, created_at)
     VALUES (?, ?, ?, 'd', ?, '["acme-*"]', ?, 0, 42)`,
    name,
    name,
    format,
    signMode,
    `origin-${name}`,
  );
}

const signModeOf = (name: string) =>
  (db.prepare('SELECT sign_mode FROM repository WHERE name = ?').get(name) as { sign_mode: string }).sign_mode;

describe('mode de signature des dépôts apk', () => {
  it('refuse resign à la création et à la modification', () => {
    migrateDatabase(db, 0);
    expect(() => insertRepository('alpine-3.20', 'apk', 'resign')).toThrow(/CHECK/);
    insertRepository('alpine-3.20', 'apk', 'preserve');
    expect(() => run("UPDATE repository SET sign_mode = 'resign' WHERE name = 'alpine-3.20'")).toThrow(/CHECK/);
  });

  it('refuse le mode par défaut (resign) laissé implicite pour un dépôt apk', () => {
    migrateDatabase(db, 0);
    const implicit = () =>
      run(
        "INSERT INTO repository (id, name, format, distro, origin_label, created_at) VALUES ('a', 'a', 'apk', 'd', 'o', 0)",
      );
    expect(implicit).toThrow(/CHECK/);
  });

  it('laisse les deux modes aux dépôts deb et rpm', () => {
    migrateDatabase(db, 0);
    insertRepository('rocky-9', 'rpm', 'resign');
    insertRepository('rocky-10', 'rpm', 'preserve');
    insertRepository('debian-12', 'deb', 'resign');
    expect(signModeOf('rocky-9')).toBe('resign');
    expect(signModeOf('rocky-10')).toBe('preserve');
  });
});

describe('migration 0005 sur une base au schéma 4 remplie', () => {
  function seedBefore(): void {
    applyMigrations(db, APP_MIGRATIONS.slice(0, BEFORE), 0);
    insertRepository('debian-12', 'deb', 'resign');
    insertRepository('rocky-9', 'rpm', 'preserve');
    insertRepository('alpine-3.20', 'apk', 'resign');
    run("INSERT INTO repo_arch (repo_id, arch) VALUES ('debian-12', 'amd64')");
    run("INSERT INTO channel (id, repo_id, name) VALUES ('c', 'debian-12', 'stable')");
    run(
      `INSERT INTO signing_key (id, kind, repo_id, fingerprint, public_key, state, created_at)
       VALUES ('k', 'openpgp', 'debian-12', 'f', 'p', 'active', 0)`,
    );
    run("UPDATE repository SET signing_key_id = 'k' WHERE id = 'debian-12'");
  }

  it('garde les dépôts tels quels et ramène un dépôt apk à preserve', () => {
    seedBefore();
    const before = db.prepare("SELECT * FROM repository WHERE format <> 'apk' ORDER BY id").all();
    expect(migrateDatabase(db, 0)[0]).toBe('0005_repository_apk_sign_mode');
    expect(db.prepare("SELECT * FROM repository WHERE format <> 'apk' ORDER BY id").all()).toEqual(before);
    expect(signModeOf('alpine-3.20')).toBe('preserve');
  });

  it('garde les lignes qui référencent un dépôt, leurs clés étrangères et la suppression en cascade', () => {
    seedBefore();
    migrateDatabase(db, 0);
    const count = (table: string) => (db.prepare(`SELECT count(*) AS n FROM ${table}`).get() as { n: number }).n;
    expect(count('channel')).toBe(1);
    expect(count('repo_arch')).toBe(1);
    expect(db.pragma('foreign_keys', { simple: true })).toBe(1);
    expect(db.pragma('foreign_key_check')).toEqual([]);
    expect(db.pragma('integrity_check', { simple: true })).toBe('ok');
    expect(() => run("INSERT INTO channel (id, repo_id, name) VALUES ('x', 'inconnu', 'stable')")).toThrow(/FOREIGN/);
    run("UPDATE repository SET signing_key_id = NULL WHERE id = 'debian-12'");
    run("DELETE FROM signing_key WHERE id = 'k'");
    run("DELETE FROM repository WHERE id = 'debian-12'");
    expect(count('channel')).toBe(0);
    expect(count('repo_arch')).toBe(0);
  });
});
