import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { APP_MIGRATIONS, migrateDatabase } from '#db/migrations.js';
import { applyMigrations } from '#system/sqlite-migrations.js';

// 0006_generation_files_sha256 : empreinte des fichiers signés d'une génération. Une génération construite
// avant la migration garde NULL : son staging ne peut pas être comparé, elle sera reconstruite.

const BEFORE = 5;
const DIGEST = 'a1'.repeat(32);

let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  applyMigrations(db, APP_MIGRATIONS.slice(0, BEFORE), 0);
  run(
    "INSERT INTO repository (id, name, format, distro, origin_label, created_at) VALUES ('r', 'r', 'deb', 'd', 'o', 0)",
  );
  run("INSERT INTO channel (id, repo_id, name) VALUES ('c', 'r', 'stable')");
  run(
    `INSERT INTO generation (channel_id, number, created_at, key_fingerprint, package_count, manifest_sha256, state)
     VALUES ('c', 1, 42, 'f', 3, 'm', 'active')`,
  );
});
afterEach(() => db.close());

const run = (sql: string, ...params: unknown[]) => db.prepare(sql).run(...params);

describe('migration 0006 sur une base au schéma 5 remplie', () => {
  it('garde les générations existantes, sans empreinte', () => {
    expect(migrateDatabase(db, 0)[0]).toBe('0006_generation_files_sha256');
    expect(db.prepare('SELECT * FROM generation').all()).toEqual([
      {
        channel_id: 'c',
        number: 1,
        created_at: 42,
        key_fingerprint: 'f',
        package_count: 3,
        manifest_sha256: 'm',
        state: 'active',
        files_sha256: null,
      },
    ]);
    expect(db.pragma('foreign_key_check')).toEqual([]);
    expect(db.pragma('integrity_check', { simple: true })).toBe('ok');
  });

  it("n'accepte qu'un SHA-256 en hexadécimal minuscule", () => {
    migrateDatabase(db, 0);
    const setDigest = (value: unknown) => run('UPDATE generation SET files_sha256 = ?', value);
    for (const invalid of [
      '',
      DIGEST.slice(1),
      `${DIGEST}a`,
      DIGEST.toUpperCase(),
      'g'.repeat(64),
      Buffer.from(DIGEST),
    ]) {
      expect(() => setDigest(invalid)).toThrow(/CHECK/);
    }
    expect(() => setDigest(DIGEST)).not.toThrow();
  });
});
