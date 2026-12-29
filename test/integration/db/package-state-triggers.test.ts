import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { APP_MIGRATIONS, migrateDatabase } from '#db/migrations.js';
import { applyMigrations } from '#system/sqlite-migrations.js';

// Garanties de 0003_package_state tenues par la base même face à une écriture directe (docs/04 §1,
// S7, S8, SEC-25) : cause de rejet obligatoire et non réécrite, rejet pour malware ou format définitif,
// approbation subordonnée à une décision de la bonne source.

const NOW = 1_800_000_000_000;
let db: Db;

const run = (sql: string, ...params: unknown[]) => db.prepare(sql).run(...params);

function seed(target: Db): void {
  const exec = (sql: string, ...params: unknown[]) => target.prepare(sql).run(...params);
  exec("INSERT INTO account (id, username, password_hash, auth_source, created_at) VALUES ('u', 'u', 'x', 'local', 0)");
  exec(
    "INSERT INTO account (id, username, password_hash, auth_source, created_at) VALUES ('rev', 'rev', 'x', 'local', 0)",
  );
  exec(
    "INSERT INTO repository (id, name, format, distro, origin_label, created_at) VALUES ('r', 'debian-12', 'deb', 'd', 'o', 0)",
  );
  exec(
    "INSERT INTO artifact (sha256, sha512, sha1, md5, size, format, created_at) VALUES (?, 'a', 'b', 'c', 1, 'deb', 0)",
    'f'.repeat(64),
  );
}

function insertPackage(state: string, rejection: string | null, updatedAt = 100): void {
  run(
    `INSERT INTO package_version (id, repo_id, artifact, name, version, arch, metadata, state, rejection, origin, uploaded_by, created_at, updated_at)
     VALUES ('p', 'r', ?, 'hello', '1.0', 'amd64', '{}', ?, ?, 'upload', 'u', 0, ?)`,
    'f'.repeat(64),
    state,
    rejection,
    updatedAt,
  );
}

function decide(verdict: string, source: string, at: number, actor: string | null = null): void {
  const reason = source === 'human' ? 'justification de plus de vingt caractères' : 'politique';
  run(
    'INSERT INTO decision (id, package_id, verdict, source, actor, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    `d-${verdict}-${source}-${at}`,
    'p',
    verdict,
    source,
    actor,
    reason,
    at,
  );
}

const setState =
  (state: string, rejection: string | null = null) =>
  () =>
    run('UPDATE package_version SET state = ?, rejection = ?, updated_at = 200 WHERE id = ?', state, rejection, 'p');

beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, NOW);
  seed(db);
});
afterEach(() => db.close());

describe('cause du rejet', () => {
  it('obligatoire pour entrer dans l état rejected', () => {
    insertPackage('scanning', null);
    expect(setState('rejected', null)).toThrow(/rejection cause mismatch/);
  });

  it('absente hors de rejected et deleted', () => {
    expect(() => insertPackage('approved', 'policy')).toThrow(/rejection cause mismatch/);
  });

  it.each(['malware', 'format'])('un rejet %s ne repasse ni en scanning ni en pending_review', (cause) => {
    insertPackage('rejected', cause);
    expect(setState('pending_review')).toThrow(/rejection is final/);
    expect(setState('scanning')).toThrow(/rejection is final/);
    expect(setState('deleted', cause)).not.toThrow();
  });

  it('la cause d un rejet ne se réécrit pas (un malware ne devient pas un blocage de politique)', () => {
    insertPackage('rejected', 'malware');
    expect(setState('rejected', 'policy')).toThrow(/rejection is final/);
    expect(setState('deleted', 'policy')).toThrow(/rejection is final/);
  });

  it('un rejet inséré sans cause ne se lève pas (fail closed)', () => {
    insertPackage('rejected', null);
    expect(setState('pending_review')).toThrow(/rejection is final/);
  });

  it('un blocage de politique se lève', () => {
    insertPackage('rejected', 'policy');
    expect(setState('pending_review')).not.toThrow();
  });
});

describe('approbation', () => {
  it('refuse le passage en approved sans décision', () => {
    insertPackage('scanning', null);
    expect(setState('approved')).toThrow(/approval requires an allow decision/);
  });

  it('refuse une décision antérieure à l entrée dans l état courant', () => {
    insertPackage('scanning', null, 100);
    decide('allow', 'policy', 50);
    expect(setState('approved')).toThrow(/approval requires an allow decision/);
  });

  it('refuse une décision humaine depuis scanning et une décision de politique depuis pending_review', () => {
    insertPackage('scanning', null);
    decide('allow', 'human', 150, 'rev');
    expect(setState('approved')).toThrow(/approval requires an allow decision/);
    run("UPDATE package_version SET state = 'pending_review', updated_at = 300 WHERE id = 'p'");
    decide('allow', 'policy', 350);
    expect(setState('approved')).toThrow(/approval requires an allow decision/);
  });

  it('accepte une décision de politique allow depuis scanning et une décision humaine depuis pending_review', () => {
    insertPackage('scanning', null);
    decide('warn', 'policy', 150);
    expect(setState('approved')).not.toThrow();
  });

  it('refuse un verdict review ou block comme approbation', () => {
    insertPackage('pending_review', null);
    decide('review', 'human', 150, 'rev');
    decide('block', 'human', 151, 'rev');
    expect(setState('approved')).toThrow(/approval requires an allow decision/);
  });
});

describe('migration 0003 sur une base au schéma 2 remplie', () => {
  it('s applique sans rompre les données ni les clés étrangères', () => {
    const old = openDatabase(':memory:', { create: true });
    try {
      applyMigrations(old, APP_MIGRATIONS.slice(0, 2), NOW);
      seed(old);
      old
        .prepare(
          `INSERT INTO package_version (id, repo_id, artifact, name, version, arch, metadata, state, origin, uploaded_by, created_at, updated_at)
           VALUES ('p', 'r', ?, 'hello', '1.0', 'amd64', '{}', 'received', 'upload', 'u', 0, 0)`,
        )
        .run('f'.repeat(64));
      expect(migrateDatabase(old, NOW)).toEqual(['0003_package_state']);
      expect(old.pragma('integrity_check', { simple: true })).toBe('ok');
      expect(old.pragma('foreign_key_check')).toEqual([]);
      expect(old.prepare('SELECT state, rejection, validation_started_at FROM package_version').all()).toEqual([
        { state: 'received', rejection: null, validation_started_at: null },
      ]);
    } finally {
      old.close();
    }
  });
});
