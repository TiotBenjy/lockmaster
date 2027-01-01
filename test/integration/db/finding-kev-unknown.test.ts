import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { APP_MIGRATIONS, migrateDatabase } from '#db/migrations.js';
import { applyMigrations } from '#system/sqlite-migrations.js';

// 0004_finding_kev_unknown : l'appartenance au catalogue KEV d'un constat peut être inconnue (catalogue
// jamais chargé ou périmé). Elle est gardée telle quelle (NULL), jamais ramenée à « non » : une règle in_kev
// réévaluée depuis la base irait sinon à `allow` (docs/04 §3).

let db: Db;

function seed(target: Db): void {
  const exec = (sql: string, ...params: unknown[]) => target.prepare(sql).run(...params);
  exec("INSERT INTO account (id, username, password_hash, auth_source, created_at) VALUES ('u', 'u', 'x', 'local', 0)");
  exec(
    "INSERT INTO repository (id, name, format, distro, origin_label, created_at) VALUES ('r', 'debian-12', 'deb', 'd', 'o', 0)",
  );
  exec(
    "INSERT INTO artifact (sha256, sha512, sha1, md5, size, format, created_at) VALUES (?, 'a', 'b', 'c', 1, 'deb', 0)",
    'f'.repeat(64),
  );
  exec(
    `INSERT INTO package_version (id, repo_id, artifact, name, version, arch, metadata, state, origin, uploaded_by, created_at, updated_at)
     VALUES ('p', 'r', ?, 'hello', '1.0', 'amd64', '{}', 'received', 'upload', 'u', 0, 0)`,
    'f'.repeat(64),
  );
  exec("INSERT INTO scan_run (id, package_id, scanner, status, started_at) VALUES ('s', 'p', 'grype', 'pass', 0)");
}

function insertFinding(target: Db, vulnId: string, inKev: number | null): void {
  target
    .prepare(
      `INSERT INTO finding (scan_run_id, package_id, vuln_id, severity, in_kev, first_seen)
       VALUES ('s', 'p', ?, 'high', ?, 0)`,
    )
    .run(vulnId, inKev);
}

function inKevOf(vulnId: string): unknown {
  return (db.prepare('SELECT in_kev FROM finding WHERE vuln_id = ?').get(vulnId) as { in_kev: unknown }).in_kev;
}

beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
});
afterEach(() => db.close());

describe('finding.in_kev', () => {
  it('garde un fait inconnu (NULL) tel quel', () => {
    migrateDatabase(db, 0);
    seed(db);
    insertFinding(db, 'CVE-2026-0001', null);
    expect(inKevOf('CVE-2026-0001')).toBeNull();
  });

  it('n accepte que 0, 1 ou NULL', () => {
    migrateDatabase(db, 0);
    seed(db);
    expect(() => insertFinding(db, 'CVE-2026-0002', 2)).toThrow();
  });

  it('conserve les constats existants et leurs index à la migration', () => {
    applyMigrations(db, APP_MIGRATIONS.slice(0, 3), 0);
    seed(db);
    insertFinding(db, 'CVE-2026-0003', 1);
    insertFinding(db, 'CVE-2026-0004', 0);
    applyMigrations(db, APP_MIGRATIONS.slice(0, 4), 0);
    expect(inKevOf('CVE-2026-0003')).toBe(1);
    expect(inKevOf('CVE-2026-0004')).toBe(0);
    const indexes = db.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'finding'").all();
    expect(indexes.map((row) => (row as { name: string }).name).sort()).toEqual(['finding_pkg', 'finding_vuln']);
  });
});
