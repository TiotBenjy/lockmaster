import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { APP_MIGRATIONS, migrateDatabase } from '#db/migrations.js';
import { applyMigrations } from '#system/sqlite-migrations.js';

// 0008_rematch : index des lectures par paquet, couples règle-vulnérabilité de chaque évaluation, état des
// aggravations, des séries d'échecs et des retraits automatiques du re-matching (docs/04 §5).

const BEFORE = 7;
const SHA = 'f'.repeat(64);

let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  applyMigrations(db, APP_MIGRATIONS.slice(0, BEFORE), 0);
  run(
    "INSERT INTO repository (id, name, format, distro, origin_label, created_at) VALUES ('r', 'r', 'deb', 'd', 'o', 0)",
  );
  run(
    `INSERT INTO artifact (sha256, sha512, sha1, md5, size, format, created_at) VALUES (?, 'a', 'b', 'c', 1, 'deb', 0)`,
    SHA,
  );
  run(
    `INSERT INTO package_version (id, repo_id, artifact, name, version, arch, metadata, state, origin, created_at, updated_at)
     VALUES ('p', 'r', ?, 'hello', '1.0', 'amd64', '{}', 'received', 'upload', 0, 0)`,
    SHA,
  );
  run(
    "INSERT INTO scan_run (id, package_id, scanner, status, summary, started_at) VALUES ('s', 'p', 'policy', 'pass', '{}', 1)",
  );
});
afterEach(() => db.close());

const run = (sql: string, ...params: unknown[]) => db.prepare(sql).run(...params);
const insertMatch = (ruleId: string, vulnId: string, verdict: string, certain: unknown) =>
  run(
    'INSERT INTO policy_match (scan_run_id, rule_id, vuln_id, verdict, certain) VALUES (?, ?, ?, ?, ?)',
    's',
    ruleId,
    vulnId,
    verdict,
    certain,
  );

describe('migration 0008 sur une base au schéma 7 remplie', () => {
  it('s applique, garde les données et reste intègre', () => {
    expect(applyMigrations(db, APP_MIGRATIONS.slice(0, BEFORE + 1), 0)).toEqual(['0008_rematch']);
    expect(db.prepare('SELECT id FROM scan_run').all()).toEqual([{ id: 's' }]);
    expect(db.pragma('foreign_key_check')).toEqual([]);
    expect(db.pragma('integrity_check', { simple: true })).toBe('ok');
  });

  it('indexe les lectures par paquet : aucun parcours complet de scan_run ni de finding', () => {
    migrateDatabase(db, 0);
    const plan = (sql: string) =>
      (db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all() as { detail: string }[]).map((row) => row.detail).join('\n');
    const latest =
      "SELECT id FROM scan_run WHERE package_id = 'p' AND scanner = 'policy' ORDER BY started_at DESC LIMIT 1";
    expect(plan(latest)).toContain('USING INDEX scan_run_package_scanner');
    expect(plan("SELECT vuln_id FROM finding WHERE scan_run_id = 's'")).toContain('USING INDEX finding_scan_run');
  });
});

describe('policy_match', () => {
  beforeEach(() => migrateDatabase(db, 0));

  it('garde un couple par règle et vulnérabilité, règle de paquet sous une vulnérabilité vide', () => {
    insertMatch('kev', 'CVE-2027-0001', 'block', 1);
    insertMatch('new-name', '', 'review', 0);
    expect(() => insertMatch('kev', 'CVE-2027-0001', 'review', 0)).toThrow(/UNIQUE|PRIMARY/);
  });

  it('refuse un verdict qui ne retiendrait pas le paquet, une certitude hors 0/1 et des identifiants trop longs', () => {
    expect(() => insertMatch('kev', 'CVE-1', 'warn', 1)).toThrow(/CHECK/);
    expect(() => insertMatch('kev', 'CVE-1', 'block', 2)).toThrow(/CHECK/);
    expect(() => insertMatch('x'.repeat(65), 'CVE-1', 'block', 1)).toThrow(/CHECK/);
    expect(() => insertMatch('kev', 'C'.repeat(129), 'block', 1)).toThrow(/CHECK/);
  });

  it('disparaît avec son évaluation', () => {
    insertMatch('kev', 'CVE-2027-0001', 'block', 1);
    run("DELETE FROM scan_run WHERE id = 's'");
    expect(db.prepare('SELECT count(*) AS n FROM policy_match').get()).toEqual({ n: 0 });
  });
});

describe('état du re-matching', () => {
  beforeEach(() => migrateDatabase(db, 0));

  it('une aggravation par paquet, verdict review ou block, couples en JSON', () => {
    const insert = (verdict: string, unaccepted: string) =>
      run(
        'INSERT INTO rematch_escalation (package_id, verdict, unaccepted, escalated_at) VALUES (?, ?, ?, 1)',
        'p',
        verdict,
        unaccepted,
      );
    expect(() => insert('warn', '[]')).toThrow(/CHECK/);
    expect(() => insert('block', 'pas du json')).toThrow(/CHECK/);
    insert('block', '[]');
    expect(() => insert('review', '[]')).toThrow(/UNIQUE|PRIMARY/);
  });

  it('une série d échecs par paquet, code borné', () => {
    const insert = (code: string) =>
      run('INSERT INTO rematch_failure (package_id, code, failed_at) VALUES (?, ?, 1)', 'p', code);
    expect(() => insert('')).toThrow(/CHECK/);
    expect(() => insert('X'.repeat(65))).toThrow(/CHECK/);
    insert('GRYPE_BAD_OUTPUT');
  });

  it('refuse un paquet inconnu', () => {
    expect(() => run("INSERT INTO rematch_failure (package_id, code, failed_at) VALUES ('inconnu', 'X', 1)")).toThrow(
      /FOREIGN KEY/,
    );
  });
});

describe('rematch_retirement', () => {
  beforeEach(() => migrateDatabase(db, 0));

  it('compte les retraits de la fenêtre par l index de la date, sans parcours complet', () => {
    const sql = 'SELECT count(*) FROM rematch_retirement WHERE retired_at > 0';
    const plan = (db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all() as { detail: string }[]).map((row) => row.detail);
    expect(plan.join('\n')).toContain('rematch_retirement_at');
  });

  it('survit à la suppression du paquet (aucune clé étrangère), identifiant borné', () => {
    const insert = (packageId: string) =>
      run('INSERT INTO rematch_retirement (package_id, retired_at) VALUES (?, 1)', packageId);
    insert('paquet-supprime-depuis');
    expect(() => insert('')).toThrow(/CHECK/);
    expect(() => insert('X'.repeat(65))).toThrow(/CHECK/);
    expect(db.pragma('foreign_key_check')).toEqual([]);
  });
});
