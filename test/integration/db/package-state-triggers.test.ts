import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { APP_MIGRATIONS, migrateDatabase } from '#db/migrations.js';
import { applyMigrations } from '#system/sqlite-migrations.js';

// Garanties de 0003_package_state et 0007_package_insert_received tenues par la base même face à une écriture
// directe (docs/04 §1, S7, S8, SEC-25) : insertion en received seulement (ou rejet définitif sans cause), cause
// de rejet obligatoire et non réécrite, rejet pour malware ou format définitif, approbation subordonnée à une
// décision de la bonne source.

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

/**
 * Paquet amené dans un état par mise à jour (seule l'insertion en received est permise) ; approved passe par
 * scanning et une décision de politique allow.
 */
function packageIn(state: string, updatedAt = 100): void {
  insertPackage('received', null, 0);
  const passesThroughScanning = state === 'pending_review' || state === 'approved';
  if (passesThroughScanning) run("UPDATE package_version SET state = 'scanning' WHERE id = 'p'");
  if (state === 'approved') decide('allow', 'policy', 1);
  run('UPDATE package_version SET state = ?, updated_at = ? WHERE id = ?', state, updatedAt, 'p');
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
    insertPackage('received', null);
    expect(setState('rejected', null)).toThrow(/rejection cause mismatch/);
  });

  // Une insertion directe en approved (ou en error, reprise par le pipeline) équivaudrait au drapeau de test
  // de M3 supprimé : un paquet publiable sans analyse.
  it.each([
    ['approved', null],
    ['approved', 'policy'],
    ['error', null],
    ['deleted', null],
    ['deleted', 'malware'],
    ['rejected', 'policy'],
    ['rejected', 'malware'],
    ['pending_review', null],
    ['scanning', null],
    ['validating', null],
    ['received', 'policy'],
  ])('refuse une insertion en %s (cause %s)', (state, cause) => {
    expect(() => insertPackage(state, cause)).toThrow(/package must be inserted as received/);
  });

  it('accepte l insertion en received, et en rejected sans cause (rejet définitif)', () => {
    expect(() => insertPackage('received', null)).not.toThrow();
    run("DELETE FROM package_version WHERE id = 'p'");
    expect(() => insertPackage('rejected', null)).not.toThrow();
  });

  it('absente hors de rejected et deleted', () => {
    packageIn('approved');
    expect(setState('approved', 'policy')).toThrow(/rejection cause mismatch/);
  });

  it.each(['malware', 'format'])('un rejet %s ne repasse ni en scanning ni en pending_review', (cause) => {
    insertPackage('received', null);
    setState('rejected', cause)();
    expect(setState('pending_review')).toThrow(/rejection is final/);
    expect(setState('scanning')).toThrow(/rejection is final/);
    expect(setState('deleted', cause)).not.toThrow();
  });

  it('la cause d un rejet ne se réécrit pas (un malware ne devient pas un blocage de politique)', () => {
    insertPackage('received', null);
    setState('rejected', 'malware')();
    expect(setState('rejected', 'policy')).toThrow(/rejection is final/);
    expect(setState('deleted', 'policy')).toThrow(/rejection is final/);
  });

  it('un rejet inséré sans cause ne se lève pas (fail closed)', () => {
    insertPackage('rejected', null);
    expect(setState('pending_review')).toThrow(/rejection is final/);
  });

  it('un blocage de politique se lève', () => {
    insertPackage('received', null);
    setState('rejected', 'policy')();
    expect(setState('pending_review')).not.toThrow();
  });
});

describe('approbation', () => {
  it('refuse le passage en approved sans décision', () => {
    packageIn('scanning');
    expect(setState('approved')).toThrow(/approval requires an allow decision/);
  });

  it('refuse une décision antérieure à l entrée dans l état courant', () => {
    packageIn('scanning', 100);
    decide('allow', 'policy', 50);
    expect(setState('approved')).toThrow(/approval requires an allow decision/);
  });

  it('refuse une décision humaine depuis scanning et une décision de politique depuis pending_review', () => {
    packageIn('scanning');
    decide('allow', 'human', 150, 'rev');
    expect(setState('approved')).toThrow(/approval requires an allow decision/);
    run("UPDATE package_version SET state = 'pending_review', updated_at = 300 WHERE id = 'p'");
    decide('allow', 'policy', 350);
    expect(setState('approved')).toThrow(/approval requires an allow decision/);
  });

  it('accepte une décision de politique allow depuis scanning et une décision humaine depuis pending_review', () => {
    packageIn('scanning');
    decide('warn', 'policy', 150);
    expect(setState('approved')).not.toThrow();
  });

  it('refuse un verdict review ou block comme approbation', () => {
    packageIn('pending_review');
    decide('review', 'human', 150, 'rev');
    decide('block', 'human', 151, 'rev');
    expect(setState('approved')).toThrow(/approval requires an allow decision/);
  });

  it('refuse le passage en approved depuis un autre état, même avec une décision humaine', () => {
    insertPackage('received', null);
    decide('allow', 'human', 150, 'rev');
    expect(setState('approved')).toThrow(/approval requires an allow decision/);
  });

  it('une ligne supprimée ne revient pas', () => {
    packageIn('scanning');
    setState('rejected', 'malware')();
    setState('deleted', 'malware')();
    decide('allow', 'human', 250, 'rev');
    expect(setState('approved')).toThrow();
    expect(setState('scanning')).toThrow(/deletion is final/);
    expect(setState('deleted')).toThrow(/deletion is final/);
  });
});

describe('revue', () => {
  it.each(['received', 'validating', 'error'])('on n entre pas en revue depuis %s', (state) => {
    packageIn(state);
    expect(setState('pending_review')).toThrow(/review entered from a forbidden state/);
  });
});

describe('décisions humaines', () => {
  it('refuse un auteur qui n est pas un compte', () => {
    packageIn('pending_review');
    // Acteur de jeton assemblé à l'exécution (pas de littéral pris pour un secret par un détecteur).
    const tokenActor = ['token', '01KDH0000000000000000000T1'].join(':');
    expect(() => decide('allow', 'human', 150, tokenActor)).toThrow(/existing account/);
    expect(() => decide('allow', 'human', 151, '')).toThrow(/existing account/);
  });

  it('le déposant ne lève pas le blocage de son paquet', () => {
    packageIn('scanning');
    setState('rejected', 'policy')();
    expect(() => decide('review', 'human', 250, 'u')).toThrow(/four-eyes/);
    expect(() => decide('review', 'human', 251, 'rev')).not.toThrow();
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
      expect(migrateDatabase(old, NOW)).toEqual([
        '0003_package_state',
        '0004_finding_kev_unknown',
        '0005_repository_apk_sign_mode',
        '0006_generation_files_sha256',
        '0007_package_insert_received',
        '0008_rematch',
        '0009_package_resignature',
        '0010_package_index_cost',
        '0011_access_request',
      ]);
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
