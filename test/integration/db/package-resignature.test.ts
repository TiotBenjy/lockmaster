import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { APP_MIGRATIONS, migrateDatabase } from '#db/migrations.js';
import { applyMigrations } from '#system/sqlite-migrations.js';

// 0009_package_resignature (docs/05, docs/03 §3.4, SEC-25) : garanties tenues par la base même face à une écriture
// directe. Le contenu d'un paquet ne change que pour son artefact re-signé enregistré, et un RPM d'un dépôt qui
// re-signe n'entre dans un canal qu'avec cet artefact.

const ORIGINAL = 'a'.repeat(64);
const RESIGNED = 'b'.repeat(64);
const FOREIGN = 'c'.repeat(64);
const FINGERPRINT = '1'.repeat(40);
const NEXT_FINGERPRINT = '2'.repeat(40);

let db: Db;
const run = (sql: string, ...params: unknown[]) => db.prepare(sql).run(...params);

function insertArtifact(sha256: string, derivedFrom: string | null, format = 'rpm'): void {
  run(
    `INSERT INTO artifact (sha256, sha512, sha1, md5, size, format, created_at, derived_from)
     VALUES (?, 'a', 'b', 'c', 1, ?, 0, ?)`,
    sha256,
    format,
    derivedFrom,
  );
}

function insertKey(repoId: string, fingerprint: string): void {
  run(
    `INSERT INTO signing_key (id, kind, purpose, repo_id, fingerprint, public_key, state, created_at)
     VALUES (?, 'openpgp', 'repo', ?, ?, 'k', 'active', 0)`,
    `cle-${fingerprint.slice(0, 1)}`,
    repoId,
    fingerprint,
  );
}

function insertRepository(id: string, format: string, signMode: string): void {
  run(
    `INSERT INTO repository (id, name, format, distro, sign_mode, origin_label, created_at)
     VALUES (?, ?, ?, 'd', ?, ?, 0)`,
    id,
    id,
    format,
    signMode,
    id,
  );
  run('INSERT INTO channel (id, repo_id, name) VALUES (?, ?, ?)', `canal-${id}`, id, 'stable');
}

function insertPackage(id: string, repoId: string, artifact = ORIGINAL): void {
  run(
    `INSERT INTO package_version (id, repo_id, artifact, name, version, arch, metadata, state, origin, created_at, updated_at)
     VALUES (?, ?, ?, 'acme-app', '1.0-1', 'x86_64', '{}', 'received', 'upload', 0, 0)`,
    id,
    repoId,
    artifact,
  );
}

const request = (packageId = 'p', original = ORIGINAL) =>
  run('INSERT INTO package_resignature (package_id, original, requested_at) VALUES (?, ?, 1)', packageId, original);
const complete = (resigned = RESIGNED, packageId = 'p', fingerprint = FINGERPRINT) =>
  run(
    `UPDATE package_resignature SET resigned = ?, key_fingerprint = ?, completed_at = 2 WHERE package_id = ?`,
    resigned,
    fingerprint,
    packageId,
  );
const replaceArtifact = (sha256: string) => run("UPDATE package_version SET artifact = ? WHERE id = 'p'", sha256);
const enterChannel = (packageId = 'p', channelId = 'canal-rpm') =>
  run('INSERT INTO channel_entry (channel_id, package_id, added_at) VALUES (?, ?, 3)', channelId, packageId);

beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, 0);
  insertArtifact(ORIGINAL, null);
  insertArtifact(RESIGNED, ORIGINAL);
  insertArtifact(FOREIGN, null);
  insertRepository('rpm', 'rpm', 'resign');
  insertKey('rpm', FINGERPRINT);
  insertPackage('p', 'rpm');
});
afterEach(() => db.close());

describe('migration 0009', () => {
  it('s applique à une base au schéma 8, sans toucher aux paquets ni aux canaux', () => {
    const old = openDatabase(':memory:', { create: true });
    try {
      applyMigrations(old, APP_MIGRATIONS.slice(0, 8), 0);
      old.exec(`INSERT INTO repository (id, name, format, distro, origin_label, created_at) VALUES ('r', 'r', 'deb', 'd', 'o', 0);
        INSERT INTO artifact (sha256, sha512, sha1, md5, size, format, created_at) VALUES ('${ORIGINAL}', 'a', 'b', 'c', 1, 'deb', 0);
        INSERT INTO package_version (id, repo_id, artifact, name, version, arch, metadata, state, origin, created_at, updated_at)
          VALUES ('p', 'r', '${ORIGINAL}', 'hello', '1.0', 'amd64', '{}', 'received', 'upload', 0, 0);`);
      expect(applyMigrations(old, APP_MIGRATIONS.slice(0, 9), 0)).toEqual(['0009_package_resignature']);
      expect(old.prepare('SELECT id, artifact FROM package_version').all()).toEqual([{ id: 'p', artifact: ORIGINAL }]);
      expect(old.pragma('foreign_key_check')).toEqual([]);
      expect(old.pragma('integrity_check', { simple: true })).toBe('ok');
    } finally {
      old.close();
    }
  });
});

describe('contenu d un paquet', () => {
  it('ne change pas sans re-signature enregistrée', () => {
    expect(() => replaceArtifact(RESIGNED)).toThrow(/re-signed artifact/);
    request();
    expect(() => replaceArtifact(RESIGNED)).toThrow(/re-signed artifact/);
  });

  it('ne devient que l artefact re-signé enregistré pour ce paquet', () => {
    request();
    complete();
    expect(() => replaceArtifact(FOREIGN)).toThrow(/re-signed artifact/);
    replaceArtifact(RESIGNED);
    expect(() => replaceArtifact(ORIGINAL)).toThrow(/re-signed artifact/);
  });

  it('refuse un artefact qui ne dérive pas de l original', () => {
    request();
    expect(() => complete(FOREIGN)).toThrow(/derive from the original/);
  });
});

describe('nouvelle re-signature du même paquet, après une rotation de clé', () => {
  it('part du même original, sans sortir du canal ni changer le schéma', () => {
    const second = 'd'.repeat(64);
    insertArtifact(second, ORIGINAL);
    request();
    complete();
    replaceArtifact(RESIGNED);
    enterChannel();

    run('UPDATE package_resignature SET requested_at = 5');
    expect(() => replaceArtifact(second)).toThrow(/re-signed artifact/);
    insertKey('rpm', NEXT_FINGERPRINT);
    complete(second, 'p', NEXT_FINGERPRINT);
    replaceArtifact(second);

    expect(db.prepare('SELECT original, resigned FROM package_resignature').all()).toEqual([
      { original: ORIGINAL, resigned: second },
    ]);
    expect(db.prepare('SELECT package_id FROM channel_entry').all()).toEqual([{ package_id: 'p' }]);
  });
});

describe('package_resignature', () => {
  it('part du contenu du paquet, et garde cet original', () => {
    expect(() => request('p', FOREIGN)).toThrow(/original/);
    request();
    expect(() => run("UPDATE package_resignature SET original = ? WHERE package_id = 'p'", FOREIGN)).toThrow(
      /original/,
    );
  });

  it('n est achevée qu avec l artefact, la clé et la date, et jamais par l original lui-même', () => {
    request();
    expect(() => run('UPDATE package_resignature SET completed_at = 2')).toThrow(/CHECK/);
    expect(() => run('UPDATE package_resignature SET resigned = ?', RESIGNED)).toThrow(/signed by a repository key/);
    expect(() => complete(ORIGINAL)).toThrow(/derive from the original/);
    expect(() => complete()).not.toThrow();
  });
});

describe('re-signature achevée', () => {
  beforeEach(() => {
    request();
    complete();
    replaceArtifact(RESIGNED);
  });

  it('ne redevient pas vide, et n est remplacée par aucune autre ligne', () => {
    const undo = 'UPDATE package_resignature SET resigned = NULL, key_fingerprint = NULL, completed_at = NULL';
    expect(() => run(undo)).toThrow(/undone/);
    const replace = 'INSERT OR REPLACE INTO package_resignature (package_id, original, requested_at) VALUES (?, ?, 9)';
    expect(() => run(replace, 'p', RESIGNED)).toThrow(/requested once/);
  });

  it('ne se supprime pas tant que le paquet est dans un canal', () => {
    enterChannel();
    expect(() => run('DELETE FROM package_resignature')).toThrow(/cannot be deleted/);
    run('DELETE FROM channel_entry');
    expect(() => run('DELETE FROM package_resignature')).not.toThrow();
  });

  it('disparaît avec son paquet, qui ne se supprime pas lui-même d un canal', () => {
    enterChannel();
    expect(() => run("DELETE FROM package_version WHERE id = 'p'")).toThrow();
    run('DELETE FROM channel_entry');
    run("DELETE FROM package_version WHERE id = 'p'");
    expect(db.prepare('SELECT 1 FROM package_resignature').all()).toEqual([]);
  });

  it('une demande en attente ferme l entrée du canal', () => {
    run('UPDATE package_resignature SET requested_at = 5');
    expect(() => enterChannel()).toThrow(/re-signed/);
  });
});

describe('clé qui a signé', () => {
  it('est une clé de ce dépôt', () => {
    request();
    expect(() => complete(RESIGNED, 'p', NEXT_FINGERPRINT)).toThrow(/repository key/);
    insertRepository('autre', 'rpm', 'resign');
    insertKey('autre', NEXT_FINGERPRINT);
    expect(() => complete(RESIGNED, 'p', NEXT_FINGERPRINT)).toThrow(/repository key/);
  });

  it('une ligne ne naît pas achevée', () => {
    const insert = `INSERT INTO package_resignature (package_id, original, resigned, key_fingerprint, requested_at, completed_at)
      VALUES ('p', ?, ?, ?, 1, 2)`;
    expect(() => run(insert, ORIGINAL, RESIGNED, FINGERPRINT)).toThrow(/start pending/);
  });
});

describe('dépôt d un paquet', () => {
  it('ne change jamais : ses motifs, sa clé et son mode de signature en dépendent', () => {
    insertRepository('deb', 'deb', 'resign');
    const move = "UPDATE package_version SET repo_id = ? WHERE id = 'p'";
    expect(() => run(move, 'deb')).toThrow(/repository is immutable/);
    expect(() => run(move, 'rpm')).not.toThrow();
  });
});

describe('mode de signature d un dépôt rpm', () => {
  const setMode = (id: string, mode: string) => run('UPDATE repository SET sign_mode = ? WHERE id = ?', mode, id);

  it('ne change plus dès qu il a un paquet, dans un sens comme dans l autre', () => {
    expect(() => setMode('rpm', 'preserve')).toThrow(/cannot change its sign mode/);
    expect(() => run("UPDATE repository SET format = 'deb' WHERE id = 'rpm'")).toThrow(/cannot change its sign mode/);
    insertRepository('amont', 'rpm', 'preserve');
    expect(() => setMode('amont', 'resign')).not.toThrow();
    expect(() => setMode('amont', 'preserve')).not.toThrow();
    insertPackage('q', 'amont', FOREIGN);
    expect(() => setMode('amont', 'resign')).toThrow(/cannot change its sign mode/);
  });
});

describe('entrée dans un canal', () => {
  it('ne change pas de paquet une fois écrite', () => {
    insertRepository('deb', 'deb', 'resign');
    insertPackage('q', 'deb', FOREIGN);
    enterChannel('q', 'canal-deb');
    expect(() => run("UPDATE channel_entry SET package_id = 'p'")).toThrow(/immutable/);
  });

  it('refusée sans demande, pendant l attente, et tant que le paquet garde son original', () => {
    expect(() => enterChannel()).toThrow(/re-signed/);
    request();
    expect(() => enterChannel()).toThrow(/re-signed/);
    complete();
    expect(() => enterChannel()).toThrow(/re-signed/);
    replaceArtifact(RESIGNED);
    expect(() => enterChannel()).not.toThrow();
  });

  it('un artefact re-signé pour un autre paquet ne suffit pas', () => {
    request();
    complete();
    insertRepository('autre', 'rpm', 'resign');
    insertPackage('q', 'autre', RESIGNED);
    expect(() => enterChannel('q', 'canal-autre')).toThrow(/re-signed/);
  });

  it.each([
    ['deb', 'resign'],
    ['apk', 'preserve'],
  ])('un dépôt %s n est pas concerné', (format, signMode) => {
    insertRepository(format, format, signMode);
    insertPackage('q', format, FOREIGN);
    expect(() => enterChannel('q', `canal-${format}`)).not.toThrow();
  });
});
