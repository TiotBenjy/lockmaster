import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, databasePath, openDatabase } from '../../src/db/connection.js';
import { migrateDatabase } from '../../src/db/migrations.js';
import { AUDIT_GENESIS, auditHash } from '../../src/domain/audit.js';

// SEC-21 (piège A7) : l'audit, ses points de contrôle et les décisions sont en ajout seul. Aucune requête
// ne modifie, ne supprime ni ne remplace une ligne existante, et la ligne d'origine reste intacte. La base
// est ouverte comme par l'application (openDatabase, pragmas et migrations).

const NOW = 1_800_000_000_000;
let dir: string;
let db: Db;

const run = (sql: string, ...params: unknown[]) => db.prepare(sql).run(...params);
const FIRST_HASH = auditHash({
  prevHash: AUDIT_GENESIS,
  seq: 1,
  at: NOW,
  actor: 'system',
  ip: null,
  action: 'system.init',
  target: null,
  details: '{}',
});

function seed(): void {
  run(
    "INSERT INTO audit_event (seq, at, actor, action, details, prev_hash, hash) VALUES (1, ?, 'system', 'system.init', '{}', ?, ?)",
    NOW,
    AUDIT_GENESIS,
    FIRST_HASH,
  );
  run(
    `INSERT INTO signing_key (id, kind, purpose, fingerprint, public_key, state, created_at)
     VALUES ('KAUDIT', 'openpgp', 'audit', ?, 'publique', 'active', 0)`,
    'a'.repeat(40),
  );
  run(
    "INSERT INTO audit_checkpoint (seq, hash, signature, at, key_id) VALUES (1, ?, 'signature', ?, 'KAUDIT')",
    FIRST_HASH,
    NOW,
  );
  run("INSERT INTO account (id, username, password_hash, auth_source, created_at) VALUES ('u', 'u', 'x', 'local', 0)");
  run(
    "INSERT INTO repository (id, name, format, distro, origin_label, created_at) VALUES ('r', 'debian-12', 'deb', 'd', 'o', 0)",
  );
  run(
    "INSERT INTO artifact (sha256, sha512, sha1, md5, size, format, created_at) VALUES (?, 'a', 'b', 'c', 1, 'deb', 0)",
    'f'.repeat(64),
  );
  run(
    `INSERT INTO package_version (id, repo_id, artifact, name, version, arch, metadata, state, origin, uploaded_by, created_at, updated_at)
     VALUES ('p', 'r', ?, 'hello', '1.0', 'amd64', '{}', 'rejected', 'upload', 'u', 0, 0)`,
    'f'.repeat(64),
  );
  run(
    "INSERT INTO decision (id, package_id, verdict, source, rule_id, reason, created_at) VALUES ('d1', 'p', 'block', 'policy', 'kev', 'KEV', 0)",
  );
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'lkm-sec21-'));
  db = openDatabase(databasePath(dir), { create: true });
  migrateDatabase(db, NOW);
  seed();
});
afterEach(() => {
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

const snapshot = () => ({
  event: db.prepare('SELECT * FROM audit_event').all(),
  checkpoint: db.prepare('SELECT * FROM audit_checkpoint').all(),
  decision: db.prepare('SELECT * FROM decision').all(),
});

const REFUSED = /append-only|audit chain mismatch|audit checkpoint mismatch/;

describe('SEC-21 : audit, points de contrôle et décisions en ajout seul', () => {
  it.each([
    ['UPDATE audit_event', "UPDATE audit_event SET actor = 'mallory' WHERE seq = 1"],
    ['DELETE audit_event', 'DELETE FROM audit_event WHERE seq = 1'],
    ['UPDATE audit_checkpoint', "UPDATE audit_checkpoint SET signature = 'forgée' WHERE seq = 1"],
    ['DELETE audit_checkpoint', 'DELETE FROM audit_checkpoint WHERE seq = 1'],
    ['UPDATE decision', "UPDATE decision SET verdict = 'allow' WHERE id = 'd1'"],
    ['DELETE decision', "DELETE FROM decision WHERE id = 'd1'"],
  ])('%s est refusé et la ligne reste intacte', (_label, sql) => {
    const before = snapshot();
    expect(() => run(sql)).toThrow(/append-only/);
    expect(snapshot()).toEqual(before);
  });

  describe.each(['INSERT OR REPLACE', 'REPLACE'])('%s', (verb) => {
    it("est refusé sur audit_event, ligne d'origine inchangée", () => {
      const before = snapshot();
      expect(() =>
        run(
          `${verb} INTO audit_event (seq, at, actor, action, details, prev_hash, hash) VALUES (1, ?, 'mallory', 'system.init', '{}', ?, ?)`,
          NOW,
          AUDIT_GENESIS,
          FIRST_HASH,
        ),
      ).toThrow(REFUSED);
      expect(snapshot()).toEqual(before);
    });

    it("est refusé sur audit_checkpoint, ligne d'origine inchangée", () => {
      const before = snapshot();
      expect(() =>
        run(
          `${verb} INTO audit_checkpoint (seq, hash, signature, at, key_id) VALUES (1, ?, 'forgée', ?, 'KAUDIT')`,
          FIRST_HASH,
          NOW,
        ),
      ).toThrow(REFUSED);
      expect(snapshot()).toEqual(before);
    });

    it("est refusé sur decision (block ne devient pas allow), ligne d'origine inchangée", () => {
      const before = snapshot();
      expect(() =>
        run(
          `${verb} INTO decision (id, package_id, verdict, source, rule_id, reason, created_at) VALUES ('d1', 'p', 'allow', 'policy', 'x', 'x', 1)`,
        ),
      ).toThrow(/append-only/);
      expect(snapshot()).toEqual(before);
    });
  });

  it('même purge autorisée, ni les points de contrôle ni les décisions ne se suppriment', () => {
    db.prepare("INSERT INTO setting (key, value, updated_at) VALUES ('audit.purge_in_progress', '1', 0)").run();
    const before = snapshot();
    expect(() => run('DELETE FROM audit_checkpoint')).toThrow(/append-only/);
    expect(() => run('DELETE FROM decision')).toThrow(/append-only/);
    expect(snapshot()).toEqual(before);
  });
});

describe('SEC-21 : la purge ne retire que les plus anciennes entrées couvertes par un point de contrôle', () => {
  const hashes = [FIRST_HASH];

  /** Ajoute les entrées 2..last, chaînées à la suite de l'entrée 1 du jeu de départ. */
  function extend(last: number): void {
    for (let seq = hashes.length + 1; seq <= last; seq++) {
      const prevHash = hashes[seq - 2] ?? AUDIT_GENESIS;
      const fields = { seq, at: NOW, actor: 'system', ip: null, action: 'test.event', target: null, details: '{}' };
      const hash = auditHash({ ...fields, prevHash });
      run(
        `INSERT INTO audit_event (seq, at, actor, action, details, prev_hash, hash)
         VALUES (?, ?, 'system', 'test.event', '{}', ?, ?)`,
        seq,
        NOW,
        prevHash,
        hash,
      );
      hashes.push(hash);
    }
  }

  const checkpointAt = (seq: number) =>
    run(
      "INSERT INTO audit_checkpoint (seq, hash, signature, at, key_id) VALUES (?, ?, 'signature', ?, 'KAUDIT')",
      seq,
      hashes[seq - 1],
      NOW,
    );
  const seqs = () =>
    (db.prepare('SELECT seq FROM audit_event ORDER BY seq').all() as { seq: number }[]).map((r) => r.seq);

  beforeEach(() => {
    hashes.length = 1;
    extend(4);
    checkpointAt(2);
    run("INSERT INTO setting (key, value, updated_at) VALUES ('audit.purge_in_progress', '1', 0)");
  });

  it('refuse de tronquer la fin de la chaîne, puis de la réécrire', () => {
    expect(() => run('DELETE FROM audit_event WHERE seq >= 4')).toThrow(/append-only/);
    expect(seqs()).toEqual([1, 2, 3, 4]);
  });

  it("refuse de purger une entrée qui n'est pas la plus ancienne", () => {
    expect(() => run('DELETE FROM audit_event WHERE seq = 2')).toThrow(/append-only/);
    expect(seqs()).toEqual([1, 2, 3, 4]);
  });

  it("refuse de purger l'entrée la plus ancienne si aucun point de contrôle ne la couvre", () => {
    expect(() => run('DELETE FROM audit_event WHERE seq <= 2')).not.toThrow();
    expect(() => run('DELETE FROM audit_event WHERE seq = 3')).toThrow(/append-only/);
    expect(seqs()).toEqual([3, 4]);
  });

  it('aucun numéro réutilisé : une purge complète exige un point de contrôle sur la tête', () => {
    expect(() => run('DELETE FROM audit_event')).toThrow(/append-only/);
    checkpointAt(4);
    expect(() => run('DELETE FROM audit_event')).not.toThrow();
    expect(seqs()).toEqual([]);
    const reuse = (seq: number, prevHash: string) =>
      run(
        `INSERT INTO audit_event (seq, at, actor, action, details, prev_hash, hash)
         VALUES (?, ?, 'mallory', 'test.event', '{}', ?, ?)`,
        seq,
        NOW,
        prevHash,
        'e'.repeat(64),
      );
    expect(() => reuse(1, AUDIT_GENESIS)).toThrow(/audit chain mismatch/);
    expect(() => reuse(4, hashes[2] ?? '')).toThrow(/audit chain mismatch/);
    expect(() => reuse(5, hashes[3] ?? '')).not.toThrow();
  });
});
