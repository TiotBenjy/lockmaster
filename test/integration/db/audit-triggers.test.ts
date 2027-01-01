import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { APP_MIGRATIONS, migrateDatabase } from '#db/migrations.js';
import type { AuditEventTable } from '#db/schema.js';
import { AUDIT_GENESIS, auditHash, canonicalDetails, validateAuditEvent } from '#domain/audit.js';
import { applyMigrations } from '#system/sqlite-migrations.js';

// Migration 0002 (docs/05, SEC-21) : la base impose le chaînage de l'audit (numéro suivant, hachage
// précédent) et l'immuabilité des points de contrôle, liés à une clé d'audit connue.

const NOW = 1_800_000_000_000;
let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, NOW);
});
afterEach(() => db.close());

const run = (sql: string, ...params: unknown[]) => db.prepare(sql).run(...params);

/** `seq` nul : ligne invalide que la base doit refuser. */
interface Row extends Pick<AuditEventTable, 'prev_hash' | 'hash'> {
  seq: number | null;
}

function row(seq: number, prevHash: string): Row {
  const fields = { seq, at: NOW, actor: 'system', ip: null, action: 'test.event', target: null, details: '{}' };
  return { seq, prev_hash: prevHash, hash: auditHash({ ...fields, prevHash }) };
}

function insert(entry: Row, verb = 'INSERT'): void {
  run(
    `${verb} INTO audit_event (seq, at, actor, ip, action, target, details, prev_hash, hash)
     VALUES (@seq, ${NOW}, 'system', NULL, 'test.event', NULL, '{}', @prev_hash, @hash)`,
    entry,
  );
}

/** Ajoute `count` entrées correctement chaînées ; rend la dernière. */
function chain(count: number): Row {
  const head = db.prepare('SELECT seq, hash FROM audit_event ORDER BY seq DESC LIMIT 1').get() as
    | { seq: number; hash: string }
    | undefined;
  let last: Row = { seq: head?.seq ?? 0, prev_hash: '', hash: head?.hash ?? AUDIT_GENESIS };
  for (let index = 0; index < count; index++) {
    last = row((last.seq ?? 0) + 1, last.hash);
    insert(last);
  }
  return last;
}

function auditKey(id = 'KAUDIT', purpose = 'audit', state = 'active'): void {
  run(
    `INSERT INTO signing_key (id, kind, purpose, repo_id, fingerprint, public_key, state, created_at)
     VALUES (?, 'openpgp', ?, NULL, ?, 'publique', ?, 0)`,
    id,
    purpose,
    id.toLowerCase().padEnd(40, '0'),
    state,
  );
}

function checkpoint(seq: number, hash: string, keyId: string | null = 'KAUDIT', verb = 'INSERT'): void {
  run(
    `${verb} INTO audit_checkpoint (seq, hash, signature, at, key_id) VALUES (?, ?, 'sig', ?, ?)`,
    seq,
    hash,
    NOW,
    keyId,
  );
}

describe("chaînage de l'audit imposé par la base", () => {
  it('accepte une chaîne correcte depuis la genèse', () => {
    const last = chain(3);
    expect(last.seq).toBe(3);
    expect((db.prepare('SELECT count(*) AS n FROM audit_event').get() as { n: number }).n).toBe(3);
  });

  it('refuse un premier événement qui ne part pas de la genèse', () => {
    expect(() => insert(row(1, 'a'.repeat(64)))).toThrow(/audit chain mismatch/);
    expect(() => insert(row(2, AUDIT_GENESIS))).toThrow(/audit chain mismatch/);
  });

  it('refuse un numéro sauté, répété ou absent', () => {
    const last = chain(2);
    expect(() => insert(row(4, last.hash))).toThrow(/audit chain mismatch/);
    expect(() => insert(row(2, last.hash))).toThrow(/audit chain mismatch|UNIQUE/);
    expect(() => insert({ ...row(3, last.hash), seq: null })).toThrow(/audit chain mismatch/);
    expect(() => insert(row(3, last.hash))).not.toThrow();
  });

  it('refuse un hachage précédent faux', () => {
    const last = chain(2);
    expect(() => insert(row(3, last.prev_hash))).toThrow(/audit chain mismatch/);
    expect(() => insert(row(3, AUDIT_GENESIS))).toThrow(/audit chain mismatch/);
  });

  it('refuse un hachage mal formé', () => {
    const entry = row(1, AUDIT_GENESIS);
    expect(() => insert({ ...entry, hash: entry.hash.toUpperCase() })).toThrow(/audit chain mismatch/);
    expect(() => insert({ ...entry, hash: 'abc' })).toThrow(/audit chain mismatch/);
    const blob = Buffer.from(entry.hash, 'ascii') as unknown as string;
    expect(() => insert({ ...entry, hash: blob })).toThrow(/audit chain mismatch/);
  });

  it('refuse INSERT OR REPLACE sur une entrée existante, UPDATE et DELETE', () => {
    const first = row(1, AUDIT_GENESIS);
    chain(2);
    expect(() => insert(first, 'INSERT OR REPLACE')).toThrow(/audit chain mismatch/);
    expect(() => run("UPDATE audit_event SET actor = 'mallory' WHERE seq = 2")).toThrow(/append-only/);
    expect(() => run('DELETE FROM audit_event WHERE seq = 2')).toThrow(/append-only/);
  });

  it('après une purge complète, la chaîne reprend au point de contrôle de la purge', () => {
    auditKey();
    const last = chain(3);
    checkpoint(3, last.hash);
    run("INSERT INTO setting (key, value, updated_at) VALUES ('audit.purge_in_progress', '1', 0)");
    run('DELETE FROM audit_event');
    run("DELETE FROM setting WHERE key = 'audit.purge_in_progress'");
    expect(() => insert(row(1, AUDIT_GENESIS))).toThrow(/audit chain mismatch/);
    expect(() => insert(row(4, last.hash))).not.toThrow();
  });
});

describe("points de contrôle d'audit", () => {
  beforeEach(() => auditKey());

  it("accepte un point de contrôle du hachage de la chaîne, signé par une clé d'audit", () => {
    const last = chain(2);
    checkpoint(2, last.hash);
    expect(db.prepare('SELECT seq, hash, key_id FROM audit_checkpoint').all()).toEqual([
      { seq: 2, hash: last.hash, key_id: 'KAUDIT' },
    ]);
  });

  it('refuse un point de contrôle qui ne correspond pas à la chaîne', () => {
    const last = chain(2);
    expect(() => checkpoint(2, last.prev_hash)).toThrow(/audit checkpoint mismatch/);
    expect(() => checkpoint(3, last.hash)).toThrow(/audit checkpoint mismatch/);
  });

  it("refuse un point de contrôle sans clé, ou signé par une clé qui n'est pas d'audit", () => {
    auditKey('KREPO', 'repo');
    const last = chain(1);
    expect(() => checkpoint(1, last.hash, null)).toThrow(/audit checkpoint mismatch/);
    expect(() => checkpoint(1, last.hash, 'KREPO')).toThrow(/audit checkpoint mismatch/);
    expect(() => checkpoint(1, last.hash, 'INCONNUE')).toThrow(/audit checkpoint mismatch|FOREIGN KEY/);
  });

  it("refuse un point de contrôle signé par une clé d'audit retirée, ou au hachage non textuel", () => {
    auditKey('KOLD', 'audit', 'retired');
    const last = chain(1);
    expect(() => checkpoint(1, last.hash, 'KOLD')).toThrow(/audit checkpoint mismatch/);
    const blob = Buffer.from(last.hash, 'ascii') as unknown as string;
    expect(() => checkpoint(1, blob)).toThrow(/audit checkpoint mismatch/);
    expect(() => checkpoint(1, last.hash)).not.toThrow();
  });

  it('un point de contrôle ne se modifie, ne se remplace ni ne se supprime, même pendant une purge', () => {
    const last = chain(1);
    checkpoint(1, last.hash);
    expect(() => run("UPDATE audit_checkpoint SET signature = 'forgée'")).toThrow(/append-only/);
    expect(() => checkpoint(1, last.hash, 'KAUDIT', 'INSERT OR REPLACE')).toThrow(/audit checkpoint mismatch/);
    run("INSERT INTO setting (key, value, updated_at) VALUES ('audit.purge_in_progress', '1', 0)");
    expect(() => run('DELETE FROM audit_checkpoint')).toThrow(/append-only/);
    expect(db.prepare('SELECT signature FROM audit_checkpoint').get()).toEqual({ signature: 'sig' });
  });
});

describe('hachage recalculable après relecture', () => {
  function storeAndRecompute(target: string, details: Record<string, unknown>): { stored: string; recomputed: string } {
    const canonical = validateAuditEvent({
      at: NOW,
      actor: 'system',
      ip: '::1',
      action: 'test.event',
      target,
      details,
    });
    const fields = { seq: 1, at: NOW, actor: 'system', ip: '::1', action: 'test.event', target, details: canonical };
    const hash = auditHash({ ...fields, prevHash: AUDIT_GENESIS });
    run(
      `INSERT INTO audit_event (seq, at, actor, ip, action, target, details, prev_hash, hash)
       VALUES (@seq, @at, @actor, @ip, @action, @target, @details, @prev_hash, @hash)`,
      { ...fields, prev_hash: AUDIT_GENESIS, hash },
    );
    const row = db.prepare('SELECT * FROM audit_event WHERE seq = 1').get() as AuditEventTable;
    const reread = canonicalDetails(JSON.parse(row.details));
    return { stored: row.hash, recomputed: auditHash({ ...row, details: reread, prevHash: row.prev_hash }) };
  }

  it('avec des caractères non ASCII valides et un demi-caractère échappé dans les détails', () => {
    const { stored, recomputed } = storeAndRecompute('d\u00e9p\u00f4t \u{1F600}', {
      note: '\u00e9t\u00e9 \u{1F600}',
      brut: 'x\uD800y',
    });
    expect(recomputed).toBe(stored);
  });

  it('refuse en amont une cible à demi-caractère isolé, que SQLite relirait autrement', () => {
    expect(() => storeAndRecompute('x\uD800y', {})).toThrow(expect.objectContaining({ code: 'AUDIT_EVENT_INVALID' }));
  });
});

describe('décisions : aucune suppression, donc aucun remplacement', () => {
  beforeEach(() => {
    run(
      "INSERT INTO account (id, username, password_hash, auth_source, created_at) VALUES ('u', 'u', 'x', 'local', 0)",
    );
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
  });

  const verdict = () => db.prepare("SELECT verdict FROM decision WHERE id = 'd1'").get();

  it.each(['INSERT OR REPLACE', 'REPLACE'])(
    '%s ne change pas une décision block en allow (recursive_triggers actif)',
    (verb) => {
      db.pragma('recursive_triggers = ON');
      expect(() =>
        run(
          `${verb} INTO decision (id, package_id, verdict, source, rule_id, reason, created_at) VALUES ('d1', 'p', 'allow', 'policy', 'x', 'x', 1)`,
        ),
      ).toThrow(/decision is append-only/);
      expect(verdict()).toEqual({ verdict: 'block' });
    },
  );

  it("refuse DELETE, y compris par la cascade d'un paquet supprimé", () => {
    expect(() => run("DELETE FROM decision WHERE id = 'd1'")).toThrow(/decision is append-only/);
    expect(() => run("DELETE FROM package_version WHERE id = 'p'")).toThrow(/decision is append-only/);
    expect(verdict()).toEqual({ verdict: 'block' });
  });
});

describe('migration 0002 sur une base au schéma 1 remplie', () => {
  it("s'applique sans rompre les données ni les clés étrangères", () => {
    const old = openDatabase(':memory:', { create: true });
    try {
      applyMigrations(old, APP_MIGRATIONS.slice(0, 1), NOW);
      old
        .prepare(
          `INSERT INTO signing_key (id, kind, purpose, fingerprint, public_key, state, created_at)
         VALUES ('KAUDIT', 'openpgp', 'audit', ?, 'publique', 'active', 0)`,
        )
        .run('c'.repeat(40));
      const first = row(1, AUDIT_GENESIS);
      old
        .prepare(
          `INSERT INTO audit_event (seq, at, actor, action, details, prev_hash, hash)
         VALUES (1, ${NOW}, 'system', 'test.event', '{}', ?, ?)`,
        )
        .run(first.prev_hash, first.hash);
      old
        .prepare("INSERT INTO audit_checkpoint (seq, hash, signature, at) VALUES (1, ?, 'ancienne', 0)")
        .run(first.hash);
      expect(migrateDatabase(old, NOW)).toEqual([
        '0002_audit_chain',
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
      expect(old.prepare('SELECT seq, key_id FROM audit_checkpoint').all()).toEqual([{ seq: 1, key_id: null }]);
      const second = row(2, first.hash);
      expect(() =>
        old
          .prepare(
            `INSERT INTO audit_event (seq, at, actor, action, details, prev_hash, hash)
             VALUES (2, ${NOW}, 'system', 'test.event', '{}', ?, ?)`,
          )
          .run(second.prev_hash, second.hash),
      ).not.toThrow();
    } finally {
      old.close();
    }
  });
});
