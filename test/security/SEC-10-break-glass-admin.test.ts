import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { AuditRecorder } from '../../src/audit/types.js';
import { BREAK_GLASS_GROUP, type BreakGlassDeps, ensureBreakGlassAdmin } from '../../src/auth/bootstrap.js';
import { type PasswordHash, PasswordHasher } from '../../src/crypto/password.js';
import { type Db, openDatabase } from '../../src/db/connection.js';
import { migrateDatabase } from '../../src/db/migrations.js';
import { createLocalAccount } from '../../src/db/repos/accounts.js';
import { addGroupMember, breakGlassMembers, effectiveRoles, ensureLocalGroup } from '../../src/db/repos/groups.js';
import { tx } from '../../src/db/tx.js';
import { createIdGenerator } from '../../src/domain/id.js';
import { FakeClock } from '../fakes/clock.js';
import { FakeRandom } from '../fakes/random.js';
import { auditTableRecorder } from '../helpers/audit-table.js';

// SEC-10 et ADR-0010 §4 (pièges A5, A8) : le premier admin, créé en local par `lockmaster init`, est un
// compte local du groupe de secours `admins-secours` lié au rôle admin global, sans MFA inscrite (elle
// est imposée à sa première connexion par son rôle, M6). Son mot de passe n'existe en base que sous forme
// d'empreinte scrypt aux paramètres de docs/02 §3.3, jamais en clair, ni dans l'audit ; une relance ne le
// remplace jamais ; chaque création est auditée dans la même transaction, et un échec n'en laisse rien.

const PASSWORD = 'mot de passe de secours 2026';
const OTHER_PASSWORD = 'tentative de remplacement';
const hasher = new PasswordHasher({ threadPoolSize: 16 });
const clock = new FakeClock(new Date('2026-12-20T10:00:00Z'));

function openBase(): Db {
  const db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, 0);
  return db;
}

const deps = (audit: AuditRecorder = auditTableRecorder()): BreakGlassDeps => ({
  audit,
  clock,
  newId: createIdGenerator(clock, new FakeRandom('sec-10')),
  passwords: hasher,
});

/** Toutes les valeurs textuelles de la base (tables, audit compris), pour y chercher un secret. */
function everyText(db: Db): string {
  const tables = db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table'").all() as Array<{ name: string }>;
  return tables
    .flatMap(({ name }) => db.prepare(`SELECT * FROM "${name}"`).all())
    .map((row) => JSON.stringify(row))
    .join('\n');
}

describe('SEC-10 : admin de secours créé par init', () => {
  let db: Db;
  let accountId: string;

  beforeAll(async () => {
    db = openBase();
    const passwordHash = await hasher.hash(PASSWORD);
    accountId = tx(db, (t) => ensureBreakGlassAdmin(t, deps(), { username: 'secours', passwordHash })).account.id;
  }, 30_000);
  afterAll(() => db.close());

  it('empreinte scrypt N=2^17, r=8, p=1, sel 16 o, sortie 64 o ; le mot de passe la vérifie', async () => {
    const { password_hash: stored } = db.prepare('SELECT password_hash FROM account WHERE id = ?').get(accountId) as {
      password_hash: string;
    };
    const [scheme, n, r, p, salt, hash] = stored.split('$');
    expect([scheme, n, r, p]).toEqual(['scrypt', '131072', '8', '1']);
    expect(Buffer.from(salt ?? '', 'base64')).toHaveLength(16);
    expect(Buffer.from(hash ?? '', 'base64')).toHaveLength(64);
    expect(await hasher.verify(PASSWORD, stored)).toEqual({ valid: true, needsRehash: false });
  }, 30_000);

  it("aucun mot de passe en clair dans la base ; ni mot de passe ni empreinte dans l'audit", () => {
    expect(everyText(db)).not.toContain(PASSWORD);
    const { password_hash: stored } = db.prepare('SELECT password_hash FROM account').get() as {
      password_hash: string;
    };
    const audit = JSON.stringify(db.prepare('SELECT * FROM audit_event').all());
    expect(audit).not.toContain(stored);
    expect(audit).not.toContain(stored.split('$')[5] ?? stored);
    expect(audit).not.toContain('scrypt$');
    const details = (db.prepare('SELECT details FROM audit_event').all() as Array<{ details: string }>).map((row) =>
      Object.keys(JSON.parse(row.details) as object),
    );
    expect(details.flat().filter((key) => /password|hash|secret/i.test(key))).toEqual([]);
  });

  it('compte local actif, sans MFA inscrite, membre du groupe de secours, rôle admin global', () => {
    expect(breakGlassMembers(db)).toEqual([
      expect.objectContaining({ accountId, authSource: 'local', totpEnabled: false, groupName: BREAK_GLASS_GROUP }),
    ]);
    expect(effectiveRoles(db, accountId)).toEqual([{ role: 'admin', repoId: null }]);
  });

  it("relance : le mot de passe existant reste, rien n'est ajouté", async () => {
    const before = everyText(db);
    const passwordHash = await hasher.hash(OTHER_PASSWORD);
    const result = tx(db, (t) => ensureBreakGlassAdmin(t, deps(), { username: 'secours', passwordHash }));
    expect(result).toMatchObject({ changed: false, passwordSet: false });
    expect(everyText(db)).toBe(before);
  }, 30_000);
});

describe('SEC-10 / invariant 9 : audit dans la même transaction', () => {
  it('chaque création a son entrée ; un échec au milieu ne laisse ni compte, ni groupe, ni entrée', async () => {
    const passwordHash = await hasher.hash(PASSWORD);
    for (const failAt of [1, 2, 3, 4]) {
      const db = openBase();
      const recorder = auditTableRecorder();
      let calls = 0;
      const failing: AuditRecorder = {
        record(t, event) {
          calls += 1;
          if (calls === failAt) throw new Error('panne simulée');
          return recorder.record(t, event);
        },
      };
      expect(() =>
        tx(db, (t) => ensureBreakGlassAdmin(t, deps(failing), { username: 'secours', passwordHash })),
      ).toThrow('panne simulée');
      const counts = db
        .prepare(
          `SELECT (SELECT count(*) FROM account) + (SELECT count(*) FROM local_group)
             + (SELECT count(*) FROM group_role) + (SELECT count(*) FROM local_group_member)
             + (SELECT count(*) FROM audit_event) AS n`,
        )
        .get() as { n: number };
      expect(counts.n, `échec à l'entrée ${failAt}`).toBe(0);
      db.close();
    }
    const db = openBase();
    tx(db, (t) => ensureBreakGlassAdmin(t, deps(), { username: 'secours', passwordHash }));
    const actions = (db.prepare('SELECT action FROM audit_event ORDER BY seq').all() as Array<{ action: string }>).map(
      (row) => row.action,
    );
    expect(actions).toEqual(['group.create', 'group.role_grant', 'account.create', 'group.member_add']);
    db.close();
  }, 30_000);
});

/** Nombre de lignes de chaque table : un refus ne doit en changer aucun. */
function rowCounts(db: Db): Record<string, number> {
  const tables = db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table'").all() as Array<{ name: string }>;
  return Object.fromEntries(
    tables.map(({ name }) => [name, (db.prepare(`SELECT count(*) AS n FROM "${name}"`).get() as { n: number }).n]),
  );
}

describe('SEC-10 / SEC-18 : init ne promeut aucun compte ni groupe existant', () => {
  it('compte local existant (nom exact ou autre casse) : refusé, aucune ligne ajoutée, audit compris', async () => {
    const passwordHash = await hasher.hash(PASSWORD);
    for (const username of ['ops', 'OPS']) {
      const db = openBase();
      createLocalAccount(db, { id: 'A1', username: 'ops', passwordHash, now: 0 });
      const before = rowCounts(db);
      expect(() => tx(db, (t) => ensureBreakGlassAdmin(t, deps(), { username, passwordHash })), username).toThrow(
        expect.objectContaining({ code: 'BREAK_GLASS_ACCOUNT_EXISTS' }),
      );
      expect(rowCounts(db), username).toEqual(before);
      expect(effectiveRoles(db, 'A1')).toEqual([]);
      db.close();
    }
  }, 30_000);

  it("groupe de secours avec un membre mais sans rôle admin : refusé, rien dans group_role ni dans l'audit", async () => {
    const passwordHash = await hasher.hash(PASSWORD);
    const db = openBase();
    const groupId = ensureLocalGroup(db, { id: 'G1', name: BREAK_GLASS_GROUP, breakGlass: true, now: 0 });
    createLocalAccount(db, { id: 'A1', username: 'membre', passwordHash, now: 0 });
    addGroupMember(db, { groupId, accountId: 'A1', addedBy: 'system', now: 0 });
    const before = rowCounts(db);
    expect(() => tx(db, (t) => ensureBreakGlassAdmin(t, deps(), { username: 'secours', passwordHash }))).toThrow(
      expect.objectContaining({ code: 'BREAK_GLASS_ROLE_MISSING' }),
    );
    expect(rowCounts(db)).toEqual(before);
    expect(before['group_role']).toBe(0);
    expect(before['audit_event']).toBe(0);
    expect(effectiveRoles(db, 'A1')).toEqual([]);
    db.close();
  }, 30_000);
});

describe('SEC-10 / docs/02 §3.3 : seule une empreinte aux paramètres de production est stockée', () => {
  it('empreinte bien formée de coût faible (scrypt$1024$1$1$...) ou à sel nul : refusée, rien écrit', () => {
    const salt = Buffer.alloc(16, 7).toString('base64');
    const key = Buffer.alloc(64, 9).toString('base64');
    for (const weak of [
      `scrypt$1024$1$1$${salt}$${key}`,
      `scrypt$131072$8$1$${Buffer.alloc(16).toString('base64')}$${key}`,
    ]) {
      const db = openBase();
      const passwordHash = weak as PasswordHash;
      const before = rowCounts(db);
      expect(
        () => tx(db, (t) => ensureBreakGlassAdmin(t, deps(), { username: 'secours', passwordHash })),
        weak,
      ).toThrow(expect.objectContaining({ code: 'BREAK_GLASS_PASSWORD_HASH_INVALID' }));
      expect(rowCounts(db), weak).toEqual(before);
      expect(before['account'] ?? 0, weak).toBe(0);
      db.close();
    }
  });
});
