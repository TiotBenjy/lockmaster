import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { authenticateApiToken, createApiToken } from '#auth/api-tokens.js';
import type { PasswordHash } from '#crypto/password.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { addGroupMember, ensureGroupRole, ensureLocalGroup } from '#db/repos/groups.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { FakeRandom } from '#test/fakes/random.js';

// SEC-10 et ADR-0010 §4 : un compte de secours (membre d'un groupe `break_glass`) n'agit qu'avec son second
// facteur, et chaque usage lève une alerte. Un jeton d'API contournerait les deux : aucun jeton n'est créé
// pour un tel compte, et un jeton créé avant l'entrée du compte dans un groupe de secours cesse aussitôt
// d'authentifier (appartenance relue à chaque requête, invariant 7).

const NOW = 1_800_000_000_000;
const OPTIONS = { now: NOW, maxDirectoryStalenessMs: 3 * 86_400_000 };
let db: Db;
let ids: () => string;
let accountId: string;

beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, NOW);
  ids = createIdGenerator({ now: () => new Date(NOW) }, new FakeRandom('sec-10-token'));
  accountId = ids();
  createLocalAccount(db, { id: accountId, username: 'ops', passwordHash: 'scrypt$x' as PasswordHash, now: NOW });
});
afterEach(() => db.close());

function joinBreakGlassGroup(): void {
  const groupId = ensureLocalGroup(db, { id: ids(), name: 'admins-secours', breakGlass: true, now: NOW });
  ensureGroupRole(db, { id: ids(), localGroupId: groupId, role: 'admin', repoId: null, createdBy: 'system', now: NOW });
  addGroupMember(db, { groupId, accountId, addedBy: 'system', now: NOW });
}

function createToken() {
  const deps = { recorder: new SqliteAuditLog(db), clock: { now: () => new Date(NOW) }, newId: ids, actor: 'system' };
  const input = { username: 'ops', name: 'CI', scopes: ['user:manage'], lifetimeMs: 86_400_000 };
  return tx(db, (t) => createApiToken(t, deps, input));
}

describe("SEC-10 : aucun jeton d'API pour un compte de secours", () => {
  it("refuse la création, sans laisser de jeton ni d'entrée d'audit", () => {
    joinBreakGlassGroup();
    expect(() => createToken()).toThrow(expect.objectContaining({ code: 'TOKEN_BREAK_GLASS' }));
    expect(db.prepare('SELECT count(*) AS n FROM api_token').get()).toEqual({ n: 0 });
    expect(db.prepare("SELECT count(*) AS n FROM audit_event WHERE action LIKE 'token.%'").get()).toEqual({ n: 0 });
  });

  it("refuse l'authentification d'un jeton dont le compte est entré depuis dans un groupe de secours", () => {
    const { token } = createToken();
    expect(authenticateApiToken(db, `Bearer ${token}`, OPTIONS)).not.toBeNull();
    joinBreakGlassGroup();
    expect(authenticateApiToken(db, `Bearer ${token}`, OPTIONS)).toBeNull();
  });
});
