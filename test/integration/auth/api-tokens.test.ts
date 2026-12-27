import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { authenticateApiToken, createApiToken, revokeToken, tokenCan } from '#auth/api-tokens.js';
import type { CreateApiTokenInput } from '#auth/api-tokens.types.js';
import type { PasswordHash } from '#crypto/password.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { addGroupMember, ensureGroupRole, ensureLocalGroup } from '#db/repos/groups.js';
import type { Role } from '#db/schema.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { FakeRandom } from '#test/fakes/random.js';

// Jetons d'API (docs/02 §3.3 et §3.5, invariant 6) : valeur rendue une seule fois, seule l'empreinte
// stockée, expiration obligatoire ; droits = portées du jeton INTERSECTÉES avec les rôles du
// propriétaire relus en base à chaque requête (A2). Toute anomalie vaut absence d'identifiants.

const NOW = 1_800_000_000_000;
const DAY = 86_400_000;
const OPTIONS = { now: NOW, maxDirectoryStalenessMs: 3 * DAY };
const REPO = { id: 'R1', name: 'interne' };
let db: Db;
let ids: () => string;

beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, NOW);
  ids = createIdGenerator({ now: () => new Date(NOW) }, new FakeRandom('tokens'));
  createLocalAccount(db, { id: ids(), username: 'ci', passwordHash: 'scrypt$x' as PasswordHash, now: NOW });
  db.prepare(
    `INSERT INTO repository (id, name, format, distro, origin_label, require_auth, created_at)
     VALUES ('R1', 'interne', 'deb', 'debian-12', 'lockmaster-interne', 0, ?)`,
  ).run(NOW);
});
afterEach(() => db.close());

function accountId(): string {
  const row = db.prepare("SELECT id FROM account WHERE username = 'ci'").get() as { id: string };
  return row.id;
}

function grant(role: Role, repoId: string | null): void {
  const groupId = ensureLocalGroup(db, {
    id: ids(),
    name: `groupe-${role}-${repoId ?? 'global'}`,
    breakGlass: false,
    now: NOW,
  });
  addGroupMember(db, { groupId, accountId: accountId(), addedBy: 'system', now: NOW });
  ensureGroupRole(db, { id: ids(), localGroupId: groupId, role, repoId, createdBy: 'system', now: NOW });
}

function administrationDeps() {
  return { recorder: new SqliteAuditLog(db), clock: { now: () => new Date(NOW) }, newId: ids, actor: 'system' };
}

function create(patch: Partial<CreateApiTokenInput> = {}) {
  const input: CreateApiTokenInput = {
    username: 'ci',
    name: 'CI',
    scopes: ['pkg:upload:interne'],
    lifetimeMs: 30 * DAY,
    ...patch,
  };
  return tx(db, (t) => createApiToken(t, administrationDeps(), input));
}

describe('création', () => {
  it('rend la valeur une seule fois et ne stocke que son empreinte, avec une entrée d audit', () => {
    const created = create();
    expect(created.token).toMatch(/^lkm_[A-Za-z0-9_-]{43}$/);
    expect(created.prefix).toBe(created.token.slice(0, 12));
    const row = db.prepare('SELECT token_hash, prefix, expires_at FROM api_token').get() as Record<string, unknown>;
    expect(JSON.stringify(row)).not.toContain(created.token);
    expect(row['expires_at']).toBe(NOW + 30 * DAY);
    const audit = db.prepare("SELECT details FROM audit_event WHERE action = 'token.create'").get() as {
      details: string;
    };
    expect(audit.details).not.toContain(created.token);
  });

  it('refuse une expiration absente ou au-delà d un an, une portée non conforme, un dépôt ou un compte inconnu', () => {
    const refused = (patch: Partial<CreateApiTokenInput>) =>
      expect(() => create(patch)).toThrow(expect.objectContaining({ code: 'TOKEN_INVALID' }));
    refused({ lifetimeMs: 0 });
    refused({ lifetimeMs: 400 * DAY });
    refused({ scopes: [] });
    refused({ scopes: ['pkg:tout'] });
    refused({ scopes: ['pkg:upload:absent'] });
    refused({ username: 'inconnu' });
    refused({ name: '\u2028' });
    expect(db.prepare('SELECT count(*) AS n FROM api_token').get()).toEqual({ n: 0 });
  });
});

/** Même jeton au dernier caractère près (toujours différent de l'original). */
function otherLastCharacter(token: string): string {
  const replacement = token.endsWith('A') ? 'B' : 'A';
  return `${token.slice(0, -1)}${replacement}`;
}

describe('authentification', () => {
  it('reconnaît un jeton valide et refuse toute variante', () => {
    const { token } = create();
    expect(authenticateApiToken(db, `Bearer ${token}`, OPTIONS)?.userId).toBe(accountId());
    for (const header of [
      undefined,
      token,
      `bearer ${token}`,
      `Bearer ${token}x`,
      `Bearer ${otherLastCharacter(token)}`,
      'Bearer lkm_',
    ]) {
      expect(authenticateApiToken(db, header, OPTIONS)).toBeNull();
    }
  });

  it('refuse un jeton expiré, révoqué, ou dont le propriétaire est désactivé', () => {
    const { token, id } = create({ lifetimeMs: DAY });
    expect(authenticateApiToken(db, `Bearer ${token}`, { ...OPTIONS, now: NOW + DAY })).toBeNull();
    const second = create();
    db.prepare('UPDATE api_token SET revoked_at = ? WHERE id = ?').run(NOW, second.id);
    expect(authenticateApiToken(db, `Bearer ${second.token}`, OPTIONS)).toBeNull();
    const third = create();
    db.prepare('UPDATE account SET disabled = 1').run();
    expect(authenticateApiToken(db, `Bearer ${third.token}`, OPTIONS)).toBeNull();
    expect(id).not.toBe(second.id);
  });

  it('refuse un compte d annuaire dont les appartenances sont trop anciennes', () => {
    const { token } = create();
    db.prepare(
      "UPDATE account SET auth_source = 'directory', directory_connector = 'ad', directory_subject = 'guid-1', directory_synced_at = ?",
    ).run(NOW - 4 * DAY);
    expect(authenticateApiToken(db, `Bearer ${token}`, OPTIONS)).toBeNull();
    db.prepare('UPDATE account SET directory_synced_at = ?').run(NOW - DAY);
    expect(authenticateApiToken(db, `Bearer ${token}`, OPTIONS)).not.toBeNull();
  });
});

describe('droits : portées du jeton intersectées avec les rôles relus en base', () => {
  it('refuse sans rôle, même avec la portée', () => {
    const principal = authenticateApiToken(db, `Bearer ${create().token}`, OPTIONS);
    if (principal === null) throw new Error('jeton refusé');
    expect(tokenCan(db, principal, 'pkg:upload', REPO)).toBe(false);
  });

  it('accorde ce que la portée et le rôle accordent tous deux, et suit un retrait de rôle', () => {
    grant('uploader', 'R1');
    const principal = authenticateApiToken(db, `Bearer ${create().token}`, OPTIONS);
    if (principal === null) throw new Error('jeton refusé');
    expect(tokenCan(db, principal, 'pkg:upload', REPO)).toBe(true);
    expect(tokenCan(db, principal, 'repo:read', REPO)).toBe(false);
    expect(tokenCan(db, principal, 'pkg:upload', { id: 'R2', name: 'autre' })).toBe(false);
    db.prepare('DELETE FROM group_role').run();
    expect(tokenCan(db, principal, 'pkg:upload', REPO)).toBe(false);
  });

  it('ne donne jamais plus que le rôle, même avec une portée globale', () => {
    grant('reader', null);
    const principal = authenticateApiToken(
      db,
      `Bearer ${create({ scopes: ['pkg:upload', 'repo:read'] }).token}`,
      OPTIONS,
    );
    if (principal === null) throw new Error('jeton refusé');
    expect(tokenCan(db, principal, 'repo:read', REPO)).toBe(true);
    expect(tokenCan(db, principal, 'pkg:upload', REPO)).toBe(false);
  });
});

describe('compte de secours, révocation, usage', () => {
  it('refuse un jeton pour un membre d un groupe de secours, sans rien enregistrer', () => {
    const groupId = ensureLocalGroup(db, { id: ids(), name: 'admins-secours', breakGlass: true, now: NOW });
    addGroupMember(db, { groupId, accountId: accountId(), addedBy: 'system', now: NOW });
    expect(() => create()).toThrow(expect.objectContaining({ code: 'TOKEN_BREAK_GLASS' }));
    expect(db.prepare('SELECT count(*) AS n FROM api_token').get()).toEqual({ n: 0 });
    expect(db.prepare("SELECT count(*) AS n FROM audit_event WHERE action LIKE 'token.%'").get()).toEqual({ n: 0 });
  });

  it('révoque un jeton avec son entrée d audit ; il est aussitôt refusé ; une seconde révocation échoue', () => {
    const { token, id } = create();
    tx(db, (t) => revokeToken(t, administrationDeps(), id));
    expect(authenticateApiToken(db, `Bearer ${token}`, OPTIONS)).toBeNull();
    const audit = db.prepare("SELECT target FROM audit_event WHERE action = 'token.revoke'").get();
    expect(audit).toEqual({ target: id });
    expect(() => tx(db, (t) => revokeToken(t, administrationDeps(), id))).toThrow(
      expect.objectContaining({ code: 'TOKEN_INVALID' }),
    );
  });

  it("n'écrit le dernier usage qu'au plus une fois par minute", () => {
    const { token, id } = create();
    const lastUsed = () =>
      (db.prepare('SELECT last_used_at AS at FROM api_token WHERE id = ?').get(id) as { at: number }).at;
    authenticateApiToken(db, `Bearer ${token}`, OPTIONS);
    expect(lastUsed()).toBe(NOW);
    authenticateApiToken(db, `Bearer ${token}`, { ...OPTIONS, now: NOW + 30_000 });
    expect(lastUsed()).toBe(NOW);
    authenticateApiToken(db, `Bearer ${token}`, { ...OPTIONS, now: NOW + 60_000 });
    expect(lastUsed()).toBe(NOW + 60_000);
  });
});

describe('refus par défaut sur des données anormales (SEC-08)', () => {
  it('ne donne aucun droit si les portées stockées sont illisibles ou trop nombreuses', () => {
    grant('admin', null);
    const { token, id } = create({ scopes: ['pkg:upload'] });
    const tooMany = JSON.stringify(Array.from({ length: 65 }, () => 'pkg:upload'));
    for (const stored of ['{"a":1}', `["${'x'.repeat(200)}"]`, tooMany]) {
      db.prepare('UPDATE api_token SET scopes = ? WHERE id = ?').run(stored, id);
      const principal = authenticateApiToken(db, `Bearer ${token}`, OPTIONS);
      if (principal === null) throw new Error('jeton refusé');
      expect(tokenCan(db, principal, 'pkg:upload', REPO)).toBe(false);
    }
  });

  it('limite un rôle global à la portée du jeton', () => {
    grant('uploader', null);
    const principal = authenticateApiToken(db, `Bearer ${create({ scopes: ['pkg:upload:interne'] }).token}`, OPTIONS);
    if (principal === null) throw new Error('jeton refusé');
    expect(tokenCan(db, principal, 'pkg:upload', REPO)).toBe(true);
    expect(tokenCan(db, principal, 'pkg:upload', { id: 'R2', name: 'autre' })).toBe(false);
  });

  it("refuse un compte d'annuaire jamais synchronisé", () => {
    const { token } = create();
    db.prepare(
      "UPDATE account SET auth_source = 'directory', directory_connector = 'ad', directory_subject = 'guid-1', directory_synced_at = NULL",
    ).run();
    expect(authenticateApiToken(db, `Bearer ${token}`, OPTIONS)).toBeNull();
  });
});
