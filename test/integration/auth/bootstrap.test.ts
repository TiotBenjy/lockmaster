import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { AuditRecorder } from '../../../src/audit/types.js';
import {
  BREAK_GLASS_GROUP,
  type BreakGlassDeps,
  type BreakGlassInput,
  ensureBreakGlassAdmin,
} from '../../../src/auth/bootstrap.js';
import { type PasswordHash, PasswordHasher } from '../../../src/crypto/password.js';
import { type Db, openDatabase } from '../../../src/db/connection.js';
import { migrateDatabase } from '../../../src/db/migrations.js';
import { createLocalAccount } from '../../../src/db/repos/accounts.js';
import { addGroupMember, effectiveRoles, ensureGroupRole, ensureLocalGroup } from '../../../src/db/repos/groups.js';
import { tx } from '../../../src/db/tx.js';
import { createIdGenerator } from '../../../src/domain/id.js';
import { MemoryAudit } from '../../fakes/audit.js';
import { FakeClock } from '../../fakes/clock.js';
import { FakeRandom } from '../../fakes/random.js';
import { auditTableRecorder } from '../../helpers/audit-table.js';

// Admin de secours créé par `lockmaster init` (ADR-0010 §4) : groupe local `admins-secours` lié au rôle
// admin global, compte local membre, chaque création auditée dans la même transaction (invariant 9).
// Paramètres scrypt réduits (vitesse) ; ceux de production sont vérifiés par test/security/SEC-10-*.

const hasher = new PasswordHasher({ threadPoolSize: 16, params: { N: 2 ** 10, r: 8, p: 1 } });
const clock = new FakeClock(new Date('2026-12-20T10:00:00Z'));
let db: Db;
let deps: BreakGlassDeps;
let firstHash: PasswordHash;
let secondHash: PasswordHash;

beforeEach(async () => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, 0);
  deps = {
    audit: auditTableRecorder(),
    clock,
    newId: createIdGenerator(clock, new FakeRandom('bootstrap')),
    passwords: hasher,
  };
  firstHash ??= await hasher.hash('premier mot de passe');
  secondHash ??= await hasher.hash('second mot de passe');
});
afterEach(() => db.close());

const ensure = (input: BreakGlassInput, using: BreakGlassDeps = deps) =>
  tx(db, (t) => ensureBreakGlassAdmin(t, using, input));
const rows = (sql: string) => db.prepare(sql).all() as Array<Record<string, unknown>>;
const count = (table: string) => (db.prepare(`SELECT count(*) AS n FROM ${table}`).get() as { n: number }).n;
const actions = () => rows('SELECT action FROM audit_event ORDER BY seq').map((row) => row['action']);
const NOW = clock.now().getTime();

describe('ensureBreakGlassAdmin : base vide', () => {
  it('crée le groupe de secours, son rôle admin global, le compte local et son appartenance', () => {
    const result = ensure({ username: 'secours', passwordHash: firstHash });
    expect(result).toMatchObject({
      changed: true,
      passwordSet: true,
      created: { group: true, role: true, account: true, membership: true },
      account: { username: 'secours' },
    });
    expect(rows('SELECT name, break_glass FROM local_group')).toEqual([{ name: BREAK_GLASS_GROUP, break_glass: 1 }]);
    const [account] = rows('SELECT * FROM account');
    expect(account).toMatchObject({
      id: result.account.id,
      username: 'secours',
      auth_source: 'local',
      password_hash: firstHash,
      totp_enabled: 0,
      disabled: 0,
      created_at: NOW,
    });
    expect(effectiveRoles(db, result.account.id)).toEqual([{ role: 'admin', repoId: null }]);
    expect(result.members.map((member) => member.username)).toEqual(['secours']);
  });

  it('audite chaque création, acteur cli:init, sans mot de passe ni empreinte dans les détails', () => {
    const result = ensure({ username: 'secours', passwordHash: firstHash });
    const events = rows('SELECT actor, action, target, details FROM audit_event ORDER BY seq');
    expect(events.map((event) => [event['actor'], event['action'], event['target']])).toEqual([
      ['cli:init', 'group.create', result.groupId],
      ['cli:init', 'group.role_grant', result.groupId],
      ['cli:init', 'account.create', result.account.id],
      ['cli:init', 'group.member_add', result.groupId],
    ]);
    const text = JSON.stringify(events);
    expect(text).not.toContain(firstHash);
    expect(text).not.toContain('scrypt$');
    expect(text).not.toContain('premier mot de passe');
  });

  it('accepte un autre acteur de la CLI (cli:<utilisateur système>)', () => {
    ensure({ username: 'secours', passwordHash: firstHash, actor: 'cli:root' });
    expect(new Set(rows('SELECT actor FROM audit_event').map((row) => row['actor']))).toEqual(new Set(['cli:root']));
  });
});

describe('ensureBreakGlassAdmin : relance', () => {
  it('ne change rien quand le groupe a un membre actif : ni mot de passe, ni compte, ni audit', () => {
    const first = ensure({ username: 'secours', passwordHash: firstHash });
    const again = ensure({ username: 'secours', passwordHash: secondHash });
    const other = ensure({ username: 'autre', passwordHash: secondHash });
    for (const result of [again, other]) {
      expect(result).toMatchObject({
        changed: false,
        passwordSet: false,
        created: { group: false, role: false, account: false, membership: false },
        groupId: first.groupId,
        account: { id: first.account.id, username: 'secours' },
      });
    }
    expect(rows('SELECT username, password_hash FROM account')).toEqual([
      { username: 'secours', password_hash: firstHash },
    ]);
    expect(count('audit_event')).toBe(4);
  });

  it('complète un groupe sans rôle ni membre, sans le recréer', () => {
    const groupId = ensureLocalGroup(db, { id: 'G1', name: BREAK_GLASS_GROUP, breakGlass: true, now: NOW });
    const result = ensure({ username: 'secours', passwordHash: firstHash });
    expect(result).toMatchObject({ groupId, changed: true, created: { group: false, role: true, account: true } });
    expect(actions()).toEqual(['group.role_grant', 'account.create', 'group.member_add']);
    expect(effectiveRoles(db, result.account.id)).toEqual([{ role: 'admin', repoId: null }]);
  });

  it('refuse un compte local existant hors du groupe (promotion admin sans 4 yeux, SEC-18), sans rien écrire', () => {
    createLocalAccount(db, { id: 'A1', username: 'Secours', passwordHash: firstHash, now: NOW });
    expect(() => ensure({ username: 'secours', passwordHash: secondHash })).toThrow(
      expect.objectContaining({ code: 'BREAK_GLASS_ACCOUNT_EXISTS' }),
    );
    expect(rows('SELECT id, password_hash FROM account')).toEqual([{ id: 'A1', password_hash: firstHash }]);
    for (const table of ['local_group', 'local_group_member', 'group_role', 'audit_event']) {
      expect(count(table), table).toBe(0);
    }
  });

  it("un membre désactivé ou d'annuaire ne compte pas comme compte de secours actif", () => {
    const groupId = ensureLocalGroup(db, { id: 'G1', name: BREAK_GLASS_GROUP, breakGlass: true, now: NOW });
    ensureGroupRole(db, { id: 'R1', localGroupId: groupId, role: 'admin', repoId: null, createdBy: 'test', now: NOW });
    createLocalAccount(db, { id: 'A1', username: 'ancien', passwordHash: firstHash, now: NOW });
    db.prepare("UPDATE account SET disabled = 1 WHERE id = 'A1'").run();
    db.prepare(
      `INSERT INTO account (id, username, auth_source, directory_connector, directory_subject, created_at)
       VALUES ('A2', 'ad-user', 'directory', 'ad', 'guid', ?)`,
    ).run(NOW);
    for (const accountId of ['A1', 'A2']) addGroupMember(db, { groupId, accountId, addedBy: 'system', now: NOW });
    const result = ensure({ username: 'secours', passwordHash: firstHash });
    expect(result).toMatchObject({ changed: true, created: { account: true, membership: true } });
    expect(result.members.map((member) => member.username).sort()).toEqual(['ad-user', 'secours']);
  });
});

describe("ensureBreakGlassAdmin : refus (fail closed, rien n'est écrit)", () => {
  const nothingWritten = () => {
    for (const table of ['account', 'local_group', 'local_group_member', 'group_role', 'audit_event']) {
      expect(count(table), table).toBe(0);
    }
  };

  it("refuse une valeur qui n'est pas une empreinte scrypt (mot de passe en clair passé par erreur)", () => {
    const plain = 'premier mot de passe' as PasswordHash;
    expect(() => ensure({ username: 'secours', passwordHash: plain })).toThrow(
      expect.objectContaining({ code: 'BREAK_GLASS_PASSWORD_HASH_INVALID' }),
    );
    nothingWritten();
  });

  it("refuse une empreinte scrypt bien formée mais d'un autre coût que celui du hacheur (scrypt$1024$1$1$...)", () => {
    const salt = Buffer.alloc(16, 7).toString('base64');
    const key = Buffer.alloc(64, 9).toString('base64');
    for (const weak of [`scrypt$1024$1$1$${salt}$${key}`, `scrypt$131072$8$1$${salt}$${key}`]) {
      expect(() => ensure({ username: 'secours', passwordHash: weak as PasswordHash }), weak).toThrow(
        expect.objectContaining({ code: 'BREAK_GLASS_PASSWORD_HASH_INVALID' }),
      );
    }
    nothingWritten();
  });

  it('refuse un nom de compte vide, trop long ou avec des caractères hors liste', () => {
    for (const username of ['', ' secours', 'a'.repeat(65), 'se/cours', 'secours\n', '-secours', 'sec\u202Eours']) {
      expect(() => ensure({ username, passwordHash: firstHash }), username).toThrow(
        expect.objectContaining({ code: 'BREAK_GLASS_USERNAME_INVALID' }),
      );
    }
    nothingWritten();
  });

  it("refuse un groupe admins-secours existant qui n'est pas marqué de secours (ses membres deviendraient admin)", () => {
    ensureLocalGroup(db, { id: 'G1', name: 'Admins-Secours', breakGlass: false, now: NOW });
    expect(() => ensure({ username: 'secours', passwordHash: firstHash })).toThrow(
      expect.objectContaining({ code: 'BREAK_GLASS_GROUP_INVALID' }),
    );
    expect(count('group_role') + count('account') + count('audit_event')).toBe(0);
  });

  it('refuse de rendre le rôle admin à un groupe de secours qui a déjà des membres, même inactifs', () => {
    const groupId = ensureLocalGroup(db, { id: 'G1', name: BREAK_GLASS_GROUP, breakGlass: true, now: NOW });
    createLocalAccount(db, { id: 'A1', username: 'ancien', passwordHash: firstHash, now: NOW });
    db.prepare("UPDATE account SET disabled = 1 WHERE id = 'A1'").run();
    addGroupMember(db, { groupId, accountId: 'A1', addedBy: 'system', now: NOW });
    expect(() => ensure({ username: 'secours', passwordHash: secondHash })).toThrow(
      expect.objectContaining({ code: 'BREAK_GLASS_ROLE_MISSING' }),
    );
    expect(count('group_role') + count('audit_event')).toBe(0);
    expect(count('account')).toBe(1);
  });

  it("refuse un compte existant désactivé ou d'annuaire, sans le réactiver", () => {
    createLocalAccount(db, { id: 'A1', username: 'secours', passwordHash: firstHash, now: NOW });
    db.prepare("UPDATE account SET disabled = 1 WHERE id = 'A1'").run();
    expect(() => ensure({ username: 'secours', passwordHash: secondHash })).toThrow(
      expect.objectContaining({ code: 'BREAK_GLASS_ACCOUNT_EXISTS' }),
    );
    db.prepare(
      `INSERT INTO account (id, username, auth_source, directory_connector, directory_subject, created_at)
       VALUES ('A2', 'ad-user', 'directory', 'ad', 'guid', ?)`,
    ).run(NOW);
    expect(() => ensure({ username: 'AD-user', passwordHash: secondHash })).toThrow(
      expect.objectContaining({ code: 'BREAK_GLASS_ACCOUNT_EXISTS' }),
    );
    expect(rows('SELECT id, disabled FROM account ORDER BY id')).toEqual([
      { id: 'A1', disabled: 1 },
      { id: 'A2', disabled: 0 },
    ]);
    expect(count('local_group') + count('audit_event')).toBe(0);
  });

  it("un échec de l'audit au milieu annule toute la transaction", () => {
    const recorder = auditTableRecorder();
    let calls = 0;
    const failing: AuditRecorder = {
      record(t, event) {
        calls += 1;
        if (calls === 3) throw new Error('audit indisponible');
        return recorder.record(t, event);
      },
    };
    expect(() => ensure({ username: 'secours', passwordHash: firstHash }, { ...deps, audit: failing })).toThrow(
      'audit indisponible',
    );
    nothingWritten();
  });
});

describe('ensureBreakGlassAdmin avec le faux MemoryAudit', () => {
  // Transactions imbriquées : un échec annule à la fois la base et les entrées du faux.
  const ensureWith = (audit: MemoryAudit, input: BreakGlassInput) =>
    audit.transaction((token) =>
      tx(db, (t) =>
        ensureBreakGlassAdmin(t, { ...deps, audit: { record: (_t, event) => audit.record(token, event) } }, input),
      ),
    );

  it('enregistre les quatre créations, puis rien à la relance', () => {
    const audit = new MemoryAudit();
    const result = ensureWith(audit, { username: 'secours', passwordHash: firstHash });
    const page = { afterSeq: 0, limit: 100 };
    expect(audit.list({}, page).map((record) => [record.action, record.target])).toEqual([
      ['group.create', result.groupId],
      ['group.role_grant', result.groupId],
      ['account.create', result.account.id],
      ['group.member_add', result.groupId],
    ]);
    expect(audit.list({}, page).find((record) => record.action === 'account.create')?.details).toEqual({
      authSource: 'local',
      mfaRequired: true,
      username: 'secours',
    });
    ensureWith(audit, { username: 'secours', passwordHash: secondHash });
    expect(audit.head()?.seq).toBe(4);
  });
});
