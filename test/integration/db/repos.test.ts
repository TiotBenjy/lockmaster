import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '../../../src/db/connection.js';
import { migrateDatabase } from '../../../src/db/migrations.js';
import { createLocalAccount, findAccountByUsername } from '../../../src/db/repos/accounts.js';
import {
  addGroupMember,
  breakGlassMembers,
  countGroupMembers,
  effectiveRoles,
  ensureGroupRole,
  ensureLocalGroup,
  findLocalGroup,
  hasGlobalGroupRole,
} from '../../../src/db/repos/groups.js';
import { getSetting, putSetting } from '../../../src/db/repos/settings.js';

let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, 0);
});
afterEach(() => db.close());

const NOW = 1_800_000_000_000;

describe('comptes', () => {
  it('crée un compte local et le retrouve sans tenir compte de la casse', () => {
    createLocalAccount(db, { id: 'A1', username: 'Alice', passwordHash: 'scrypt$x', now: NOW });
    expect(findAccountByUsername(db, 'alice')).toMatchObject({
      id: 'A1',
      username: 'Alice',
      auth_source: 'local',
      disabled: 0,
      created_at: NOW,
    });
    expect(findAccountByUsername(db, 'bob')).toBeUndefined();
    expect(() => createLocalAccount(db, { id: 'A2', username: 'ALICE', passwordHash: 'h', now: NOW })).toThrow(
      /UNIQUE/,
    );
  });
});

describe('groupes et rôles (ADR-0010)', () => {
  beforeEach(() => {
    createLocalAccount(db, { id: 'A1', username: 'alice', passwordHash: 'h', now: NOW });
  });

  it('ensureLocalGroup est idempotent', () => {
    const first = ensureLocalGroup(db, { id: 'G1', name: 'admins-secours', breakGlass: true, now: NOW });
    const again = ensureLocalGroup(db, { id: 'G2', name: 'Admins-Secours', breakGlass: true, now: NOW });
    expect(first).toBe('G1');
    expect(again).toBe('G1');
    expect(findLocalGroup(db, 'admins-secours')).toMatchObject({ id: 'G1', break_glass: 1 });
  });

  it('droits effectifs : union des rôles des groupes du compte, rien sans groupe', () => {
    expect(effectiveRoles(db, 'A1')).toEqual([]);
    const admins = ensureLocalGroup(db, { id: 'G1', name: 'admins-secours', breakGlass: true, now: NOW });
    ensureGroupRole(db, { id: 'R1', localGroupId: admins, role: 'admin', repoId: null, createdBy: 'system', now: NOW });
    ensureGroupRole(db, { id: 'R2', localGroupId: admins, role: 'admin', repoId: null, createdBy: 'system', now: NOW });
    expect(effectiveRoles(db, 'A1')).toEqual([]);
    addGroupMember(db, { groupId: admins, accountId: 'A1', addedBy: 'system', now: NOW });
    expect(effectiveRoles(db, 'A1')).toEqual([{ role: 'admin', repoId: null }]);
  });

  it('ensureGroupRole et addGroupMember disent si une ligne a été ajoutée', () => {
    const admins = ensureLocalGroup(db, { id: 'G1', name: 'admins-secours', breakGlass: true, now: NOW });
    const grant = { localGroupId: admins, role: 'admin', repoId: null, createdBy: 'system', now: NOW } as const;
    expect(ensureGroupRole(db, { ...grant, id: 'R1' })).toBe(true);
    expect(ensureGroupRole(db, { ...grant, id: 'R2' })).toBe(false);
    const member = { groupId: admins, accountId: 'A1', addedBy: 'system', now: NOW };
    expect(addGroupMember(db, member)).toBe(true);
    expect(addGroupMember(db, member)).toBe(false);
  });

  it('hasGlobalGroupRole et countGroupMembers lisent sans rien écrire', () => {
    const admins = ensureLocalGroup(db, { id: 'G1', name: 'admins-secours', breakGlass: true, now: NOW });
    expect(hasGlobalGroupRole(db, admins, 'admin')).toBe(false);
    expect(countGroupMembers(db, admins)).toBe(0);
    ensureGroupRole(db, { id: 'R1', localGroupId: admins, role: 'reader', repoId: null, createdBy: 's', now: NOW });
    expect(hasGlobalGroupRole(db, admins, 'admin')).toBe(false);
    ensureGroupRole(db, { id: 'R2', localGroupId: admins, role: 'admin', repoId: null, createdBy: 's', now: NOW });
    expect(hasGlobalGroupRole(db, admins, 'admin')).toBe(true);
    db.prepare("UPDATE account SET disabled = 1 WHERE id = 'A1'").run();
    addGroupMember(db, { groupId: admins, accountId: 'A1', addedBy: 'system', now: NOW });
    expect(countGroupMembers(db, admins)).toBe(1);
  });
});

describe('membres des groupes de secours (ADR-0010 §4)', () => {
  beforeEach(() => {
    createLocalAccount(db, { id: 'A1', username: 'alice', passwordHash: 'h', now: NOW });
    createLocalAccount(db, { id: 'A2', username: 'bob', passwordHash: 'h', now: NOW });
    createLocalAccount(db, { id: 'A3', username: 'carol', passwordHash: 'h', now: NOW });
    createLocalAccount(db, { id: 'A4', username: 'dave', passwordHash: 'h', now: NOW });
    const rescue = ensureLocalGroup(db, { id: 'G1', name: 'admins-secours', breakGlass: true, now: NOW });
    const ordinary = ensureLocalGroup(db, { id: 'G2', name: 'equipe', breakGlass: false, now: NOW });
    for (const accountId of ['A2', 'A1', 'A3']) {
      addGroupMember(db, { groupId: rescue, accountId, addedBy: 'system', now: NOW });
    }
    addGroupMember(db, { groupId: ordinary, accountId: 'A4', addedBy: 'system', now: NOW });
    db.prepare("UPDATE account SET disabled = 1 WHERE id = 'A3'").run();
    db.prepare("UPDATE account SET totp_enabled = 1 WHERE id = 'A2'").run();
  });

  it('rend les membres actifs des seuls groupes de secours, triés par nom, avec leur état MFA', () => {
    expect(breakGlassMembers(db)).toEqual([
      {
        accountId: 'A1',
        username: 'alice',
        authSource: 'local',
        totpEnabled: false,
        groupId: 'G1',
        groupName: 'admins-secours',
      },
      {
        accountId: 'A2',
        username: 'bob',
        authSource: 'local',
        totpEnabled: true,
        groupId: 'G1',
        groupName: 'admins-secours',
      },
    ]);
  });

  it('aucun membre : liste vide', () => {
    db.prepare('DELETE FROM local_group_member').run();
    expect(breakGlassMembers(db)).toEqual([]);
  });
});

describe('réglages', () => {
  it('lit et remplace une valeur', () => {
    expect(getSetting(db, 'review.allow_self_approval')).toBeUndefined();
    putSetting(db, { key: 'review.allow_self_approval', value: '1', actor: 'A1', now: NOW });
    putSetting(db, { key: 'review.allow_self_approval', value: '0', actor: 'A1', now: NOW + 1 });
    expect(getSetting(db, 'review.allow_self_approval')).toBe('0');
  });
});
