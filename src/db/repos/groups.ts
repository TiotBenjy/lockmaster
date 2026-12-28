import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { Role } from '../schema.js';

// Groupes locaux, appartenances et rôles (ADR-0010) : les rôles ne s'attribuent qu'à des groupes,
// et les droits effectifs d'un compte sont l'union des rôles de ses groupes locaux et d'annuaire.

export interface NewLocalGroup {
  id: string;
  name: string;
  description?: string;
  breakGlass: boolean;
  now: number;
}

export function findLocalGroup(db: Db, name: string) {
  return first(db, qb.selectFrom('local_group').select(['id', 'name', 'break_glass']).where('name', '=', name));
}

/** Rend l'identifiant du groupe de ce nom (insensible à la casse), créé s'il n'existe pas. */
export function ensureLocalGroup(db: Db, group: NewLocalGroup): string {
  const existing = findLocalGroup(db, group.name);
  if (existing) return existing.id;
  run(
    db,
    qb.insertInto('local_group').values({
      id: group.id,
      name: group.name,
      description: group.description ?? '',
      break_glass: group.breakGlass ? 1 : 0,
      created_at: group.now,
    }),
  );
  return group.id;
}

/** Ajoute un membre ; rend faux s'il l'était déjà (rien n'est modifié). */
export function addGroupMember(
  db: Db,
  member: { groupId: string; accountId: string; addedBy: string; now: number },
): boolean {
  const { changes } = run(
    db,
    qb
      .insertInto('local_group_member')
      .values({
        group_id: member.groupId,
        account_id: member.accountId,
        added_by: member.addedBy,
        added_at: member.now,
      })
      .onConflict((conflict) => conflict.doNothing()),
  );
  return changes === 1;
}

export interface NewGroupRole {
  id: string;
  localGroupId: string;
  role: Role;
  repoId: string | null;
  createdBy: string;
  now: number;
}

/** Attribue un rôle à un groupe local, sans doublon ; rend faux si l'attribution existait déjà. */
export function ensureGroupRole(db: Db, grant: NewGroupRole): boolean {
  const query = qb
    .selectFrom('group_role')
    .select('id')
    .where('group_kind', '=', 'local')
    .where('local_group_id', '=', grant.localGroupId)
    .where('role', '=', grant.role);
  const existing = first(
    db,
    grant.repoId === null ? query.where('repo_id', 'is', null) : query.where('repo_id', '=', grant.repoId),
  );
  if (existing) return false;
  run(
    db,
    qb.insertInto('group_role').values({
      id: grant.id,
      group_kind: 'local',
      local_group_id: grant.localGroupId,
      directory_group_id: null,
      role: grant.role,
      repo_id: grant.repoId,
      created_by: grant.createdBy,
      created_at: grant.now,
    }),
  );
  return true;
}

/** Vrai si le groupe local porte ce rôle en portée globale (repo_id NULL). */
export function hasGlobalGroupRole(db: Db, localGroupId: string, role: Role): boolean {
  const row = first(
    db,
    qb
      .selectFrom('group_role')
      .select('id')
      .where('group_kind', '=', 'local')
      .where('local_group_id', '=', localGroupId)
      .where('role', '=', role)
      .where('repo_id', 'is', null),
  );
  return row !== undefined;
}

/** Nombre de membres du groupe local, comptes désactivés ou d'annuaire compris. */
export function countGroupMembers(db: Db, groupId: string): number {
  const row = first(
    db,
    qb
      .selectFrom('local_group_member')
      .select((eb) => eb.fn.countAll<number>().as('n'))
      .where('group_id', '=', groupId),
  );
  return row?.n ?? 0;
}

export interface EffectiveRole {
  role: Role;
  repoId: string | null;
}

/** Union des rôles des groupes locaux et d'annuaire (appartenances en cache) du compte. */
export function effectiveRoles(db: Db, accountId: string): EffectiveRole[] {
  const local = qb
    .selectFrom('group_role')
    .innerJoin('local_group_member', 'local_group_member.group_id', 'group_role.local_group_id')
    .select(['group_role.role as role', 'group_role.repo_id as repo_id'])
    .where('local_group_member.account_id', '=', accountId);
  const directory = qb
    .selectFrom('group_role')
    .innerJoin('account_directory_group', 'account_directory_group.directory_group_id', 'group_role.directory_group_id')
    .select(['group_role.role as role', 'group_role.repo_id as repo_id'])
    .where('account_directory_group.account_id', '=', accountId);
  const rows = all(db, local.union(directory).orderBy('role').orderBy('repo_id'));
  return rows.map((row) => ({ role: row.role, repoId: row.repo_id }));
}

export interface BreakGlassMember {
  accountId: string;
  username: string;
  authSource: 'local' | 'directory';
  totpEnabled: boolean;
  groupId: string;
  groupName: string;
}

/**
 * Membres non désactivés des groupes de secours (`break_glass = 1`, ADR-0010 §4), triés par nom de
 * compte puis de groupe : `lockmaster init` (relance), `lockmaster doctor` (au moins un compte de
 * secours local actif avec MFA) et `security.disable_local_login` (M6). L'origine du compte est rendue :
 * un compte d'annuaire ne peut pas se connecter quand l'annuaire est en panne.
 */
export function breakGlassMembers(db: Db): BreakGlassMember[] {
  const rows = all(
    db,
    qb
      .selectFrom('local_group_member')
      .innerJoin('local_group', 'local_group.id', 'local_group_member.group_id')
      .innerJoin('account', 'account.id', 'local_group_member.account_id')
      .select([
        'account.id as account_id',
        'account.username as username',
        'account.auth_source as auth_source',
        'account.totp_enabled as totp_enabled',
        'local_group.id as group_id',
        'local_group.name as group_name',
      ])
      .where('local_group.break_glass', '=', 1)
      .where('account.disabled', '=', 0)
      .orderBy('account.username')
      .orderBy('local_group.name'),
  );
  return rows.map((row) => ({
    accountId: row.account_id,
    username: row.username,
    authSource: row.auth_source,
    totpEnabled: row.totp_enabled === 1,
    groupId: row.group_id,
    groupName: row.group_name,
  }));
}

/** Vrai si le compte est membre d'un groupe de secours (ADR-0010 §4), désactivé ou non. */
export function isBreakGlassMember(db: Db, accountId: string): boolean {
  const query = qb
    .selectFrom('local_group_member')
    .innerJoin('local_group', 'local_group.id', 'local_group_member.group_id')
    .select('local_group.id')
    .where('local_group_member.account_id', '=', accountId)
    .where('local_group.break_glass', '=', 1);
  return first(db, query) !== undefined;
}
