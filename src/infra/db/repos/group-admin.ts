import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { Tx } from '../tx.js';
import type {
  AdminHolder,
  GroupMember,
  GroupRecord,
  GroupRef,
  GroupRoleRecord,
  NewGroupRoleBinding,
} from './group-admin.types.js';

// Administration des groupes et de leurs rôles (ADR-0010). Les groupes d'annuaire se lisent ici comme les groupes
// locaux ; leur composition vient de la synchronisation et ne se modifie jamais par ces fonctions.

export function listLocalGroups(db: Db): GroupRecord[] {
  const query = qb.selectFrom('local_group').select(['id', 'name', 'description', 'break_glass']).orderBy('name');
  return all(db, query).map(({ break_glass, ...row }) => ({ ...row, kind: 'local', breakGlass: break_glass === 1 }));
}

export function findGroup(db: Db, ref: GroupRef): GroupRecord | undefined {
  if (ref.kind === 'local') return listLocalGroups(db).find((group) => group.id === ref.id);
  const query = qb.selectFrom('directory_group').select(['id', 'display_name as name']).where('id', '=', ref.id);
  const row = first(db, query);
  if (row === undefined) return undefined;
  return { ...row, kind: 'directory', description: '', breakGlass: false };
}

export function updateLocalGroup(t: Tx, id: string, values: Pick<GroupRecord, 'name' | 'description'>): void {
  run(t, qb.updateTable('local_group').set(values).where('id', '=', id));
}

/** Supprime le groupe ; ses membres et ses liaisons disparaissent avec lui (ON DELETE CASCADE). */
export function deleteLocalGroup(t: Tx, id: string): void {
  run(t, qb.deleteFrom('local_group').where('id', '=', id));
}

export function removeGroupMember(t: Tx, groupId: string, accountId: string): boolean {
  const query = qb.deleteFrom('local_group_member').where('group_id', '=', groupId).where('account_id', '=', accountId);
  return run(t, query).changes === 1;
}

/** Membres, comptes désactivés compris, triés par identifiant de compte. */
export function groupMembers(db: Db, ref: GroupRef): GroupMember[] {
  const local = qb
    .selectFrom('local_group_member')
    .innerJoin('account', 'account.id', 'local_group_member.account_id')
    .select(['account.id as accountId', 'account.username as username', 'account.disabled as disabled'])
    .where('local_group_member.group_id', '=', ref.id)
    .orderBy('account.id');
  const directory = qb
    .selectFrom('account_directory_group')
    .innerJoin('account', 'account.id', 'account_directory_group.account_id')
    .select(['account.id as accountId', 'account.username as username', 'account.disabled as disabled'])
    .where('account_directory_group.directory_group_id', '=', ref.id)
    .orderBy('account.id');
  const rows = all(db, ref.kind === 'local' ? local : directory);
  return rows.map((row) => ({ ...row, disabled: row.disabled !== 0 }));
}

/** Toutes les liaisons, ou celles d'un seul groupe. */
export function listGroupRoles(db: Db, ref?: GroupRef): GroupRoleRecord[] {
  let query = qb
    .selectFrom('group_role')
    .leftJoin('local_group', 'local_group.id', 'group_role.local_group_id')
    .leftJoin('directory_group', 'directory_group.id', 'group_role.directory_group_id')
    .leftJoin('repository', 'repository.id', 'group_role.repo_id')
    .select([
      'group_role.id as id',
      'group_role.group_kind as kind',
      'group_role.role as role',
      'group_role.repo_id as repoId',
      'repository.name as repoName',
    ])
    .select((eb) => [
      eb.fn.coalesce('group_role.local_group_id', 'group_role.directory_group_id').as('groupId'),
      eb.fn.coalesce('local_group.name', 'directory_group.display_name').as('groupName'),
    ])
    .orderBy('group_role.id');
  if (ref?.kind === 'local') query = query.where('group_role.local_group_id', '=', ref.id);
  if (ref?.kind === 'directory') query = query.where('group_role.directory_group_id', '=', ref.id);
  return all(db, query).map(({ kind, groupId, groupName, ...row }) => ({
    ...row,
    group: { kind, id: groupId ?? '', name: groupName ?? '' },
  }));
}

export function findGroupRole(db: Db, id: string): GroupRoleRecord | undefined {
  return listGroupRoles(db).find((binding) => binding.id === id);
}

export function insertGroupRole(t: Tx, binding: NewGroupRoleBinding): void {
  const { id, group, role, repoId, createdBy, now } = binding;
  const row = {
    id,
    group_kind: group.kind,
    local_group_id: group.kind === 'local' ? group.id : null,
    directory_group_id: group.kind === 'directory' ? group.id : null,
    role,
    repo_id: repoId,
    created_by: createdBy,
    created_at: now,
  };
  run(t, qb.insertInto('group_role').values(row));
}

export function deleteGroupRole(t: Tx, id: string): void {
  run(t, qb.deleteFrom('group_role').where('id', '=', id));
}

/** Groupes locaux et d'annuaire d'un compte. */
export function accountGroups(db: Db, accountId: string): GroupRef[] {
  const local = qb.selectFrom('local_group_member').select('group_id as id').where('account_id', '=', accountId);
  const directory = qb
    .selectFrom('account_directory_group')
    .select('directory_group_id as id')
    .where('account_id', '=', accountId);
  return [
    ...all(db, local).map(({ id }): GroupRef => ({ kind: 'local', id })),
    ...all(db, directory).map(({ id }): GroupRef => ({ kind: 'directory', id })),
  ];
}

/** Comptes qui ont le rôle admin, par un groupe local ou d'annuaire, désactivés compris. */
export function listAdmins(db: Db): AdminHolder[] {
  const local = qb
    .selectFrom('group_role')
    .innerJoin('local_group_member', 'local_group_member.group_id', 'group_role.local_group_id')
    .innerJoin('account', 'account.id', 'local_group_member.account_id')
    .select(['account.id as id', 'account.auth_source as authSource'])
    .select(['account.disabled as disabled', 'account.disabled_by_host as disabledByHost'])
    .where('group_role.role', '=', 'admin');
  const directory = qb
    .selectFrom('group_role')
    .innerJoin('account_directory_group', 'account_directory_group.directory_group_id', 'group_role.directory_group_id')
    .innerJoin('account', 'account.id', 'account_directory_group.account_id')
    .select(['account.id as id', 'account.auth_source as authSource'])
    .select(['account.disabled as disabled', 'account.disabled_by_host as disabledByHost'])
    .where('group_role.role', '=', 'admin');
  return all(db, local.union(directory)).map((row) => ({
    ...row,
    disabled: row.disabled !== 0,
    disabledByHost: row.disabledByHost !== 0,
  }));
}
