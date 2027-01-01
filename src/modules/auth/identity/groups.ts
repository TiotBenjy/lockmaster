import type { Db } from '#db/connection.js';
import { findGroup, groupMembers, listGroupRoles, listLocalGroups, updateLocalGroup } from '#db/repos/group-admin.js';
import type { GroupRecord } from '#db/repos/group-admin.types.js';
import { ensureLocalGroup } from '#db/repos/groups.js';
import { tx } from '#db/tx.js';
import { neutralAuditText } from '#domain/audit.js';
import { LockmasterError } from '#domain/errors.js';
import { BREAK_GLASS_GROUP } from '../bootstrap.js';
import { isPrivilegedGroup } from './access-change.js';
import { groupNameKey, normalizeGroupName } from './group-name.js';
import type { GroupDetail, GroupInput, IdentityCaller, IdentityDeps } from './identity.types.js';
import { recordChange, stepOf } from './identity-audit.js';
import { requireAdminOrHost } from './session-guard.js';

// Groupes locaux : création et description. Membres, rôles et suppression changent des droits : access-change.ts.
// Un groupe créé ici n'est jamais un groupe de secours : seul `lockmaster init` en crée un (ADR-0010 §4).

const MAX_DESCRIPTION = 500;
const NOT_DISPLAYABLE = /[\p{C}\p{Zl}\p{Zp}]/u;

const fail = (code: string, message: string) => new LockmasterError(code, message);

function detailOf(db: Db, group: GroupRecord): GroupDetail {
  const roles = listGroupRoles(db, group);
  return { ...group, roles, members: groupMembers(db, group), privileged: isPrivilegedGroup(group, roles) };
}

export function groupDetail(db: Db, id: string): GroupDetail {
  const group = findGroup(db, { kind: 'local', id });
  if (group === undefined) throw fail('GROUP_NOT_FOUND', 'groupe inconnu');
  return detailOf(db, group);
}

export function groupList(db: Db): GroupDetail[] {
  return listLocalGroups(db).map((group) => detailOf(db, group));
}

function requireName(text: string): string {
  const name = normalizeGroupName(text);
  if (name === null) throw fail('GROUP_INVALID', 'nom de groupe non conforme, ou qui mêle plusieurs alphabets');
  return name;
}

function assertDescription(description: string): void {
  const isShort = description.length <= MAX_DESCRIPTION;
  if (!isShort || NOT_DISPLAYABLE.test(description)) throw fail('GROUP_INVALID', 'description non conforme');
}

/** Le nom du groupe de secours est réservé à init, qui refuserait ensuite de créer le sien. */
function assertNameFree(db: Db, name: string, ownId: string | null): void {
  const isReserved = groupNameKey(name) === groupNameKey(BREAK_GLASS_GROUP);
  if (isReserved) throw fail('BREAK_GLASS_PROTECTED', 'nom réservé à lockmaster init');
  // La base n'ignore la casse que pour l'ASCII : « ÉQUIPE » et « équipe » se comparent ici.
  const isTaken = listLocalGroups(db).some(
    (group) => group.id !== ownId && group.name.toLowerCase() === name.toLowerCase(),
  );
  if (isTaken) throw fail('GROUP_EXISTS', 'un groupe porte déjà ce nom');
}

export function createGroup(deps: IdentityDeps, caller: IdentityCaller, input: GroupInput): GroupDetail {
  const name = requireName(input.name);
  const { description } = input;
  assertDescription(description);
  return tx(deps.db, (t) => {
    requireAdminOrHost(t, deps, caller);
    assertNameFree(t, name, null);
    const step = stepOf(t, deps, caller);
    const id = ensureLocalGroup(t, { name, description, id: deps.newId(), breakGlass: false, now: step.now });
    recordChange(step, 'group.create', id, { name: neutralAuditText(name), breakGlass: false });
    return groupDetail(t, id);
  });
}

export function updateGroup(
  deps: IdentityDeps,
  caller: IdentityCaller,
  id: string,
  patch: Partial<GroupInput>,
): GroupDetail {
  return tx(deps.db, (t) => {
    requireAdminOrHost(t, deps, caller);
    const group = groupDetail(t, id);
    const name = patch.name === undefined ? group.name : requireName(patch.name);
    const description = patch.description ?? group.description;
    assertDescription(description);
    if (name !== group.name) {
      // init retrouve son groupe par son nom.
      if (group.breakGlass) throw fail('BREAK_GLASS_PROTECTED', 'un groupe de secours ne se renomme pas');
      assertNameFree(t, name, id);
    }
    updateLocalGroup(t, id, { name, description });
    const names = { from: neutralAuditText(group.name), to: neutralAuditText(name) };
    recordChange(stepOf(t, deps, caller), 'group.update', id, names);
    return groupDetail(t, id);
  });
}
