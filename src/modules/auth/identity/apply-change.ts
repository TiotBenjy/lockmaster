import type { Db } from '#db/connection.js';
import { enableAccountRow, markAccountElevated } from '#db/repos/accounts.js';
import {
  deleteGroupRole,
  deleteLocalGroup,
  groupMembers,
  insertGroupRole,
  removeGroupMember,
} from '#db/repos/group-admin.js';
import { addGroupMember, effectiveRoles } from '#db/repos/groups.js';
import { neutralAuditText } from '#domain/audit.js';
import { LockmasterError } from '#domain/errors.js';
import { type ChangeTarget, isElevation, MAX_SHOWN_MEMBERS } from './access-change.js';
import type { AccessChange } from './access-change.types.js';
import { assertHoldersInControl } from './holder-control.js';
import type { IdentityStep } from './identity.types.js';
import { recordChange } from './identity-audit.js';
import { withRoleEffects } from './role-effects.js';

// Application d'un changement de droits, une fois son autorisation acquise : directe, ou par une demande à 4 yeux.
// Les règles qui ne dépendent pas de l'auteur sont vérifiées ici, donc à la demande comme à l'application.

type MemberChange = Extract<AccessChange, { groupId: string; accountId: string }>;
type NewRole = Extract<AccessChange, { kind: 'role.add' }>;

const fail = (code: string, message: string) => new LockmasterError(code, message);

function assertMembership(db: Db, change: MemberChange, target: ChangeTarget): void {
  const members = groupMembers(db, { kind: 'local', id: change.groupId });
  const isMember = members.some((member) => member.accountId === change.accountId);
  if (change.kind === 'member.remove') {
    if (!isMember) throw fail('GROUP_MEMBER_NOT_FOUND', 'compte absent du groupe');
    return;
  }
  if (isMember) throw fail('GROUP_MEMBER_EXISTS', 'compte déjà dans le groupe');
  // Un compte d'annuaire ne se connecte pas quand l'annuaire est en panne : il ne dépannerait personne.
  if (target.group?.breakGlass === true && target.account?.authSource !== 'local') {
    throw fail('BREAK_GLASS_LOCAL_ONLY', "un groupe de secours n'admet que des comptes locaux");
  }
}

function assertNewRole(change: NewRole, target: ChangeTarget): void {
  const isGlobalOnly = change.role === 'admin' || change.role === 'auditor';
  if (isGlobalOnly && change.repoId !== null) {
    throw fail('ROLE_SCOPE_INVALID', `le rôle ${change.role} est uniquement global`);
  }
  const exists = target.groupRoles.some((held) => held.role === change.role && held.repoId === change.repoId);
  if (exists) throw fail('GROUP_ROLE_EXISTS', 'le groupe porte déjà ce rôle');
}

/**
 * L'approbateur d'une élévation lit chaque bénéficiaire : une liste trop longue pour être relue se découpe en groupes.
 * Un retrait n'a pas de plafond : il ne doit jamais être empêché par la taille du groupe.
 */
function assertReviewable(target: ChangeTarget): void {
  if (target.members.length <= MAX_SHOWN_MEMBERS) return;
  const message = `plus de ${MAX_SHOWN_MEMBERS} comptes élevés : à répartir en plusieurs groupes`;
  throw fail('ACCESS_TOO_MANY_MEMBERS', message);
}

/** Règles valables pour tout auteur ; lève une erreur au code stable. */
export function assertApplicable(db: Db, change: AccessChange, target: ChangeTarget): void {
  const isBreakGlass = target.group?.breakGlass === true;
  switch (change.kind) {
    case 'member.add':
    case 'member.remove':
      assertMembership(db, change, target);
      break;
    case 'role.add':
      assertNewRole(change, target);
      break;
    case 'role.remove':
      if (isBreakGlass && target.role?.role === 'admin') {
        throw fail('BREAK_GLASS_PROTECTED', 'un groupe de secours garde toujours son rôle admin');
      }
      break;
    case 'group.delete':
      if (isBreakGlass) throw fail('BREAK_GLASS_PROTECTED', 'un groupe de secours ne se supprime pas');
      break;
    case 'account.enable':
      if (target.account?.disabled !== true) throw fail('ACCOUNT_NOT_DISABLED', "le compte n'est pas désactivé");
  }
  if (!isElevation(db, change, target)) return;
  assertReviewable(target);
  assertHoldersInControl(db, target);
}

/** Écriture d'un changement et entrée d'audit qui l'accompagne. */
interface Effect {
  write: () => unknown;
  action: string;
  auditTarget: string;
  details: Record<string, unknown>;
}

function enableAccount({ t, now }: IdentityStep, accountId: string): void {
  enableAccountRow(t, accountId);
  // Le compte retrouve d'un coup tous ses droits : même période d'attente qu'une élévation (SEC-08).
  if (effectiveRoles(t, accountId).length > 0) markAccountElevated(t, accountId, now);
}

function effectOf(step: IdentityStep, change: AccessChange, target: ChangeTarget): Effect {
  const { t, deps, now, actor } = step;
  const group = neutralAuditText(target.group?.name ?? '');
  const members = target.members.length;
  const scope = target.role?.repo ?? 'global';
  switch (change.kind) {
    case 'member.add': {
      const { groupId, accountId } = change;
      const write = () => addGroupMember(t, { groupId, accountId, addedBy: actor, now });
      return { write, action: 'group.member_add', auditTarget: groupId, details: { group, accountId } };
    }
    case 'member.remove': {
      const { groupId, accountId } = change;
      const write = () => removeGroupMember(t, groupId, accountId);
      return { write, action: 'group.member_remove', auditTarget: groupId, details: { group, accountId } };
    }
    case 'role.add': {
      const { role, repoId } = change;
      const binding = { id: deps.newId(), group: change.group, role, repoId, createdBy: actor, now };
      const write = () => insertGroupRole(t, binding);
      const details = { group, role, scope, members };
      return { write, action: 'group.role_grant', auditTarget: change.group.id, details };
    }
    case 'role.remove': {
      const write = () => deleteGroupRole(t, change.bindingId);
      const details = { group, role: target.role?.role ?? '', scope, members };
      return { write, action: 'group.role_revoke', auditTarget: target.group?.id ?? change.bindingId, details };
    }
    case 'group.delete': {
      const write = () => deleteLocalGroup(t, change.groupId);
      return { write, action: 'group.delete', auditTarget: change.groupId, details: { group, members } };
    }
    case 'account.enable': {
      const write = () => enableAccount(step, change.accountId);
      return { write, action: 'account.enable', auditTarget: change.accountId, details: {} };
    }
  }
}

/** Applique le changement et l'audite ; l'appelant a vérifié l'autorisation et `assertApplicable`. */
export function applyChange(step: IdentityStep, change: AccessChange, target: ChangeTarget): void {
  const { write, action, auditTarget, details } = effectOf(step, change, target);
  const accountIds = target.members.map((member) => member.accountId);
  recordChange(step, action, auditTarget, details);
  withRoleEffects(step, accountIds, write);
}
