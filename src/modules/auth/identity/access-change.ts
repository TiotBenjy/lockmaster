import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { Db } from '#db/connection.js';
import { controllersOf, lastControlEvent } from '#db/repos/account-controllers.js';
import { accountSecurityState, findAccountById } from '#db/repos/accounts.js';
import type { AccountRecord } from '#db/repos/accounts.types.js';
import { findGroup, findGroupRole, groupMembers, listGroupRoles } from '#db/repos/group-admin.js';
import type { GroupMember, GroupRecord, GroupRef, GroupRoleRecord } from '#db/repos/group-admin.types.js';
import { isBreakGlassMember } from '#db/repos/groups.js';
import { listRepositories } from '#db/repos/repositories.js';
import type { Role } from '#db/schema.js';
import { LockmasterError } from '#domain/errors.js';
import type { AccessChange } from './access-change.types.js';
import type { AccessRequestSummary, Beneficiary } from './identity.types.js';
import { accountRoles, isPrivilegedAccount, isPrivilegedRole } from './privilege.js';

// Ce que vise un changement de droits, lu en base : groupe, rôles, membres, compte. Le même calcul sert à décider
// si les 4 yeux s'imposent, à décrire la demande à l'approbateur, et à prouver à l'application que rien n'a bougé.

/** Comptes décrits dans une demande. Une élévation n'en touche jamais plus (apply-change.ts) ; un retrait le peut. */
export const MAX_SHOWN_MEMBERS = 200;

const id = z.string().min(1).max(64);
const role = z.enum(['admin', 'maintainer', 'uploader', 'auditor', 'reader']);
const changeSchema: z.ZodType<AccessChange> = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('member.add'), groupId: id, accountId: id }),
  z.strictObject({ kind: z.literal('member.remove'), groupId: id, accountId: id }),
  z.strictObject({
    kind: z.literal('role.add'),
    group: z.strictObject({ kind: z.enum(['local', 'directory']), id }),
    role,
    repoId: id.nullable(),
  }),
  z.strictObject({ kind: z.literal('role.remove'), bindingId: id }),
  z.strictObject({ kind: z.literal('group.delete'), groupId: id }),
  z.strictObject({ kind: z.literal('account.enable'), accountId: id }),
]);

/** Texte stocké d'un changement : clés dans l'ordre du schéma, donc un même changement a toujours le même texte. */
export function serializeChange(change: AccessChange): string {
  return JSON.stringify(changeSchema.parse(change));
}

export function parseChange(text: string): AccessChange {
  return changeSchema.parse(JSON.parse(text));
}

/** État visé par un changement, au moment de la lecture. */
export interface ChangeTarget {
  group: GroupRecord | null;
  groupRoles: GroupRoleRecord[];
  /** Comptes dont les droits changeraient. */
  members: GroupMember[];
  account: AccountRecord | null;
  /** Rôle lié ou retiré. */
  role: { role: Role; repoId: string | null; repo: string | null } | null;
}

const notFound = (code: string, what: string) => new LockmasterError(code, `${what} inconnu`);

function requireGroup(db: Db, ref: GroupRef): GroupRecord {
  const group = findGroup(db, ref);
  if (group === undefined) throw notFound('GROUP_NOT_FOUND', 'groupe');
  return group;
}

export function requireAccount(db: Db, accountId: string): AccountRecord {
  const account = findAccountById(db, accountId);
  if (account === undefined) throw notFound('ACCOUNT_NOT_FOUND', 'compte');
  return account;
}

function repositoryName(db: Db, repoId: string | null): string | null {
  if (repoId === null) return null;
  const repo = listRepositories(db).find((candidate) => candidate.id === repoId);
  if (repo === undefined) throw notFound('REPO_NOT_FOUND', 'dépôt');
  return repo.name;
}

function groupTarget(db: Db, ref: GroupRef): Pick<ChangeTarget, 'group' | 'groupRoles'> {
  const group = requireGroup(db, ref);
  return { group, groupRoles: listGroupRoles(db, ref) };
}

/** Lit ce que vise le changement ; lève une erreur `..._NOT_FOUND` si l'un de ses éléments n'existe pas. */
export function readTarget(db: Db, change: AccessChange): ChangeTarget {
  switch (change.kind) {
    case 'member.add':
    case 'member.remove': {
      const account = requireAccount(db, change.accountId);
      const member = { accountId: account.id, username: account.username, disabled: account.disabled };
      const group = groupTarget(db, { kind: 'local', id: change.groupId });
      return { ...group, members: [member], account, role: null };
    }
    case 'role.add': {
      const bound = { role: change.role, repoId: change.repoId, repo: repositoryName(db, change.repoId) };
      const group = groupTarget(db, change.group);
      return { ...group, members: groupMembers(db, change.group), account: null, role: bound };
    }
    case 'role.remove': {
      const binding = findGroupRole(db, change.bindingId);
      if (binding === undefined) throw notFound('GROUP_ROLE_NOT_FOUND', 'rôle de groupe');
      const bound = { role: binding.role, repoId: binding.repoId, repo: binding.repoName };
      const group = groupTarget(db, binding.group);
      return { ...group, members: groupMembers(db, binding.group), account: null, role: bound };
    }
    case 'group.delete': {
      const ref = { kind: 'local', id: change.groupId } as const;
      return { ...groupTarget(db, ref), members: groupMembers(db, ref), account: null, role: null };
    }
    case 'account.enable': {
      const account = requireAccount(db, change.accountId);
      return { group: null, groupRoles: [], members: [], account, role: null };
    }
  }
}

/** Groupe de secours, ou groupe qui porte déjà admin ou maintainer. */
export function isPrivilegedGroup(group: GroupRecord, roles: readonly GroupRoleRecord[]): boolean {
  return group.breakGlass || roles.some((binding) => isPrivilegedRole(binding.role));
}

/** Vrai si le changement exige les 4 yeux (SEC-18). */
export function needsFourEyes(db: Db, change: AccessChange, target: ChangeTarget): boolean {
  if (change.kind === 'account.enable') return isPrivilegedAccount(db, change.accountId);
  if (change.kind === 'role.add' || change.kind === 'role.remove') {
    return target.role !== null && isPrivilegedRole(target.role.role);
  }
  return target.group !== null && isPrivilegedGroup(target.group, target.groupRoles);
}

const ELEVATIONS: ReadonlySet<AccessChange['kind']> = new Set(['member.add', 'role.add', 'account.enable']);

/** Vrai si le changement donne (ou rend) admin, maintainer ou un accès de secours ; faux s'il ne fait que retirer. */
export function isElevation(db: Db, change: AccessChange, target: ChangeTarget): boolean {
  return ELEVATIONS.has(change.kind) && needsFourEyes(db, change, target);
}

/**
 * Empreinte de tout ce dont dépend l'effet du changement. Elle couvre, pour chaque compte visé, le mot de passe,
 * l'adresse, le second facteur et ses contrôleurs : sinon le demandeur pourrait en prendre le contrôle entre la
 * demande et l'approbation. Les membres d'un groupe d'annuaire n'y sont pas : l'annuaire les change à chaque
 * synchronisation.
 */
export function stateDigest(db: Db, change: AccessChange, target: ChangeTarget): string {
  const isDirectoryGroup = target.group?.kind === 'directory';
  const accountIds = new Set(isDirectoryGroup ? [] : target.members.map((member) => member.accountId));
  if (target.account !== null) accountIds.add(target.account.id);
  const accounts = [...accountIds].sort().map((accountId) => ({
    security: accountSecurityState(db, accountId),
    control: lastControlEvent(db, accountId) ?? null,
    breakGlass: isBreakGlassMember(db, accountId),
  }));
  const roles = target.groupRoles.map((binding) => [binding.id, binding.role, binding.repoId]);
  const ownRoles = change.kind === 'account.enable' ? accountRoles(db, change.accountId) : [];
  const state = JSON.stringify([change, target.group, roles, target.role, accounts, ownRoles]);
  return createHash('sha256').update(state, 'utf8').digest('hex');
}

function describe(db: Db, accountId: string): Beneficiary {
  const { username, disabled, email, createdAt, totpEnabled, createdBy } = requireAccount(db, accountId);
  const creator = createdBy === null ? undefined : findAccountById(db, createdBy);
  const creatorName = creator?.username ?? createdBy;
  const controllers = controllersOf(db, accountId);
  return { accountId, username, disabled, email, createdAt, totpEnabled, createdBy: creatorName, controllers };
}

export function summarize(db: Db, target: ChangeTarget): AccessRequestSummary {
  const { group, account, role: bound, members } = target;
  let currentRoles = target.groupRoles.map((binding) => ({ role: binding.role, repo: binding.repoName }));
  if (group === null && account !== null) {
    currentRoles = accountRoles(db, account.id).map((held) => ({ role: held.role, repo: held.repo }));
  }
  return {
    group: group && { kind: group.kind, id: group.id, name: group.name, breakGlass: group.breakGlass },
    currentRoles,
    role: bound && { role: bound.role, repo: bound.repo },
    account: account && describe(db, account.id),
    members: members.slice(0, MAX_SHOWN_MEMBERS).map((member) => describe(db, member.accountId)),
    memberCount: members.length,
    membersTruncated: members.length > MAX_SHOWN_MEMBERS,
  };
}
