import type { GroupRoleTable, Role } from '../schema.js';
import type { AccountSecurityState } from './accounts.types.js';

// Types des accès d'administration aux groupes. Le code est dans group-admin.ts.

/** Groupe local ou d'annuaire, les deux natures de groupe qui portent des rôles (ADR-0010). */
export interface GroupRef {
  kind: GroupRoleTable['group_kind'];
  id: string;
}

export interface GroupRecord extends GroupRef {
  name: string;
  description: string;
  /** Groupe de secours (ADR-0010 §4) ; toujours faux pour un groupe d'annuaire. */
  breakGlass: boolean;
}

export interface GroupMember {
  accountId: string;
  username: string;
  disabled: boolean;
}

/** Titulaire du rôle admin, désactivé ou non. */
export interface AdminHolder extends Pick<AccountSecurityState, 'id' | 'authSource' | 'disabled' | 'disabledByHost'> {}

/** Liaison groupe -> rôle ; `repoId` null : rôle global. */
export interface GroupRoleRecord {
  id: string;
  group: GroupRef & Pick<GroupRecord, 'name'>;
  role: Role;
  repoId: string | null;
  repoName: string | null;
}

export interface NewGroupRoleBinding extends Pick<GroupRoleRecord, 'id' | 'role' | 'repoId'> {
  group: GroupRef;
  createdBy: string;
  now: number;
}
