import type { GroupRef } from '#db/repos/group-admin.types.js';
import type { Role } from '#db/schema.js';

// Changements qui modifient les droits d'un compte. Le code est dans access-change.ts.

export type AccessChange =
  | { kind: 'member.add'; groupId: string; accountId: string }
  | { kind: 'member.remove'; groupId: string; accountId: string }
  | { kind: 'role.add'; group: GroupRef; role: Role; repoId: string | null }
  | { kind: 'role.remove'; bindingId: string }
  | { kind: 'group.delete'; groupId: string }
  | { kind: 'account.enable'; accountId: string };
