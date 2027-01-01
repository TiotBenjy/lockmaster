import { listAccessRequests } from '#db/repos/access-requests.js';
import { listGroupRoles } from '#db/repos/group-admin.js';
import { findRepository } from '#db/repos/repositories.js';
import { LockmasterError } from '#domain/errors.js';
import {
  approveRequest,
  cancelRequest,
  isSoleAdministrator,
  rejectRequest,
  settleRequests,
  submitChange,
  viewRequest,
} from './access-requests.js';
import { accountDetail, accountList, createAccount, disableAccount, setPassword, updateProfile } from './accounts.js';
import { createGroup, groupDetail, groupList, updateGroup } from './groups.js';
import { releaseAccount } from './holder-control.js';
import type { IdentityDeps, IdentityService } from './identity.types.js';
import { accountTokens, createOwnToken, ownTokens, revokeAccountToken, revokeOwnToken } from './tokens.js';

// Administration des identités, unique pour l'API, l'interface web et la CLI (docs/02 §3.5).

/** Demandes rendues par état : au-delà, les plus anciennes restent dans l'audit. */
const MAX_LISTED_REQUESTS = 200;

export function createIdentityService(deps: IdentityDeps): IdentityService {
  const { db } = deps;
  return {
    listAccounts: (page) => accountList(db, page),
    account: (id) => accountDetail(db, id),
    createAccount: (caller, input) => createAccount(deps, caller, input),
    updateProfile: (caller, id, patch) => updateProfile(deps, caller, id, patch),
    disableAccount: (caller, id) => disableAccount(deps, caller, id),
    setPassword: (caller, id, password) => setPassword(deps, caller, id, password),
    releaseAccount: (caller, id) => releaseAccount(deps, caller, id),
    accountTokens: (id) => accountTokens(db, id),
    revokeAccountToken: (caller, accountId, tokenId) => revokeAccountToken(deps, caller, accountId, tokenId),

    listGroups: () => groupList(db),
    group: (id) => groupDetail(db, id),
    createGroup: (caller, input) => createGroup(deps, caller, input),
    updateGroup: (caller, id, patch) => updateGroup(deps, caller, id, patch),
    listGroupRoles: () => listGroupRoles(db),

    submit: (caller, change) => submitChange(deps, caller, change),
    bindRole(caller, { group, role, repo }) {
      const repoId = repo === null ? null : findRepository(db, repo)?.id;
      if (repoId === undefined) throw new LockmasterError('REPO_NOT_FOUND', 'dépôt inconnu');
      return submitChange(deps, caller, { kind: 'role.add', group, role, repoId });
    },
    listRequests: (state) => ({
      items: listAccessRequests(db, state, MAX_LISTED_REQUESTS).map(viewRequest),
      soleAdministrator: isSoleAdministrator(db),
    }),
    approve: (caller, requestId) => approveRequest(deps, caller, requestId),
    reject: (caller, requestId, reason) => rejectRequest(deps, caller, requestId, reason),
    cancel: (caller, requestId) => cancelRequest(deps, caller, requestId),
    settle: () => settleRequests(deps),

    ownTokens: (caller) => ownTokens(deps, caller),
    createOwnToken: (caller, input) => createOwnToken(deps, caller, input),
    revokeOwnToken: (caller, tokenId) => revokeOwnToken(deps, caller, tokenId),
  };
}
