import { describeWebAccessContract, KNOWN_REPOSITORIES } from '#test/contracts/web-access.contract.js';
import { FakeWebAccess, type FakeWebGrant } from '#test/fakes/web-access.js';

describeWebAccessContract(() => {
  const access = new FakeWebAccess(KNOWN_REPOSITORIES);
  let sessions = 0;
  const signIn = (grants: FakeWebGrant[], mfaPending = false) => {
    sessions += 1;
    const cookie = `session=${sessions}`;
    access.signIn(cookie, grants, { mfaPending });
    return cookie;
  };
  return {
    access,
    readerOf: (repo) => signIn([{ permission: 'repo:read', repo }]),
    readerAwaitingMfa: () => signIn([{ permission: 'repo:read', repo: null }], true),
    withoutRights: () => signIn([]),
  };
});
