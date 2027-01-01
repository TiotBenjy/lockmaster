import type { FastifyInstance } from 'fastify';
import type { AccountProfilePatch, IdentityCaller, IdentityService } from '#auth/identity/identity.types.js';
import { sendError } from '../errors.js';
import { identityHandler, sendOutcome } from './respond.js';
import { accountPatchBody, accountTokenParams, idParams, newAccountBody, pageQuery, passwordBody } from './schemas.js';

// Comptes et jetons des comptes (docs/06 §2).

const READ = { config: { perm: 'user:manage', readAlternative: true } } as const;
const WRITE = { config: { perm: 'user:manage' } } as const;

export function registerAccountReads(app: FastifyInstance, identity: IdentityService): void {
  app.get('/api/v1/users', READ, async (request, reply) => {
    const query = pageQuery.safeParse(request.query);
    if (!query.success) return sendError(reply, request, 400);
    return identity.listAccounts({ after: query.data.cursor, limit: query.data.limit });
  });
  app.get(
    '/api/v1/users/:id',
    READ,
    identityHandler((_caller, request, reply) => {
      const params = idParams.safeParse(request.params);
      if (!params.success) return sendError(reply, request, 400);
      return identity.account(params.data.id);
    }),
  );
  app.get(
    '/api/v1/users/:id/tokens',
    READ,
    identityHandler((_caller, request, reply) => {
      const params = idParams.safeParse(request.params);
      if (!params.success) return sendError(reply, request, 400);
      return { items: identity.accountTokens(params.data.id) };
    }),
  );
}

function profilePatch(body: { displayName?: string | undefined; email?: string | undefined }): AccountProfilePatch {
  const patch: AccountProfilePatch = {};
  if (body.displayName !== undefined) patch.displayName = body.displayName;
  if (body.email !== undefined) patch.email = body.email;
  return patch;
}

export function registerAccountCreation(app: FastifyInstance, identity: IdentityService): void {
  app.post(
    '/admin/users',
    WRITE,
    identityHandler(async (caller, request, reply) => {
      const body = newAccountBody.safeParse(request.body);
      if (!body.success) return sendError(reply, request, 400);
      return reply.code(201).send(await identity.createAccount(caller, body.data));
    }),
  );
}

/** `prefix` : `/admin` (session), ou `/api/v1` : un jeton n'y obtient que la désactivation et la révocation. */
export function registerAccountChanges(app: FastifyInstance, prefix: string, identity: IdentityService): void {
  const setDisabled = (caller: IdentityCaller, accountId: string, disabled: boolean) => {
    if (!disabled) return identity.submit(caller, { kind: 'account.enable', accountId });
    identity.disableAccount(caller, accountId);
    return { status: 'applied' } as const;
  };
  app.patch(
    `${prefix}/users/:id`,
    WRITE,
    identityHandler((caller, request, reply) => {
      const params = idParams.safeParse(request.params);
      const body = accountPatchBody.safeParse(request.body);
      if (!params.success || !body.success) return sendError(reply, request, 400);
      const { id } = params.data;
      if (!('disabled' in body.data)) return identity.updateProfile(caller, id, profilePatch(body.data));
      const outcome = setDisabled(caller, id, body.data.disabled);
      if (outcome.status === 'pending') return sendOutcome(reply, outcome);
      return identity.account(id);
    }),
  );

  app.delete(
    `${prefix}/users/:id/tokens/:tokenId`,
    WRITE,
    identityHandler((caller, request, reply) => {
      const params = accountTokenParams.safeParse(request.params);
      if (!params.success) return sendError(reply, request, 400);
      identity.revokeAccountToken(caller, params.data.id, params.data.tokenId);
      return reply.code(204).send();
    }),
  );
}

/** Mot de passe posé par un admin : par session seulement, donc sans équivalent sous /api/v1 (SEC-08). */
export function registerPasswordRoute(app: FastifyInstance, identity: IdentityService): void {
  app.post(
    '/admin/users/:id/password',
    WRITE,
    identityHandler(async (caller, request, reply) => {
      const params = idParams.safeParse(request.params);
      const body = passwordBody.safeParse(request.body);
      if (!params.success || !body.success) return sendError(reply, request, 400);
      await identity.setPassword(caller, params.data.id, body.data.password);
      return reply.code(204).send();
    }),
  );
}
