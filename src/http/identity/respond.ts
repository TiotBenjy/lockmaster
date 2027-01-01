import type { FastifyReply, FastifyRequest } from 'fastify';
import { BlockingAccountsError } from '#auth/identity/holder-control.js';
import type { ChangeOutcome, IdentityCaller } from '#auth/identity/identity.types.js';
import { LockmasterError } from '#domain/errors.js';
import { sendError } from '../errors.js';

// Réponses communes aux routes d'administration des identités (docs/06 §2).

/** Statut HTTP des erreurs métier ; toute autre erreur reste une erreur interne générique. */
const IDENTITY_ERRORS: Readonly<Record<string, number>> = {
  SESSION_REQUIRED: 403,
  ACCESS_DENIED: 403,
  ACCESS_FOUR_EYES: 403,
  ACCESS_APPROVER_RECENT: 403,
  ACCESS_APPROVER_CONTROLLER: 403,
  ACCOUNT_PRIVILEGED: 403,
  TOKEN_SCOPE_DENIED: 403,
  TOKEN_BREAK_GLASS: 403,
  ACCOUNT_NOT_FOUND: 404,
  GROUP_NOT_FOUND: 404,
  GROUP_MEMBER_NOT_FOUND: 404,
  GROUP_ROLE_NOT_FOUND: 404,
  REPO_NOT_FOUND: 404,
  TOKEN_NOT_FOUND: 404,
  ACCESS_REQUEST_NOT_FOUND: 404,
  ACCOUNT_EXISTS: 409,
  ACCOUNT_DIRECTORY: 409,
  ACCOUNT_DISABLED: 409,
  ACCOUNT_NOT_DISABLED: 409,
  ACCOUNT_PASSWORD_KNOWN: 409,
  ACCESS_TOO_MANY_MEMBERS: 409,
  GROUP_EXISTS: 409,
  GROUP_MEMBER_EXISTS: 409,
  GROUP_ROLE_EXISTS: 409,
  BREAK_GLASS_PROTECTED: 409,
  BREAK_GLASS_LOCAL_ONLY: 409,
  LAST_ADMIN: 409,
  TOKEN_REVOKED: 409,
  ACCESS_REQUEST_EXISTS: 409,
  ACCESS_REQUEST_CLOSED: 409,
  ACCESS_REQUEST_EXPIRED: 409,
  ACCESS_REQUEST_STALE: 409,
  ACCOUNT_INVALID: 422,
  PASSWORD_WEAK: 422,
  PASSWORD_INVALID: 422,
  GROUP_INVALID: 422,
  ROLE_SCOPE_INVALID: 422,
  ACCESS_REASON_REQUIRED: 422,
  TOKEN_INVALID: 422,
  PASSWORD_HASHER_BUSY: 503,
};

type Handler = (caller: IdentityCaller, request: FastifyRequest, reply: FastifyReply) => unknown;

/** Appelant reconnu par le crochet d'autorisation : jeton sous /api/v1, session ailleurs ; jamais les deux. */
function callerOf({ principal, webPrincipal, ip }: FastifyRequest): IdentityCaller | null {
  if (principal !== null) return { kind: 'token', accountId: principal.userId, tokenId: principal.tokenId, ip };
  if (webPrincipal === null) return null;
  return { kind: 'session', accountId: webPrincipal.userId, sessionId: webPrincipal.sessionId, ip };
}

/** Gestionnaire qui reçoit l'appelant et traduit les erreurs métier en statut HTTP. */
export function identityHandler(handler: Handler) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    const caller = callerOf(request);
    if (caller === null) return sendError(reply, request, 401);
    try {
      return await handler(caller, request, reply);
    } catch (error) {
      if (!(error instanceof LockmasterError)) throw error;
      const status = IDENTITY_ERRORS[error.code];
      if (status === undefined) throw error;
      request.log.info({ event: 'identity.request_rejected', code: error.code, ip: request.ip }, 'request rejected');
      const accounts = error instanceof BlockingAccountsError ? error.accounts : undefined;
      return sendError(reply, request, status, error.code, accounts);
    }
  };
}

/** 200 : changement appliqué ; 202 : demande ouverte, en attente d'un autre admin ou du délai (SEC-18). */
export function sendOutcome(reply: FastifyReply, outcome: ChangeOutcome) {
  return reply.code(outcome.status === 'applied' ? 200 : 202).send(outcome);
}
