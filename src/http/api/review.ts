import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { LockmasterError } from '#domain/errors.js';
import { isRepositoryName } from '#domain/repository-name.js';
import { sendError } from '../errors.js';
import type { ApiServices } from './types.js';

// File de revue, décisions humaines et exceptions (docs/06 §2, docs/04 §4). La portée de chaque route est
// vérifiée par le crochet d'autorisation avant le gestionnaire : dépôt du paquet ou de l'exception
// (`repoOf`), ou permission sur un dépôt au moins pour les listes, filtrées ensuite par dépôt (`anyRepo`).
// La création d'une exception relit sa portée dans le corps, côté service.

const ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const repositoryName = z.string().refine(isRepositoryName);
const idParams = z.strictObject({ id: z.string().regex(ULID) });
const reviewQuery = z.strictObject({
  repo: repositoryName.optional(),
  sort: z.enum(['age', 'severity']).default('age'),
});
const vulnId = z.string().min(1).max(80);
const decisionBody = z.strictObject({
  verdict: z.enum(['allow', 'block']),
  reason: z.string().max(2000),
  waiver: z
    .strictObject({ vulnId, expiresAt: z.number().int().positive(), allPackages: z.boolean().optional() })
    .optional(),
});
const waiverBody = z.strictObject({
  vulnId,
  packageName: z.string().max(128).nullable().default(null),
  repo: repositoryName.nullable().default(null),
  reason: z.string().max(2000),
  expiresAt: z.number().int().positive(),
});

/** Statut HTTP des erreurs métier ; toute autre erreur reste une erreur interne générique. */
const REVIEW_ERRORS: Record<string, number> = {
  PKG_NOT_FOUND: 404,
  WAIVER_NOT_FOUND: 404,
  REPO_NOT_FOUND: 404,
  ACCESS_DENIED: 403,
  REVIEW_FOUR_EYES: 403,
  REVIEW_ACTOR_INVALID: 403,
  REVIEW_NOT_DECIDABLE: 409,
  PKG_STATE_CONFLICT: 409,
  PKG_CLAIM_NOT_ALLOWED: 409,
  PKG_NOT_SIGNABLE: 409,
  CHANNEL_BUDGET_EXCEEDED: 409,
  INDEX_COST_UNKNOWN: 409,
  WAIVER_ALREADY_REVOKED: 409,
  REVIEW_REASON_REQUIRED: 422,
  WAIVER_INVALID: 422,
};

function idOf(params: unknown): string | undefined {
  const parsed = idParams.safeParse(params);
  return parsed.success ? parsed.data.id : undefined;
}

function sendBusinessError(reply: FastifyReply, request: FastifyRequest, error: unknown) {
  if (!(error instanceof LockmasterError)) throw error;
  const status = REVIEW_ERRORS[error.code];
  if (status === undefined) throw error;
  request.log.info({ event: 'review.request_rejected', code: error.code, ip: request.ip }, 'review request rejected');
  return sendError(reply, request, status, error.code);
}

export function registerReviewRoutes(app: FastifyInstance, services: ApiServices): void {
  const reviewList = { perm: 'review:decide', anyRepo: true, readAlternative: true } as const;
  app.get('/api/v1/review', { config: reviewList }, async (request, reply) => {
    const query = reviewQuery.safeParse(request.query);
    const principal = request.principal;
    if (!query.success || principal === null) return sendError(reply, request, 400);
    const filter = { sort: query.data.sort, ...(query.data.repo === undefined ? {} : { repo: query.data.repo }) };
    return { items: services.reviewQueue(principal, filter) };
  });

  // Portée : dépôt du paquet ; un paquet inconnu ou d'un dépôt hors portée donne 403 sans le distinguer.
  const decisionScope = {
    perm: 'review:decide',
    repoOf: (params: unknown) => {
      const id = idOf(params);
      if (id === undefined) return undefined;
      return services.packageRepository(id);
    },
  } as const;
  app.post('/api/v1/packages/:id/decisions', { config: decisionScope }, async (request, reply) => {
    const packageId = idOf(request.params);
    const body = decisionBody.safeParse(request.body);
    const principal = request.principal;
    if (packageId === undefined || !body.success || principal === null) return sendError(reply, request, 400);
    const { verdict, reason, waiver } = body.data;
    try {
      const input = { packageId, verdict, reason, ...(waiver === undefined ? {} : { waiver }) };
      const result = services.decidePackage(principal, request.ip, input);
      return reply.code(200).send(result);
    } catch (error) {
      return sendBusinessError(reply, request, error);
    }
  });

  const waiverList = { perm: 'waiver:manage', anyRepo: true, readAlternative: true } as const;
  app.get('/api/v1/waivers', { config: waiverList }, async (request, reply) => {
    const principal = request.principal;
    if (principal === null) return sendError(reply, request, 401);
    return { items: services.listWaivers(principal) };
  });

  // Portée dans le corps : createWaiver revérifie waiver:manage sur le dépôt demandé (global : rôle global).
  app.post('/api/v1/waivers', { config: { perm: 'waiver:manage', scopeFromBody: true } }, async (request, reply) => {
    const body = waiverBody.safeParse(request.body);
    const principal = request.principal;
    if (!body.success || principal === null) return sendError(reply, request, 400);
    const { vulnId: id, packageName, repo, reason, expiresAt } = body.data;
    try {
      const waiver = services.createWaiver(principal, request.ip, {
        vulnId: id,
        packageName,
        repoName: repo,
        reason,
        expiresAt,
      });
      return reply.code(201).send(waiver);
    } catch (error) {
      return sendBusinessError(reply, request, error);
    }
  });

  // Portée : dépôt de l'exception ; une exception globale exige le rôle global.
  const revocationScope = {
    perm: 'waiver:manage',
    repoOf: (params: unknown) => {
      const id = idOf(params);
      if (id === undefined) return undefined;
      return services.waiverRepository(id);
    },
  } as const;
  app.delete('/api/v1/waivers/:id', { config: revocationScope }, async (request, reply) => {
    const id = idOf(request.params);
    const principal = request.principal;
    if (id === undefined || principal === null) return sendError(reply, request, 400);
    try {
      services.revokeWaiver(principal, request.ip, id);
      return reply.code(204).send();
    } catch (error) {
      return sendBusinessError(reply, request, error);
    }
  });
}
