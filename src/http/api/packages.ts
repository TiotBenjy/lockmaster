import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { LockmasterError } from '#domain/errors.js';
import type { IngestInput } from '#pipeline/ingest.types.js';
import { sendError } from '../errors.js';
import type { ApiServices } from './types.js';

// Upload d'un paquet (docs/06 §2, docs/04 §2.1) : `PUT|POST /api/v1/repos/:repo/packages`, corps brut
// lu en flux (jamais mis en mémoire par Fastify), hash attendu facultatif dans
// X-Lockmaster-Expected-SHA256. 202 pour un nouveau paquet, 200 pour un contenu déjà reçu. Le multipart
// de docs/06 n'est pas encore accepté.

const PACKAGE_TYPES = ['application/octet-stream', 'application/vnd.debian.binary-package'];

const paramsSchema = z.strictObject({ repo: z.string().min(1).max(64) });
const sha256Schema = z.string().regex(/^[0-9a-f]{64}$/);

/** Statut HTTP de chaque refus métier ; un code absent de cette table est une erreur interne. */
const UPLOAD_ERRORS: Readonly<Record<string, number>> = {
  BLOB_EMPTY: 400,
  BLOB_ABORTED: 400,
  BLOB_TOO_LARGE: 413,
  BLOB_HASH_MISMATCH: 422,
  PKG_INVALID: 422,
  PKG_ANALYSIS_FAILED: 422,
  PKG_FORMAT_UNSUPPORTED: 422,
  PKG_NAME_NOT_ALLOWED: 422,
  PKG_ARCH_NOT_ALLOWED: 422,
  PKG_CLAIM_NOT_ALLOWED: 422,
  PKG_NOT_INDEXABLE: 422,
  PKG_NOT_SIGNABLE: 422,
  PUBLISHED_PATH_INVALID: 422,
  PKG_DUPLICATE: 409,
  PKG_PATH_COLLISION: 409,
  PKG_QUOTA_EXCEEDED: 429,
  UPLOAD_NOT_ALLOWED: 403,
  STORAGE_FULL: 503,
  UPLOAD_RETRY: 503,
};

/** Nombre d'uploads en cours par compte : au-delà, 429 (limits.uploads_concurrent_per_principal). */
class UploadSlots {
  readonly #running = new Map<string, number>();
  readonly #max: number;

  constructor(max: number) {
    this.#max = max;
  }

  acquire(userId: string): boolean {
    const running = this.#running.get(userId) ?? 0;
    if (running >= this.#max) return false;
    this.#running.set(userId, running + 1);
    return true;
  }

  release(userId: string): void {
    const running = (this.#running.get(userId) ?? 1) - 1;
    if (running <= 0) this.#running.delete(userId);
    else this.#running.set(userId, running);
  }
}

function declaredLengthTooLarge(request: FastifyRequest, max: number): boolean {
  const header = request.headers['content-length'];
  if (header === undefined) return false;
  const length = Number(header);
  return Number.isSafeInteger(length) && length > max;
}

/** Annule la réception si le client coupe la connexion avant la réponse. */
function abortOnDisconnect(reply: FastifyReply): AbortSignal {
  const controller = new AbortController();
  // `close` de la requête suit aussi la fin normale du corps : seule la fermeture de la réponse avant
  // son envoi complet signale un client parti.
  reply.raw.once('close', () => {
    if (!reply.raw.writableFinished) controller.abort();
  });
  return controller.signal;
}

/** Vrai si le corps est resté un flux brut (type de contenu d'un paquet, voir `PACKAGE_TYPES`). */
function isRawBody(request: FastifyRequest): boolean {
  const mediaType = request.headers['content-type']?.split(';')[0]?.trim().toLowerCase();
  return mediaType !== undefined && PACKAGE_TYPES.includes(mediaType);
}

async function upload(services: ApiServices, slots: UploadSlots, request: FastifyRequest, reply: FastifyReply) {
  if (!isRawBody(request)) return sendError(reply, request, 415);
  const principal = request.principal;
  const params = paramsSchema.safeParse(request.params);
  if (principal === null || !params.success) return sendError(reply, request, 400);
  const repoName = params.data.repo;
  const authorization = request.headers.authorization;
  const input: IngestInput = {
    repoName,
    body: request.body as AsyncIterable<Uint8Array>,
    uploader: {
      userId: principal.userId,
      actor: `token:${principal.tokenId}`,
      ip: request.ip,
      stillAllowed: () => services.stillAllowed(authorization, repoName),
    },
    signal: abortOnDisconnect(reply),
  };
  const expected = request.headers['x-lockmaster-expected-sha256'];
  if (expected !== undefined) {
    const parsed = sha256Schema.safeParse(expected);
    if (!parsed.success) return sendError(reply, request, 400);
    input.expectedSha256 = parsed.data;
  }
  if (declaredLengthTooLarge(request, services.maxUploadBytes)) return sendError(reply, request, 413);
  if (!slots.acquire(principal.userId)) return sendError(reply, request, 429);
  try {
    const result = await services.uploadPackage(input);
    const status = result.created ? 202 : 200;
    return reply.code(status).send({ id: result.packageId, state: result.state });
  } catch (error) {
    if (!(error instanceof LockmasterError)) throw error;
    const status = UPLOAD_ERRORS[error.code];
    if (status === undefined) throw error;
    // Trace d'enquête : jeton, dépôt et adresse, jamais le contenu ni le nom de fichier envoyé.
    const context = { tokenId: principal.tokenId, repo: repoName, ip: request.ip };
    request.log.info({ event: 'pkg.upload_rejected', code: error.code, ...context }, 'upload rejected');
    return sendError(reply, request, status, error.code);
  } finally {
    slots.release(principal.userId);
  }
}

export function registerPackageRoutes(app: FastifyInstance, services: ApiServices): void {
  // Le corps reste un flux : la limite de taille est appliquée par l'écriture du blob.
  app.addContentTypeParser(PACKAGE_TYPES, (_request, payload, done) => done(null, payload));
  const slots = new UploadSlots(services.uploadsPerPrincipal);
  // Corps long : http.request_timeout remplace le délai court des requêtes ordinaires (docs/02 §3.6).
  const config = { perm: 'pkg:upload', repoParam: 'repo', longBody: true } as const;
  const handler = (request: FastifyRequest, reply: FastifyReply) => upload(services, slots, request, reply);
  app.put('/api/v1/repos/:repo/packages', { config }, handler);
  app.post('/api/v1/repos/:repo/packages', { config }, handler);
}
