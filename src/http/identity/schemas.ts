import { z } from 'zod';
import { isRepositoryName } from '#domain/repository-name.js';

// Requêtes des routes d'administration des identités. Formes et tailles seulement : les règles (politique de mot
// de passe, noms, portées) sont celles du service, communes avec la CLI.

const DEFAULT_PAGE = 50;
const MAX_PAGE = 200;
const DAY_MS = 24 * 3600 * 1000;

const id = z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/);
const shortText = z.string().max(500);
const password = z.string().min(1).max(1024);

export const idParams = z.strictObject({ id });
export const memberParams = z.strictObject({ id, accountId: id });
export const accountTokenParams = z.strictObject({ id, tokenId: id });

export const pageQuery = z.strictObject({
  limit: z.coerce.number().int().min(1).max(MAX_PAGE).default(DEFAULT_PAGE),
  cursor: id.optional(),
});
export const requestsQuery = z.strictObject({
  state: z.enum(['pending', 'applied', 'rejected', 'cancelled', 'expired', 'stale']).default('pending'),
});

export const newAccountBody = z.strictObject({
  username: z.string().min(1).max(64),
  password,
  displayName: shortText.default(''),
  email: shortText.default(''),
});
/** Profil, ou activation : deux actions aux règles différentes, donc jamais dans une même requête. */
export const accountPatchBody = z.union([
  z.strictObject({ disabled: z.boolean() }),
  z
    .strictObject({ displayName: shortText.optional(), email: shortText.optional() })
    .refine((patch) => patch.displayName !== undefined || patch.email !== undefined),
]);
export const passwordBody = z.strictObject({ password });

export const newGroupBody = z.strictObject({ name: z.string().min(1).max(64), description: shortText.default('') });
export const groupPatchBody = z
  .strictObject({ name: z.string().min(1).max(64).optional(), description: shortText.optional() })
  .refine((patch) => patch.name !== undefined || patch.description !== undefined);
export const memberBody = z.strictObject({ accountId: id });
export const roleBody = z.strictObject({
  group: z.strictObject({ kind: z.enum(['local', 'directory']), id }),
  role: z.enum(['admin', 'maintainer', 'uploader', 'auditor', 'reader']),
  /** Nom du dépôt, null pour un rôle global : toujours écrit, pour qu'un oubli ne donne pas un rôle global. */
  repo: z.string().refine(isRepositoryName).nullable(),
});

export const rejectBody = z.strictObject({ reason: shortText });

export const newTokenBody = z
  .strictObject({
    name: z.string().min(1).max(64),
    scopes: z.array(z.string().min(1).max(200)).min(1).max(100),
    expiresInDays: z.number().int().min(1).max(366),
  })
  .transform(({ name, scopes, expiresInDays }) => ({ name, scopes, lifetimeMs: expiresInDays * DAY_MS }));
