import type { FastifyInstance } from 'fastify';
import type { AccessChange } from '#auth/identity/access-change.types.js';
import type { GroupInput, IdentityService } from '#auth/identity/identity.types.js';
import { sendError } from '../errors.js';
import { identityHandler, sendOutcome } from './respond.js';
import { groupPatchBody, idParams, memberBody, memberParams, newGroupBody, roleBody } from './schemas.js';

// Groupes locaux, membres et liaisons groupe -> rôle (docs/06 §2, ADR-0010). Un changement de droits rend 200 s'il
// est appliqué, 202 avec la demande s'il attend les 4 yeux (SEC-18).

const READ = { config: { perm: 'user:manage', readAlternative: true } } as const;
const WRITE = { config: { perm: 'user:manage' } } as const;

export function registerGroupReads(app: FastifyInstance, identity: IdentityService): void {
  app.get('/api/v1/groups', READ, async () => ({ items: identity.listGroups() }));
  app.get(
    '/api/v1/groups/:id',
    READ,
    identityHandler((_caller, request, reply) => {
      const params = idParams.safeParse(request.params);
      if (!params.success) return sendError(reply, request, 400);
      return identity.group(params.data.id);
    }),
  );
  app.get(
    '/api/v1/groups/:id/members',
    READ,
    identityHandler((_caller, request, reply) => {
      const params = idParams.safeParse(request.params);
      if (!params.success) return sendError(reply, request, 400);
      return { items: identity.group(params.data.id).members };
    }),
  );
  app.get('/api/v1/group-roles', READ, async () => ({ items: identity.listGroupRoles() }));
}

function groupPatch(body: { name?: string | undefined; description?: string | undefined }): Partial<GroupInput> {
  const patch: Partial<GroupInput> = {};
  if (body.name !== undefined) patch.name = body.name;
  if (body.description !== undefined) patch.description = body.description;
  return patch;
}

/** `prefix` : `/api/v1` (jeton) ou `/admin` (session). */
export function registerGroupWrites(app: FastifyInstance, prefix: string, identity: IdentityService): void {
  app.post(
    `${prefix}/groups`,
    WRITE,
    identityHandler((caller, request, reply) => {
      const body = newGroupBody.safeParse(request.body);
      if (!body.success) return sendError(reply, request, 400);
      return reply.code(201).send(identity.createGroup(caller, body.data));
    }),
  );
  app.patch(
    `${prefix}/groups/:id`,
    WRITE,
    identityHandler((caller, request, reply) => {
      const params = idParams.safeParse(request.params);
      const body = groupPatchBody.safeParse(request.body);
      if (!params.success || !body.success) return sendError(reply, request, 400);
      return identity.updateGroup(caller, params.data.id, groupPatch(body.data));
    }),
  );
  registerRightsChanges(app, prefix, identity);
}

/** Changements de droits désignés par l'URL et le corps ; null : requête mal formée. */
function memberAddition(params: unknown, body: unknown): AccessChange | null {
  const group = idParams.safeParse(params);
  const member = memberBody.safeParse(body);
  if (!group.success || !member.success) return null;
  return { kind: 'member.add', groupId: group.data.id, accountId: member.data.accountId };
}

function memberRemoval(params: unknown): AccessChange | null {
  const member = memberParams.safeParse(params);
  if (!member.success) return null;
  return { kind: 'member.remove', groupId: member.data.id, accountId: member.data.accountId };
}

function groupDeletion(params: unknown): AccessChange | null {
  const group = idParams.safeParse(params);
  return group.success ? { kind: 'group.delete', groupId: group.data.id } : null;
}

function roleRemoval(params: unknown): AccessChange | null {
  const binding = idParams.safeParse(params);
  return binding.success ? { kind: 'role.remove', bindingId: binding.data.id } : null;
}

function registerRightsChanges(app: FastifyInstance, prefix: string, identity: IdentityService): void {
  const submits = (read: (params: unknown, body: unknown) => AccessChange | null) =>
    identityHandler((caller, request, reply) => {
      const change = read(request.params, request.body);
      if (change === null) return sendError(reply, request, 400);
      return sendOutcome(reply, identity.submit(caller, change));
    });
  app.delete(`${prefix}/groups/:id`, WRITE, submits(groupDeletion));
  app.post(`${prefix}/groups/:id/members`, WRITE, submits(memberAddition));
  app.delete(`${prefix}/groups/:id/members/:accountId`, WRITE, submits(memberRemoval));
  app.delete(`${prefix}/group-roles/:id`, WRITE, submits(roleRemoval));
  app.post(
    `${prefix}/group-roles`,
    WRITE,
    identityHandler((caller, request, reply) => {
      const body = roleBody.safeParse(request.body);
      if (!body.success) return sendError(reply, request, 400);
      return sendOutcome(reply, identity.bindRole(caller, body.data));
    }),
  );
}
