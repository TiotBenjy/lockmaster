import { subscribe, unsubscribe } from 'node:diagnostics_channel';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Role } from '#db/schema.js';
import type { ApiServices } from '#http/api/types.js';
import type { AuthRouteServices } from '#http/auth/types.js';
import { registerRoutes } from '#http/routes.js';
import { IdentityBench } from '#test/helpers/identity-bench.js';
import { bearerOf, identityServer, sessionHeaders } from '#test/helpers/identity-server.js';

// SEC-11 : toutes les routes que `serve` enregistre x tous les rôles x l'origine du rôle (groupe local, groupe
// d'annuaire). La liste des routes est relevée dès la création du serveur, sondes comprises ; qui passe est écrit ici en clair, d'après docs/02
// §3.5 et docs/06 §2, sans rien demander au code testé. Une nouvelle route sans attente fait échouer ce test.

const ID = '01J0000000000000000000000A';
const REPO = 'debian';
const OTHER_REPO = 'alpine';

/** Titulaires d'un rôle : global, limité au dépôt visé par l'URL, limité à un autre dépôt, ou sans rôle. */
const HOLDERS = {
  'sans rôle': null,
  reader: { role: 'reader', repo: null },
  uploader: { role: 'uploader', repo: null },
  maintainer: { role: 'maintainer', repo: null },
  auditor: { role: 'auditor', repo: null },
  admin: { role: 'admin', repo: null },
  'reader du dépôt': { role: 'reader', repo: REPO },
  'uploader du dépôt': { role: 'uploader', repo: REPO },
  'maintainer du dépôt': { role: 'maintainer', repo: REPO },
  'reader ailleurs': { role: 'reader', repo: OTHER_REPO },
  'uploader ailleurs': { role: 'uploader', repo: OTHER_REPO },
  'maintainer ailleurs': { role: 'maintainer', repo: OTHER_REPO },
} as const satisfies Record<string, { role: Role; repo: string | null } | null>;
type Holder = keyof typeof HOLDERS;

/** `public` : sans identifiants ; `session` : toute session ; sinon, les seuls titulaires admis. */
type Expectation = 'public' | 'session' | readonly Holder[];

const ADMIN: readonly Holder[] = ['admin'];
const ADMIN_READ: readonly Holder[] = ['admin', 'auditor'];
const REVIEWERS_OF_REPO: readonly Holder[] = ['admin', 'maintainer', 'maintainer du dépôt'];
const REVIEWERS_ANYWHERE: readonly Holder[] = [...REVIEWERS_OF_REPO, 'maintainer ailleurs'];
const UPLOADERS_OF_REPO: readonly Holder[] = [...REVIEWERS_OF_REPO, 'uploader', 'uploader du dépôt'];
const READERS_OF_REPO: readonly Holder[] = [...UPLOADERS_OF_REPO, 'auditor', 'reader', 'reader du dépôt'];
const READERS_ANYWHERE: readonly Holder[] = [
  ...READERS_OF_REPO,
  'reader ailleurs',
  'uploader ailleurs',
  'maintainer ailleurs',
];

const EXPECTED: Readonly<Record<string, Expectation>> = {
  'GET /healthz': 'public',
  'GET /readyz': 'public',
  'GET /login': 'public',
  'POST /login': 'public',
  'POST /logout': 'session',

  'PUT /api/v1/repos/:repo/packages': UPLOADERS_OF_REPO,
  'POST /api/v1/repos/:repo/packages': UPLOADERS_OF_REPO,
  'GET /api/v1/repos/:repo/client-setup': READERS_OF_REPO,
  'GET /api/v1/rematch/escalations': READERS_ANYWHERE,
  'GET /api/v1/rematch/failures': READERS_ANYWHERE,
  'GET /api/v1/review': [...REVIEWERS_ANYWHERE, 'auditor'],
  'POST /api/v1/packages/:id/decisions': REVIEWERS_OF_REPO,
  'GET /api/v1/waivers': [...REVIEWERS_ANYWHERE, 'auditor'],
  'POST /api/v1/waivers': REVIEWERS_ANYWHERE,
  'DELETE /api/v1/waivers/:id': REVIEWERS_OF_REPO,
  'GET /api/v1/targets': ADMIN_READ,
  'POST /api/v1/targets/:name/resync': ADMIN,

  'GET /api/v1/users': ADMIN_READ,
  'GET /api/v1/users/:id': ADMIN_READ,
  'GET /api/v1/users/:id/tokens': ADMIN_READ,
  'GET /api/v1/groups': ADMIN_READ,
  'GET /api/v1/groups/:id': ADMIN_READ,
  'GET /api/v1/groups/:id/members': ADMIN_READ,
  'GET /api/v1/group-roles': ADMIN_READ,
  'GET /api/v1/access-requests': ADMIN_READ,
  // Un jeton n'écrit rien d'autre : il désactive un compte ordinaire et révoque un jeton (SEC-08).
  'PATCH /api/v1/users/:id': ADMIN,
  'DELETE /api/v1/users/:id/tokens/:tokenId': ADMIN,

  'POST /admin/users': ADMIN,
  'PATCH /admin/users/:id': ADMIN,
  'POST /admin/users/:id/password': ADMIN,
  'DELETE /admin/users/:id/tokens/:tokenId': ADMIN,
  'POST /admin/groups': ADMIN,
  'PATCH /admin/groups/:id': ADMIN,
  'DELETE /admin/groups/:id': ADMIN,
  'POST /admin/groups/:id/members': ADMIN,
  'DELETE /admin/groups/:id/members/:accountId': ADMIN,
  'POST /admin/group-roles': ADMIN,
  'DELETE /admin/group-roles/:id': ADMIN,
  'POST /admin/access-requests/:id/approve': ADMIN,
  'POST /admin/access-requests/:id/reject': ADMIN,
  'POST /admin/access-requests/:id/cancel': ADMIN,

  'GET /me/tokens': 'session',
  'POST /me/tokens': 'session',
  'DELETE /me/tokens/:id': 'session',
};

/** Seule route ouverte à une session dont le second facteur est encore attendu (SEC-10). */
const OPEN_WHILE_MFA_PENDING = ['POST /logout'];

const ORIGINS = ['groupe local', "groupe d'annuaire"] as const;
type Origin = (typeof ORIGINS)[number];
interface Credentials {
  api: Record<string, string>;
  web: Record<string, string>;
}

let bench: IdentityBench;
let app: FastifyInstance;
const declared = new Set<string>();
const credentials = new Map<string, Credentials>();

function watchRoutes(message: unknown): void {
  const { fastify } = message as { fastify: FastifyInstance };
  fastify.addHook('onRoute', ({ method, url }) => {
    for (const verb of [method].flat()) if (verb !== 'HEAD') declared.add(`${verb} ${url}`);
  });
}

const keyOf = (holder: Holder, origin: Origin) => `${holder} / ${origin}`;

/** Compte dont le rôle vient d'un groupe local, ou d'un groupe d'annuaire synchronisé à l'instant. */
async function addHolder(holder: Holder, origin: Origin, index: number): Promise<Credentials> {
  const username = `titulaire-${index}`;
  const { id } = await bench.addAccount(username);
  const held = HOLDERS[holder];
  if (origin === "groupe d'annuaire") {
    bench.moveToDirectory(id);
    bench.db.prepare('UPDATE account SET directory_synced_at = ? WHERE id = ?').run(bench.now(), id);
    if (held !== null) bench.grantThroughDirectory(id, held.role, held.repo === null ? null : `id-${held.repo}`);
  } else if (held !== null) {
    bench.grant(id, held.role, held.repo === null ? null : `id-${held.repo}`);
  }
  return { api: bearerOf(bench, username), web: sessionHeaders(bench, id) };
}

beforeAll(async () => {
  bench = new IdentityBench('matrice');
  bench.addRepository(`id-${REPO}`, REPO);
  bench.addRepository(`id-${OTHER_REPO}`, OTHER_REPO);
  let index = 0;
  for (const origin of ORIGINS) {
    for (const holder of Object.keys(HOLDERS) as Holder[]) {
      credentials.set(keyOf(holder, origin), await addHolder(holder, origin, index++));
    }
  }
  const api = { uploadsPerPrincipal: 1, packageRepository: () => REPO, waiverRepository: () => REPO };
  const auth = { loginRatePerMinute: 10_000, renderLogin: () => '' };
  // Fastify publie chaque instance à sa création : aucune route de buildServer n'échappe ainsi au relevé.
  subscribe('fastify.initialization', watchRoutes);
  app = await identityServer(bench, async (instance) => {
    // Après les contrôles d'accès, avant le gestionnaire : 204 veut dire « admis », rien n'est exécuté.
    instance.addHook('onRequest', async (_request, reply) => reply.code(204).send());
    await registerRoutes(instance, {
      api: api as unknown as ApiServices,
      auth: auth as unknown as AuthRouteServices,
      identity: bench.service,
    });
  });
  unsubscribe('fastify.initialization', watchRoutes);
}, 60_000);

afterAll(async () => {
  await app.close();
  bench.close();
});

async function statusOf(route: string, headers: Record<string, string>, method?: 'HEAD'): Promise<number> {
  const [verb = '', url = ''] = route.split(' ');
  const path = url
    .replace(':repo', REPO)
    .replace(':name', 'principale')
    .replace(/:(id|accountId|tokenId)/g, ID);
  const response = await app.inject({ method: (method ?? verb) as 'GET', url: path, headers });
  return response.statusCode;
}

const headersFor = (route: string, who: Credentials) => (route.includes(' /api/v1/') ? who.api : who.web);

it('chaque route déclarée a une attente, et chaque attente une route', () => {
  expect([...declared].sort()).toEqual(Object.keys(EXPECTED).sort());
});

describe.each(Object.entries(EXPECTED))('%s', (route, expectation) => {
  const isPublic = expectation === 'public';

  it(isPublic ? 'ouverte sans identifiants' : 'refuse sans identifiants', async () => {
    expect(await statusOf(route, {})).toBe(isPublic ? 204 : 401);
  });
  if (isPublic) return;

  it.each(ORIGINS)('rôle venu d un %s', async (origin) => {
    const admitted: Holder[] = [];
    const unexpected: string[] = [];
    for (const holder of Object.keys(HOLDERS) as Holder[]) {
      const who = credentials.get(keyOf(holder, origin));
      if (who === undefined) throw new Error('titulaire absent');
      const status = await statusOf(route, headersFor(route, who));
      if (status === 204) admitted.push(holder);
      else if (status !== 403) unexpected.push(`${holder} : ${status}`);
      if (route.startsWith('GET ')) expect(await statusOf(route, headersFor(route, who), 'HEAD')).toBe(status);
    }
    expect(unexpected).toEqual([]);
    const everyone = Object.keys(HOLDERS) as Holder[];
    expect(admitted.sort()).toEqual([...(expectation === 'session' ? everyone : expectation)].sort());
  });

  it("n'accepte pas les identifiants de l'autre famille de routes", async () => {
    const admin = credentials.get(keyOf('admin', 'groupe local'));
    if (admin === undefined) throw new Error('titulaire absent');
    expect(await statusOf(route, headersFor(route, admin) === admin.api ? admin.web : admin.api)).toBe(401);
  });

  it('second facteur attendu : rien, sauf la déconnexion', async () => {
    if (route.includes(' /api/v1/')) return;
    const { id } = await bench.addAccount(`attente-${bench.newId()}`);
    bench.grant(id, 'admin');
    const { cookie } = bench.openSession(id);
    expect(await statusOf(route, { cookie })).toBe(OPEN_WHILE_MFA_PENDING.includes(route) ? 204 : 403);
  });
});
