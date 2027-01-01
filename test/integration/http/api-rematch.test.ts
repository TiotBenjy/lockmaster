import type { FastifyInstance } from 'fastify';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { createApiAccess } from '#auth/api-access.js';
import { createApiToken } from '#auth/api-tokens.js';
import { createApiServices } from '#cli/api-services.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { addGroupMember, ensureGroupRole, ensureLocalGroup } from '#db/repos/groups.js';
import { openFailure, saveEscalation } from '#db/repos/rematch.js';
import { findRepository } from '#db/repos/repositories.js';
import { insertScanRun } from '#db/repos/scans.js';
import type { Role } from '#db/schema.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { registerApiRoutes } from '#http/api/routes.js';
import { buildServer } from '#http/server.js';
import { ingestPackage } from '#pipeline/ingest.js';
import type { PipelineEvent } from '#pipeline/state.types.js';
import { transitionPackage } from '#pipeline/transition.js';
import type { DecisionInput } from '#pipeline/transition.types.js';
import { FakeRandom } from '#test/fakes/random.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { testDeps } from '#test/helpers/deps.js';
import { ingestDeps, uploader } from '#test/helpers/ingest.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Rapports du re-matching par l'API (docs/06 §2, docs/04 §5) : lecture seule, `repo:read`, filtrés par dépôt
// visible.

let signer: TestSigner;
let fx: PublishFixture;
let app: FastifyInstance;
let ids: () => string;

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());

beforeEach(async () => {
  fx = await createPublishFixture(signer);
  await fx.createDebRepository('autre');
  ids = createIdGenerator({ now: () => new Date() }, new FakeRandom('api-rematch'));
  const clock = { now: () => new Date() };
  const access = createApiAccess({ db: fx.db, clock, maxDirectoryStalenessMs: 86_400_000 });
  const services = createApiServices({
    db: fx.db,
    recorder: new SqliteAuditLog(fx.db),
    clock,
    newId: ids,
    access,
    ingest: ingestDeps(fx),
    endpoints: [],
    notifyJobs: () => undefined,
    uploadsPerPrincipal: 2,
  });
  app = await buildServer(testDeps(), { access, register: (instance) => registerApiRoutes(instance, services) });
});

afterEach(async () => {
  await app.close();
  fx.close();
});

let accountCounter = 0;
/** Jeton d'un compte au rôle donné, global (`repo` null) ou limité à un dépôt. */
function tokenOf(role: Role, scopes: string[], repo: string | null = null): { token: string; accountId: string } {
  accountCounter++;
  const now = Date.now();
  const accountId = ids();
  const username = `compte${accountCounter}`;
  createLocalAccount(fx.db, { id: accountId, username, passwordHash: 'scrypt$x' as PasswordHash, now });
  const groupId = ensureLocalGroup(fx.db, { id: ids(), name: `groupe${accountCounter}`, breakGlass: false, now });
  const repoId = repo === null ? null : (findRepository(fx.db, repo)?.id ?? null);
  ensureGroupRole(fx.db, { id: ids(), localGroupId: groupId, role, repoId, createdBy: 'system', now });
  addGroupMember(fx.db, { groupId, accountId, addedBy: 'system', now });
  const deps = { recorder: new SqliteAuditLog(fx.db), clock: { now: () => new Date() }, newId: ids, actor: 'system' };
  const created = tx(fx.db, (t) => createApiToken(t, deps, { username, name: 'CI', scopes, lifetimeMs: 86_400_000 }));
  return { token: created.token, accountId };
}

function transition(packageId: string, event: PipelineEvent, decision?: DecisionInput): void {
  const input = { packageId, event, actor: 'system', now: Date.now() };
  const deps = { recorder: new SqliteAuditLog(fx.db), newId: ids };
  tx(fx.db, (t) => transitionPackage(t, deps, decision === undefined ? input : { ...input, decision }));
}

function scanRun(packageId: string, scanner: 'format' | 'clamav' | 'grype' | 'policy', at: number, summary = {}) {
  const scan = { id: ids(), packageId, scanner, scannerVersion: null, dbVersion: null, status: 'pass' as const };
  tx(fx.db, (t) => insertScanRun(t, { ...scan, summary, startedAt: at, finishedAt: at }));
}

let packageCounter = 0;
/** Paquet approuvé par la politique. */
async function approved(repoName: string): Promise<string> {
  packageCounter++;
  const bytes = buildDeb({ control: { ...DEFAULT_CONTROL, Package: `acme-app${packageCounter}`, Version: '1.0' } });
  async function* body(): AsyncIterable<Uint8Array> {
    yield bytes;
  }
  const by = tokenOf('uploader', ['pkg:upload'], repoName);
  const input = { repoName, body: body(), uploader: uploader(by.accountId, `token:${by.accountId}`) };
  const id = (await ingestPackage(ingestDeps(fx), input)).packageId;
  transition(id, 'start_validation');
  transition(id, 'start_scanning');
  for (const scanner of ['format', 'clamav', 'grype'] as const) scanRun(id, scanner, Date.now());
  transition(id, 'policy_allow', { verdict: 'allow', ruleId: 'default', reason: 'politique : default' });
  return id;
}

const KEV_RULES = [{ ruleId: 'kev', vulnIds: ['CVE-2027-0001'], vulnCount: 1 }];

/** Paquet approuvé, puis aggravé en `block` par un re-matching (état qu'il tient à jour). */
async function escalated(repoName: string, unaccepted: unknown = KEV_RULES): Promise<string> {
  const id = await approved(repoName);
  const state = { packageId: id, verdict: 'block' as const, unaccepted: JSON.stringify(unaccepted) };
  tx(fx.db, (t) => saveEscalation(t, { ...state, escalatedAt: Date.now() }));
  return id;
}

/** Paquet approuvé dont la série d'échecs du re-matching est ouverte. */
async function failing(repoName: string): Promise<string> {
  const id = await approved(repoName);
  tx(fx.db, (t) => openFailure(t, { packageId: id, code: 'GRYPE_BAD_OUTPUT', failedAt: Date.now() }));
  return id;
}

const report = (kind: 'escalations' | 'failures', token: string | undefined, query = '') =>
  app.inject({
    method: 'GET',
    url: `/api/v1/rematch/${kind}${query}`,
    headers: token === undefined ? {} : { authorization: `Bearer ${token}` },
  });
const escalations = (token: string | undefined, query = '') => report('escalations', token, query);

describe('GET /api/v1/rematch/escalations', () => {
  it('montre les aggravations des dépôts lisibles seulement', async () => {
    const own = await escalated(fx.repoName);
    await escalated('autre');

    const response = await escalations(tokenOf('reader', ['repo:read'], fx.repoName).token);

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      items: [
        expect.objectContaining({
          packageId: own,
          repo: fx.repoName,
          verdict: 'block',
          unaccepted: KEV_RULES,
        }),
      ],
      truncated: false,
    });
    expect(response.json().items[0]).not.toHaveProperty('rules');
  });

  it('filtre par dépôt', async () => {
    await escalated(fx.repoName);
    const other = await escalated('autre');
    const auditor = tokenOf('auditor', ['repo:read']).token;
    expect((await escalations(auditor)).json().items).toHaveLength(2);
    expect((await escalations(auditor, '?repo=autre')).json()).toEqual({
      items: [expect.objectContaining({ packageId: other })],
      truncated: false,
    });
    expect((await escalations(auditor, '?repo=Pas%20un%20nom')).statusCode).toBe(400);
  });

  it('accepte tout nom de dépôt valide au filtre, point compris, et refuse un nom invalide', async () => {
    await fx.createDebRepository('debian-12.5');
    const dotted = await escalated('debian-12.5');
    const auditor = tokenOf('auditor', ['repo:read']).token;

    expect((await escalations(auditor, '?repo=debian-12.5')).json()).toEqual({
      items: [expect.objectContaining({ packageId: dotted })],
      truncated: false,
    });
    for (const invalid of ['.debian', 'debian..12', 'a'.repeat(65)]) {
      expect((await escalations(auditor, `?repo=${invalid}`)).statusCode).toBe(400);
    }
    expect((await report('failures', auditor, '?repo=debian-12.5')).statusCode).toBe(200);
  });

  it('rend une liste vide pour un dépôt demandé mais non lisible', async () => {
    await escalated('autre');
    const reader = tokenOf('reader', ['repo:read'], fx.repoName).token;
    expect((await escalations(reader, '?repo=autre')).json()).toEqual({ items: [], truncated: false });
  });

  it('borne le nombre de lignes : ?limit= de 1 à 200, `truncated` dit s il en reste', async () => {
    for (let index = 0; index < 3; index++) await escalated(fx.repoName);
    const auditor = tokenOf('auditor', ['repo:read']).token;

    const page = (await escalations(auditor, '?limit=2')).json();

    expect(page.items).toHaveLength(2);
    expect(page.truncated).toBe(true);
    expect((await escalations(auditor, '?limit=3')).json().truncated).toBe(false);
    for (const limit of ['0', '201', '1.5', 'abc']) {
      expect((await escalations(auditor, `?limit=${limit}`)).statusCode).toBe(400);
    }
  });

  it('borne la taille de chaque ligne : un état enregistré hors bornes est rendu illisible (null)', async () => {
    const oversized = Array.from({ length: 17 }, (_, index) => ({ ruleId: `r${index}`, vulnIds: [], vulnCount: 0 }));
    await escalated(fx.repoName, oversized);
    const auditor = tokenOf('auditor', ['repo:read']).token;

    expect((await escalations(auditor)).json().items).toEqual([expect.objectContaining({ unaccepted: null })]);
  });

  it('refuse un appel sans jeton (401) et un jeton sans repo:read (403)', async () => {
    expect((await escalations(undefined)).statusCode).toBe(401);
    expect((await escalations(tokenOf('uploader', ['pkg:upload']).token)).statusCode).toBe(403);
  });
});

describe('GET /api/v1/rematch/failures', () => {
  it('montre les paquets non réévalués des dépôts lisibles seulement, filtrés par dépôt', async () => {
    const own = await failing(fx.repoName);
    await failing('autre');

    const reader = tokenOf('reader', ['repo:read'], fx.repoName).token;
    const response = await report('failures', reader);

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      items: [expect.objectContaining({ packageId: own, repo: fx.repoName, code: 'GRYPE_BAD_OUTPUT' })],
      truncated: false,
    });
    const auditor = tokenOf('auditor', ['repo:read']).token;
    expect((await report('failures', auditor)).json().items).toHaveLength(2);
    expect((await report('failures', auditor, '?repo=autre')).json().items).toHaveLength(1);
    expect((await report('failures', auditor, '?x=1')).statusCode).toBe(400);
  });

  it('borne le nombre de lignes', async () => {
    await failing(fx.repoName);
    await failing(fx.repoName);
    const auditor = tokenOf('auditor', ['repo:read']).token;

    expect((await report('failures', auditor, '?limit=1')).json()).toMatchObject({ truncated: true });
    expect((await report('failures', auditor, '?limit=1')).json().items).toHaveLength(1);
    expect((await report('failures', auditor, '?limit=201')).statusCode).toBe(400);
  });

  it('refuse un appel sans jeton (401) et un jeton sans repo:read (403)', async () => {
    expect((await report('failures', undefined)).statusCode).toBe(401);
    expect((await report('failures', tokenOf('uploader', ['pkg:upload']).token)).statusCode).toBe(403);
  });
});
