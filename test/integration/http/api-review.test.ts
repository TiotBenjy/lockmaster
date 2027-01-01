import type { FastifyInstance } from 'fastify';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { createApiAccess } from '#auth/api-access.js';
import { createApiToken } from '#auth/api-tokens.js';
import { createApiServices } from '#cli/api-services.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { addGroupMember, ensureGroupRole, ensureLocalGroup } from '#db/repos/groups.js';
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

// File de revue, décisions et exceptions par l'API (docs/06 §2, docs/04 §4) : portée par dépôt (un
// relecteur d'un autre dépôt ne voit ni ne décide), 4 yeux par le jeton du déposant, justification,
// rejets non levables, exceptions datées et leur portée (globale : rôle global), erreurs sans fuite.

const DAY = 24 * 3600 * 1000;
const REASON = 'risque accepté après lecture du correctif amont';
let signer: TestSigner;
let fx: PublishFixture;
let app: FastifyInstance;
let ids: () => string;

interface Caller {
  token: string;
  tokenId: string;
  accountId: string;
}

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());

beforeEach(async () => {
  fx = await createPublishFixture(signer);
  await fx.createDebRepository('autre');
  ids = createIdGenerator({ now: () => new Date() }, new FakeRandom('api-review'));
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
/** Compte au rôle donné, global (`repo` null) ou limité à un dépôt, et son jeton d'API. */
function caller(role: Role, scopes: string[], repo: string | null = null): Caller {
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
  return { token: created.token, tokenId: created.id, accountId };
}

const reviewer = (repo: string | null = null) => caller('maintainer', ['review:decide', 'waiver:manage'], repo);

let packageCounter = 0;
async function received(by: Caller): Promise<string> {
  packageCounter++;
  const control = { ...DEFAULT_CONTROL, Package: `acme-app${packageCounter}`, Version: '1.0' };
  const bytes = buildDeb({ control });
  async function* body(): AsyncIterable<Uint8Array> {
    yield bytes;
  }
  const input = { repoName: fx.repoName, body: body(), uploader: uploader(by.accountId, `token:${by.tokenId}`) };
  return (await ingestPackage(ingestDeps(fx), input)).packageId;
}

function transition(packageId: string, event: PipelineEvent, decision?: DecisionInput): void {
  tx(fx.db, (t) =>
    transitionPackage(
      t,
      { recorder: new SqliteAuditLog(fx.db), newId: ids },
      {
        packageId,
        event,
        actor: 'system',
        now: Date.now(),
        ...(decision === undefined ? {} : { decision }),
      },
    ),
  );
}

function scanned(packageId: string): void {
  for (const scanner of ['format', 'clamav', 'grype'] as const) {
    const at = Date.now();
    const scan = { id: ids(), packageId, scanner, scannerVersion: null, dbVersion: null, status: 'pass' as const };
    tx(fx.db, (t) => insertScanRun(t, { ...scan, summary: {}, startedAt: at, finishedAt: at }));
  }
}

async function pending(by: Caller): Promise<string> {
  const id = await received(by);
  transition(id, 'start_validation');
  transition(id, 'start_scanning');
  scanned(id);
  transition(id, 'policy_review', { verdict: 'review', ruleId: 'high', reason: 'politique' });
  return id;
}

async function malware(by: Caller): Promise<string> {
  const id = await received(by);
  transition(id, 'start_validation');
  transition(id, 'start_scanning');
  transition(id, 'malware_found');
  return id;
}

const auth = (who: Caller) => ({ authorization: `Bearer ${who.token}` });
const queue = (who: Caller, query = '') =>
  app.inject({ method: 'GET', url: `/api/v1/review${query}`, headers: auth(who) });
const decide = (who: Caller, packageId: string, payload: Record<string, unknown>) =>
  app.inject({ method: 'POST', url: `/api/v1/packages/${packageId}/decisions`, headers: auth(who), payload });
const postWaiver = (who: Caller, payload: Record<string, unknown>) =>
  app.inject({ method: 'POST', url: '/api/v1/waivers', headers: auth(who), payload });
const listWaivers = (who: Caller) => app.inject({ method: 'GET', url: '/api/v1/waivers', headers: auth(who) });
const revoke = (who: Caller, id: string) =>
  app.inject({ method: 'DELETE', url: `/api/v1/waivers/${id}`, headers: auth(who) });

function waiverPayload(patch: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    vulnId: 'CVE-2024-0001',
    packageName: 'acme-app1',
    repo: fx.repoName,
    reason: REASON,
    expiresAt: Date.now() + 30 * DAY,
    ...patch,
  };
}

function errorCode(response: { json(): unknown }): string | undefined {
  return (response.json() as { error?: { code?: string } }).error?.code;
}

describe('GET /api/v1/review', () => {
  it('montre la file au relecteur du dépôt et à l auditeur, pas au relecteur d un autre dépôt', async () => {
    const id = await pending(caller('uploader', ['pkg:upload'], fx.repoName));
    const own = await queue(reviewer(fx.repoName));
    expect(own.statusCode).toBe(200);
    expect(own.json()).toMatchObject({ items: [{ id, repo: fx.repoName, overdue: false }] });
    expect((await queue(caller('auditor', ['system:read']))).json()).toMatchObject({ items: [{ id }] });
    const other = await queue(reviewer('autre'));
    expect(other.statusCode).toBe(200);
    expect(other.json()).toEqual({ items: [] });
  });

  it('refuse un déposant sans review:decide et un tri inconnu', async () => {
    expect((await queue(caller('uploader', ['pkg:upload']))).statusCode).toBe(403);
    expect((await queue(reviewer(), '?sort=nom')).statusCode).toBe(400);
  });

  it('filtre par dépôt et trie par sévérité sur demande', async () => {
    const id = await pending(caller('uploader', ['pkg:upload'], fx.repoName));
    const query = `?repo=${fx.repoName}&sort=severity`;
    expect((await queue(reviewer(), query)).json()).toMatchObject({ items: [{ id }] });
    expect((await queue(reviewer(), '?repo=autre')).json()).toEqual({ items: [] });
  });
});

describe('nom de dépôt avec un point', () => {
  const DOTTED = 'debian-12.5';
  beforeEach(() => fx.createDebRepository(DOTTED));

  it('est accepté par le filtre de la file de revue', async () => {
    await pending(caller('uploader', ['pkg:upload'], fx.repoName));
    const response = await queue(reviewer(), `?repo=${DOTTED}`);
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ items: [] });
  });

  it('est accepté par la création d une exception', async () => {
    const own = reviewer(DOTTED);
    expect((await postWaiver(own, waiverPayload({ repo: DOTTED }))).statusCode).toBe(201);
    expect((await listWaivers(own)).json()).toMatchObject({ items: [{ repo: DOTTED }] });
  });

  it.each(['..', 'a..b', '.cache', 'a'.repeat(65)])('un nom interdit reste refusé (%s)', async (repo) => {
    expect((await queue(reviewer(), `?repo=${repo}`)).statusCode).toBe(400);
    expect((await postWaiver(reviewer(), waiverPayload({ repo }))).statusCode).toBe(400);
  });
});

describe('POST /api/v1/packages/:id/decisions', () => {
  it('approuve par un second relecteur ; l audit porte son jeton', async () => {
    const id = await pending(caller('uploader', ['pkg:upload'], fx.repoName));
    const second = reviewer(fx.repoName);
    const response = await decide(second, id, { verdict: 'allow', reason: REASON });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({ state: 'approved', channel: 'stable', waiverId: null });
    const audit = fx.db
      .prepare("SELECT actor, ip FROM audit_event WHERE action = 'pkg.state' ORDER BY seq DESC LIMIT 1")
      .get();
    expect(audit).toEqual({ actor: `token:${second.tokenId}`, ip: '127.0.0.1' });
  });

  it('4 yeux : le déposant relecteur ne peut pas approuver par son jeton (403)', async () => {
    const both = caller('maintainer', ['pkg:upload', 'review:decide'], fx.repoName);
    const id = await pending(both);
    const response = await decide(both, id, { verdict: 'allow', reason: REASON });
    expect(response.statusCode).toBe(403);
    expect(errorCode(response)).toBe('REVIEW_FOUR_EYES');
  });

  it('un relecteur d un autre dépôt ne décide pas ; un paquet inconnu donne la même réponse', async () => {
    const id = await pending(caller('uploader', ['pkg:upload'], fx.repoName));
    expect((await decide(reviewer('autre'), id, { verdict: 'allow', reason: REASON })).statusCode).toBe(403);
    const unknown = '01KDH0000000000000000000ZZ';
    expect((await decide(reviewer(), unknown, { verdict: 'allow', reason: REASON })).statusCode).toBe(403);
  });

  it('refuse une justification courte (422), un corps inconnu (400), un rejet malware (409)', async () => {
    const by = caller('uploader', ['pkg:upload'], fx.repoName);
    const id = await pending(by);
    const short = await decide(reviewer(), id, { verdict: 'allow', reason: 'ok' });
    expect(short.statusCode).toBe(422);
    expect(errorCode(short)).toBe('REVIEW_REASON_REQUIRED');
    expect((await decide(reviewer(), id, { verdict: 'allow', reason: REASON, force: true })).statusCode).toBe(400);
    const infected = await malware(by);
    const response = await decide(reviewer(), infected, { verdict: 'allow', reason: REASON });
    expect(response.statusCode).toBe(409);
    expect(errorCode(response)).toBe('REVIEW_NOT_DECIDABLE');
  });

  it('crée l exception jointe à la décision ; une exception de plus d un an annule tout (422)', async () => {
    const id = await pending(caller('uploader', ['pkg:upload'], fx.repoName));
    const tooLong = { vulnId: 'CVE-2024-0001', expiresAt: Date.now() + 400 * DAY };
    const refused = await decide(reviewer(), id, { verdict: 'allow', reason: REASON, waiver: tooLong });
    expect(refused.statusCode).toBe(422);
    expect(errorCode(refused)).toBe('WAIVER_INVALID');
    const waiver = { vulnId: 'CVE-2024-0001', expiresAt: Date.now() + 30 * DAY };
    const response = await decide(reviewer(), id, { verdict: 'allow', reason: REASON, waiver });
    expect(response.json()).toMatchObject({ state: 'approved', waiverId: expect.any(String) });
  });
  it('une exception jointe exige aussi waiver:manage : un jeton limité à review:decide est refusé', async () => {
    const id = await pending(caller('uploader', ['pkg:upload'], fx.repoName));
    const decideOnly = caller('maintainer', ['review:decide'], fx.repoName);
    const waiver = { vulnId: 'CVE-2024-0001', expiresAt: Date.now() + 30 * DAY };
    const response = await decide(decideOnly, id, { verdict: 'allow', reason: REASON, waiver });
    expect(response.statusCode).toBe(403);
    expect(errorCode(response)).toBe('ACCESS_DENIED');
    const count = fx.db.prepare("SELECT count(*) AS n FROM decision WHERE source = 'human'").get();
    expect(count).toEqual({ n: 0 });
  });
});

describe('exceptions', () => {
  it('le relecteur du dépôt crée, liste et révoque une exception de son dépôt', async () => {
    const own = reviewer(fx.repoName);
    const created = await postWaiver(own, waiverPayload());
    expect(created.statusCode).toBe(201);
    const { id } = created.json() as { id: string };
    expect((await listWaivers(own)).json()).toMatchObject({ items: [{ id, repo: fx.repoName, active: true }] });
    expect((await revoke(reviewer('autre'), id)).statusCode).toBe(403);
    expect((await revoke(own, id)).statusCode).toBe(204);
    const again = await revoke(own, id);
    expect(again.statusCode).toBe(409);
    expect((await listWaivers(own)).json()).toMatchObject({ items: [{ id, active: false }] });
    const actions = fx.db.prepare("SELECT action FROM audit_event WHERE action LIKE 'waiver.%' ORDER BY seq").all();
    expect(actions).toEqual([{ action: 'waiver.create' }, { action: 'waiver.revoke' }]);
  });

  it('une exception globale exige le rôle global ; un autre dépôt est hors portée', async () => {
    const scoped = reviewer(fx.repoName);
    const global = await postWaiver(scoped, waiverPayload({ repo: null, packageName: null }));
    expect(global.statusCode).toBe(403);
    expect((await postWaiver(scoped, waiverPayload({ repo: 'autre' }))).statusCode).toBe(403);
    const admin = caller('admin', ['waiver:manage']);
    const created = await postWaiver(admin, waiverPayload({ repo: null, packageName: null }));
    expect(created.statusCode).toBe(201);
    // Le relecteur limité ne voit ni ne révoque l'exception globale.
    expect((await listWaivers(scoped)).json()).toEqual({ items: [] });
    expect((await revoke(scoped, (created.json() as { id: string }).id)).statusCode).toBe(403);
  });

  it('refuse une exception sans expiration (400), au-delà d un an ou à l identifiant invalide (422)', async () => {
    const own = reviewer(fx.repoName);
    const { expiresAt: _ignored, ...withoutExpiry } = waiverPayload();
    expect((await postWaiver(own, withoutExpiry)).statusCode).toBe(400);
    const tooLong = await postWaiver(own, waiverPayload({ expiresAt: Date.now() + 366 * DAY }));
    expect(tooLong.statusCode).toBe(422);
    expect(errorCode(tooLong)).toBe('WAIVER_INVALID');
    expect((await postWaiver(own, waiverPayload({ vulnId: 'cve 2024' }))).statusCode).toBe(422);
  });

  it('un déposant sans waiver:manage ne liste ni ne crée (403)', async () => {
    const plain = caller('uploader', ['pkg:upload'], fx.repoName);
    expect((await listWaivers(plain)).statusCode).toBe(403);
    expect((await postWaiver(plain, waiverPayload())).statusCode).toBe(403);
  });
});
