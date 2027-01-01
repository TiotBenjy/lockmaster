import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { listJobs } from '#db/repos/jobs.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { JobRunner } from '#jobs/runner.js';
import { createLogger } from '#log';
import {
  enqueuePublish,
  PUBLISH_JOB_KIND,
  publishJobHandler,
  RESYNC_JOB_KIND,
  resyncJobHandler,
} from '#publish/job.js';
import { checkRenewals } from '#publish/renewal.js';
import { retirePackage } from '#publish/retire.js';
import { RETIRE_JOB_KIND, retireJobHandler } from '#publish/retire-job.js';
import { publishChannel } from '#publish/service.js';
import type { PublishDeps } from '#publish/types.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { FakeRandom } from '#test/fakes/random.js';
import { LogCapture, testConfig } from '#test/helpers/deps.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Renouvellement et retrait (docs/04 §5, ADR-0003) : un retrait purge les générations qui citent le paquet et
// met en file la publication du canal. Si ce job est abandonné, l'index qui cite le paquet retiré resterait
// servi : le contrôle horaire doit le voir, sans attendre la mi-validité.

const DAY_MS = 24 * 3_600_000;

/** Décalage de l'horloge commune à l'application et au signataire, qui refuse une Date trop éloignée. */
let offset = 0;
const clock = { now: () => new Date(Date.now() + offset) };
const newId = createIdGenerator(clock, new FakeRandom('renewal-retire'));
let signer: TestSigner;
let fx: PublishFixture;
let target: MemoryTarget;
let logs: LogCapture;

beforeAll(async () => {
  signer = await startTestSigner(clock);
});
afterAll(() => signer.stop());
beforeEach(async () => {
  offset = 0;
  fx = await createPublishFixture(signer);
  target = new MemoryTarget('local');
  logs = new LogCapture();
});
afterEach(() => fx.close());

const deps = (): PublishDeps => fx.deps([target], { clock, logger: createLogger(testConfig().log, logs) });
const publish = () => publishChannel(deps(), fx.repoName, 'stable');
const check = () => checkRenewals(deps(), newId, new AbortController().signal);
const queued = (kind: string) => listJobs(fx.db, kind).filter((job) => job.state === 'queued');
const eventsOf = (event: string) => logs.lines.filter((line) => line['event'] === event);
const abandonJobs = () => fx.db.prepare("UPDATE job SET state = 'failed', dedupe_key = NULL").run();
const servedPackages = async () =>
  new TextDecoder().decode(
    (await target.readPublic(`apt/${fx.repoName}/dists/stable/main/binary-amd64/Packages`)) ?? undefined,
  );

function retire(packageId: string) {
  const request = { packageId, cause: 'malware' as const, actor: 'system', now: clock.now().getTime() };
  return tx(fx.db, (t) => retirePackage(t, { recorder: new SqliteAuditLog(fx.db), newId }, request));
}

function requests(): { action: string; details: Record<string, unknown> }[] {
  const rows = fx.db
    .prepare("SELECT action, details FROM audit_event WHERE action IN ('publish.request', 'publish.target.resync')")
    .all() as { action: string; details: string }[];
  return rows.map(({ action, details }) => ({ action, details: JSON.parse(details) }));
}

/** Exécute la file comme `serve`, jusqu'à ce qu'aucun job ne soit dû. */
async function runJobs(): Promise<void> {
  const handlers = {
    [PUBLISH_JOB_KIND]: publishJobHandler(deps(), newId),
    [RESYNC_JOB_KIND]: resyncJobHandler(deps(), newId),
    [RETIRE_JOB_KIND]: retireJobHandler(deps(), newId),
  };
  await new JobRunner({ db: fx.db, clock, logger: deps().logger, handlers }).drain();
}

describe('publication abandonnée après un retrait', () => {
  it('redemande la publication d un canal dont toutes les générations sont purgées', async () => {
    const retired = await fx.addPackage('acme-outil', '1.0-1');
    await publish();
    retire(retired);
    expect(await check()).toBe(0);

    abandonJobs();
    expect(await check()).toBe(1);
    expect(queued(PUBLISH_JOB_KIND).map((job) => job.payload)).toEqual([{ repo: fx.repoName, channel: 'stable' }]);
    expect(requests()).toEqual([
      { action: 'publish.request', details: { jobs: 1, number: 1, reason: 'generation_purged' } },
    ]);
    expect(await servedPackages()).toContain('acme-outil');
    await runJobs();
    expect(await servedPackages()).not.toContain('acme-outil');
    expect(await check()).toBe(0);
  });

  it('la redemande aussi quand une génération plus ancienne, sans le paquet, est conservée', async () => {
    await fx.addPackage('acme-sain', '1.0-1');
    await publish();
    const retired = await fx.addPackage('acme-outil', '1.0-1');
    await publish();
    retire(retired);
    abandonJobs();
    expect(await check()).toBe(1);
    expect(queued(RESYNC_JOB_KIND)).toEqual([]);
    expect(requests()[0]?.details).toMatchObject({ number: 2, reason: 'generation_purged' });
  });

  it('resynchronise sans attendre une cible restée sur une génération purgée', async () => {
    const retired = await fx.addPackage('acme-outil', '1.0-1');
    await publish();
    retire(retired);
    target.failNext = 'prepare';
    await publish();
    abandonJobs();
    expect(await check()).toBe(1);
    expect(queued(PUBLISH_JOB_KIND)).toEqual([]);
    expect(queued(RESYNC_JOB_KIND)).toHaveLength(1);
    expect(requests()).toEqual([
      {
        action: 'publish.target.resync',
        details: { channel: 'stable', jobs: 1, number: 1, reason: 'generation_purged', repo: fx.repoName },
      },
    ]);
    await runJobs();
    expect(await servedPackages()).not.toContain('acme-outil');
  });
});

describe('échéance d une génération purgée encore servie', () => {
  it('est lue dans son staging : l alerte avant expiration la désigne', async () => {
    const retired = await fx.addPackage('acme-outil', '1.0-1');
    await publish();
    retire(retired);
    target.failNext = 'prepare';
    await publish();
    offset = 6 * DAY_MS;
    await check();
    expect(eventsOf('publish.renewal.late')).toMatchObject([{ target: 'local', number: 1, expired: false }]);
    expect(eventsOf('publish.renewal.unknown')).toEqual([]);
  });
});

describe('retrait pendant un renouvellement différé', () => {
  it('avance la publication du canal, sinon l index citerait un fichier déjà supprimé', async () => {
    const retired = await fx.addPackage('acme-outil', '1.0-1');
    await publish();
    const later = clock.now().getTime() + 600_000;
    const deferred = { id: newId(), repo: fx.repoName, channel: 'stable', now: later, createdBy: null };
    expect(tx(fx.db, (t) => enqueuePublish(t, deferred))).toBe(true);
    retire(retired);
    expect(queued(PUBLISH_JOB_KIND)).toHaveLength(1);
    await runJobs();
    expect(await servedPackages()).not.toContain('acme-outil');
  });

  it('ne retarde pas une publication immédiate, et n avance pas le rejeu d un échec', () => {
    const now = clock.now().getTime();
    const request = (at: number) => ({
      id: newId(),
      repo: fx.repoName,
      channel: 'stable',
      now: at,
      createdBy: null,
    });
    const enqueue = (at: number) => tx(fx.db, (t) => enqueuePublish(t, request(at)));
    const runAfter = () => queued(PUBLISH_JOB_KIND).map((job) => job.runAfter);
    enqueue(now);
    expect(enqueue(now + 60_000)).toBe(false);
    expect(runAfter()).toEqual([now]);

    // Rejeu en attente : son délai croissant protège une cible ou un signataire en panne.
    fx.db.prepare('UPDATE job SET attempts = 3, run_after = ?').run(now + 60_000);
    expect(enqueue(now)).toBe(false);
    expect(runAfter()).toEqual([now + 60_000]);
  });
});

describe('renouvellement après un retrait', () => {
  /** Générations envoyées à la cible depuis l'appel, dans l'ordre. */
  function recordSentGenerations(): string[] {
    const sent: string[] = [];
    const putGeneration = target.putGeneration.bind(target);
    target.putGeneration = async (directory, files) => {
      sent.push(directory);
      await putGeneration(directory, files);
    };
    return sent;
  }
  const generation = (number: number) => `apt/${fx.repoName}/_gen/stable/${String(number).padStart(6, '0')}`;

  it.each([
    ['à jour', null],
    ['en panne pendant le retrait', 'prepare' as const],
  ])('ne renvoie aucune génération purgée et publie sans le paquet, cible %s', async (_case, failure) => {
    await fx.addPackage('acme-sain', '1.0-1');
    await publish();
    const retired = await fx.addPackage('acme-outil', '1.0-1');
    await publish();
    const sent = recordSentGenerations();

    retire(retired);
    target.failNext = failure;
    await runJobs();
    offset = 4 * DAY_MS;
    await check();
    await runJobs();

    expect(sent.length).toBeGreaterThan(0);
    expect(sent).not.toContain(generation(1));
    expect(sent).not.toContain(generation(2));
    expect(await servedPackages()).toContain('acme-sain');
    expect(await servedPackages()).not.toContain('acme-outil');
    expect(await check()).toBe(0);
  });
});
