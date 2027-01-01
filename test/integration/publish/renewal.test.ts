import { rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { listJobs } from '#db/repos/jobs.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { JobRunner } from '#jobs/runner.js';
import { createLogger } from '#log';
import { AptPublisher } from '#publish/apt/apt-publisher.js';
import {
  enqueuePublish,
  PUBLISH_JOB_KIND,
  publishJobHandler,
  RESYNC_JOB_KIND,
  resyncJobHandler,
} from '#publish/job.js';
import { checkRenewals } from '#publish/renewal.js';
import { RENEWAL_CHECK_INTERVAL_MS, RenewalSchedule } from '#publish/renewal-schedule.js';
import { publishChannel } from '#publish/service.js';
import type { PublishDeps } from '#publish/types.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { FakeRandom } from '#test/fakes/random.js';
import { TwoLinkPublisher } from '#test/fakes/two-link-publisher.js';
import { LogCapture, testConfig } from '#test/helpers/deps.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Renouvellement de Valid-Until (docs/03 §2.4, ADR-0003) : un canal sans nouveau paquet est republié à
// mi-validité, sinon apt finit par refuser son index. Validité des tests : 7 jours, donc mi-validité à 3,5 j.

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;

/** Décalage de l'horloge commune à l'application et au signataire, qui refuse une Date trop éloignée. */
let offset = 0;
const clock = { now: () => new Date(Date.now() + offset) };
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
  await fx.addPackage('acme-outil', '1.0-1');
});
afterEach(() => {
  vi.useRealTimers();
  fx.close();
});

const newId = createIdGenerator(clock, new FakeRandom('renewal'));
const deps = (patch: Partial<PublishDeps> = {}) =>
  fx.deps([target], { clock, logger: createLogger(testConfig().log, logs), ...patch });
const publish = (patch: Partial<PublishDeps> = {}) => publishChannel(deps(patch), fx.repoName, 'stable');
const check = (patch: Partial<PublishDeps> = {}) => checkRenewals(deps(patch), newId, new AbortController().signal);
const queued = (kind = PUBLISH_JOB_KIND) => listJobs(fx.db, kind).filter((job) => job.state === 'queued');
const channelPayload = () => ({ repo: fx.repoName, channel: 'stable' });
const requests = () =>
  (
    fx.db
      .prepare("SELECT target, details FROM audit_event WHERE action IN ('publish.request', 'publish.target.resync')")
      .all() as { target: string; details: string }[]
  ).map(({ target: subject, details }) => ({ target: subject, details: JSON.parse(details) }));
const alerts = () => logs.lines.filter((line) => line['event'] === 'publish.renewal.late');

/** Exécute la file comme `serve`, jusqu'à ce qu'aucun job ne soit dû. */
async function runJobs(patch: Partial<PublishDeps> = {}): Promise<void> {
  const handlers = {
    [PUBLISH_JOB_KIND]: publishJobHandler(deps(patch), newId),
    [RESYNC_JOB_KIND]: resyncJobHandler(deps(patch), newId),
  };
  await new JobRunner({ db: fx.db, clock, logger: deps().logger, handlers }).drain();
}

describe('mi-validité', () => {
  it('ne demande rien avant', async () => {
    await publish();
    offset = 3.4 * DAY_MS;
    expect(await check()).toBe(0);
    expect(queued()).toEqual([]);
  });

  it('met en file la publication du canal, auditée avec sa raison', async () => {
    await publish();
    offset = 3.6 * DAY_MS;
    expect(await check()).toBe(1);
    expect(queued().map((job) => job.payload)).toEqual([channelPayload()]);
    expect(requests()).toEqual([
      { target: `${fx.repoName}/stable`, details: { jobs: 1, number: 1, reason: 'valid_until' } },
    ]);
    expect(alerts()).toEqual([]);

    await runJobs();
    expect(target.public.has(`apt/${fx.repoName}/_gen/stable/000002/InRelease`)).toBe(true);
    expect(await check()).toBe(0);
  });

  it('rattrape un canal expiré pendant un long arrêt', async () => {
    await publish();
    offset = 20 * DAY_MS;
    expect(await check()).toBe(1);
    await runJobs();
    expect(await check()).toBe(0);
    offset += 3 * DAY_MS;
    expect(await check()).toBe(0);
  });

  it('suit la date signée, pas la configuration : validité allongée depuis la publication', async () => {
    await publish({ validUntilDays: 2 });
    offset = 1.1 * DAY_MS;
    expect(await check({ validUntilDays: 30 })).toBe(1);
  });

  it('suit la date signée, pas la configuration : validité raccourcie depuis la publication', async () => {
    await publish({ validUntilDays: 30 });
    offset = 14 * DAY_MS;
    expect(await check({ validUntilDays: 2 })).toBe(0);
    offset = 16 * DAY_MS;
    expect(await check({ validUntilDays: 2 })).toBe(1);
  });
});

describe('canaux à ne pas renouveler', () => {
  it('ignore un canal jamais publié', async () => {
    offset = 20 * DAY_MS;
    expect(await check()).toBe(0);
  });

  it('ignore un format sans échéance (rpm, apk)', async () => {
    const publishers: NonNullable<PublishDeps['publishers']> = new Map([['deb', new TwoLinkPublisher()]]);
    await publish({ publishers });
    offset = 400 * DAY_MS;
    expect(await check({ publishers })).toBe(0);
    expect(alerts()).toEqual([]);
  });

  it('ne double pas une publication en file, ni en cours, ni reprise après un arrêt brutal', async () => {
    await publish();
    offset = 4 * DAY_MS;
    expect(await check()).toBe(1);
    expect(await check()).toBe(0);
    // Un job pris par l'exécuteur, ou remis en file à la reprise, n'a plus de clé de regroupement.
    for (const state of ['running', 'queued']) {
      fx.db.prepare('UPDATE job SET state = ?, dedupe_key = NULL').run(state);
      expect(await check()).toBe(0);
    }
    expect(listJobs(fx.db, PUBLISH_JOB_KIND)).toHaveLength(1);
    expect(requests()).toHaveLength(1);
  });

  it('ne compte pas la publication en file d un autre canal', async () => {
    await publish();
    offset = 4 * DAY_MS;
    const other = { id: newId(), repo: fx.repoName, channel: 'testing', now: clock.now().getTime(), createdBy: null };
    tx(fx.db, (t) => enqueuePublish(t, other));
    expect(await check()).toBe(1);
  });
});

describe('échecs', () => {
  it('redemande la publication quand le job précédent a été abandonné', async () => {
    await publish();
    offset = 4 * DAY_MS;
    await check();
    fx.db.prepare("UPDATE job SET state = 'failed', dedupe_key = NULL").run();
    expect(await check()).toBe(1);
  });

  it.each([
    ['absent', (directory: string) => rmSync(directory, { recursive: true })],
    [
      'altéré',
      (directory: string) => {
        // Échéance repoussée par un tiers : elle retarderait le renouvellement si l'empreinte n'était pas relue.
        writeFileSync(join(directory, 'Release'), 'Valid-Until: Fri, 01 Jan 2100 00:00:00 UTC\n');
      },
    ],
  ])('renouvelle sans attendre un canal dont le staging est %s : son échéance est inconnue', async (_case, damage) => {
    await publish();
    damage(join(fx.stagingDir, `apt/${fx.repoName}/_gen/stable/000001`));
    expect(await check()).toBe(1);
    expect(requests()[0]?.details).toMatchObject({ reason: 'expiry_unknown' });
  });

  it('ne reconstruit pas à chaque passage quand la cible est en panne, mais la resynchronise', async () => {
    await publish();
    offset = 4 * DAY_MS;
    await check();
    target.failNext = 'prepare';
    await runJobs();
    const [resync] = queued(RESYNC_JOB_KIND);
    expect(await check()).toBe(0);

    // Resynchronisation abandonnée : la cible sert encore la génération 1, à mi-validité, alors que la 2 existe.
    fx.db.prepare("UPDATE job SET state = 'failed', dedupe_key = NULL WHERE id = ?").run(resync?.id);
    expect(await check()).toBe(1);
    expect(queued()).toEqual([]);
    expect(queued(RESYNC_JOB_KIND).map((job) => job.payload)).toEqual([{ target: 'local', ...channelPayload() }]);
    expect(requests()[1]).toEqual({
      target: 'local',
      details: { channel: 'stable', jobs: 1, number: 1, reason: 'valid_until', repo: fx.repoName },
    });
    await runJobs();
    expect(await check()).toBe(0);
    expect(fx.db.prepare('SELECT max(number) AS n FROM generation').get()).toEqual({ n: 2 });
  });

  it('une erreur sur un canal n empêche pas le contrôle des autres', async () => {
    await publish();
    await publishChannel(deps(), fx.repoName, 'testing');
    offset = 4 * DAY_MS;
    class BrokenOnStable extends AptPublisher {
      override generationDirectory(repo: string, channel: string, number: number): string {
        if (channel === 'stable') throw new Error('panne');
        return super.generationDirectory(repo, channel, number);
      }
    }
    expect(await check({ publishers: new Map([['deb', new BrokenOnStable()]]) })).toBe(1);
    expect(queued().map((job) => job.payload)).toEqual([{ repo: fx.repoName, channel: 'testing' }]);
    expect(logs.lines.some((line) => line['event'] === 'publish.renewal.check_failed')).toBe(true);
  });
});

describe('alerte avant expiration', () => {
  it('est journalisée à chaque passage dès les trois quarts de la validité, tant que l index servi est ancien', async () => {
    await publish();
    offset = 5 * DAY_MS;
    await check();
    expect(alerts()).toEqual([]);
    offset = 5.5 * DAY_MS;
    await check();
    await check();
    expect(alerts()).toHaveLength(2);
    expect(alerts()[0]).toMatchObject({
      level: 'error',
      repo: fx.repoName,
      channel: 'stable',
      target: 'local',
      number: 1,
      expired: false,
    });
    offset = 7.1 * DAY_MS;
    await check();
    expect(alerts().at(-1)).toMatchObject({ expired: true });

    await runJobs();
    const before = alerts().length;
    await check();
    expect(alerts()).toHaveLength(before);
  });

  it('désigne la cible en retard quand les autres sont à jour', async () => {
    const late = new MemoryTarget('retard');
    await publish({ targets: [target, late] });
    offset = 4 * DAY_MS;
    late.failNext = 'prepare';
    await publish({ targets: [target, late] });
    offset = 6 * DAY_MS;
    await check({ targets: [target, late] });
    expect(alerts().map((line) => line['target'])).toEqual(['retard']);
  });
});

describe('échéance inconnue', () => {
  const unknowns = () => logs.lines.filter((line) => line['event'] === 'publish.renewal.unknown');

  it('est signalée à chaque passage tant que la publication n a pas remplacé l index servi', async () => {
    await publish();
    await check();
    expect(unknowns()).toEqual([]);
    rmSync(join(fx.stagingDir, `apt/${fx.repoName}/_gen/stable/000001`), { recursive: true });
    await check();
    fx.db.prepare("UPDATE job SET state = 'failed', dedupe_key = NULL").run();
    await check();
    expect(unknowns()).toHaveLength(2);
    expect(unknowns()[0]).toMatchObject({
      level: 'error',
      repo: fx.repoName,
      channel: 'stable',
      target: 'local',
      number: 1,
      cause: 'staging',
    });

    await runJobs();
    await check();
    expect(unknowns()).toHaveLength(2);
  });

  it('est signalée sans republier quand l horloge est antérieure à la génération', async () => {
    await publish();
    offset = -DAY_MS;
    expect(await check()).toBe(0);
    expect(queued()).toEqual([]);
    expect(unknowns()).toMatchObject([{ target: 'local', number: 1, cause: 'clock' }]);

    offset = 0;
    await check();
    expect(unknowns()).toHaveLength(1);
  });

  it('attend aussi l horloge quand le staging manque en plus', async () => {
    await publish();
    rmSync(join(fx.stagingDir, `apt/${fx.repoName}/_gen/stable/000001`), { recursive: true });
    offset = -DAY_MS;
    expect(await check()).toBe(0);
    offset = 0;
    expect(await check()).toBe(1);
  });

  it('ne concerne pas un format sans échéance (rpm, apk)', async () => {
    const publishers: NonNullable<PublishDeps['publishers']> = new Map([['deb', new TwoLinkPublisher()]]);
    await publish({ publishers });
    await check({ publishers });
    expect(unknowns()).toEqual([]);
  });
});

describe('étalement d un lot de renouvellements', () => {
  /** Attente avant chaque publication en file, en secondes entières, dans l'ordre d'exécution. */
  const delays = () =>
    queued()
      .map((job) => Math.round((job.runAfter - clock.now().getTime()) / 1000))
      .sort((a, b) => a - b);
  const publishBoth = async () => {
    await publish();
    await publishChannel(deps(), fx.repoName, 'testing');
  };

  it('espace les publications des canaux non expirés : un retrait passe entre deux', async () => {
    await publishBoth();
    offset = 4 * DAY_MS;
    expect(await check()).toBe(2);
    const [first, second] = delays();
    expect(first).toBeLessThanOrEqual(0);
    expect(second).toBeGreaterThanOrEqual(25);
    expect(second).toBeLessThanOrEqual(30);
  });

  it('ne fait pas attendre un canal expiré', async () => {
    await publishBoth();
    offset = 8 * DAY_MS;
    expect(await check()).toBe(2);
    expect(Math.max(...delays())).toBeLessThanOrEqual(0);
  });

  it('publie toujours avant l expiration', async () => {
    await publishBoth();
    offset = 7 * DAY_MS - 40_000;
    expect(await check()).toBe(2);
    expect(Math.max(...delays())).toBeLessThanOrEqual(20);
  });
});

describe('planification', () => {
  const schedule = (notifyJobs: () => void) => new RenewalSchedule({ publish: deps(), newId, notifyJobs });

  it('contrôle au démarrage, puis à chaque intervalle, et réveille la file', async () => {
    await publish();
    offset = 20 * DAY_MS;
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    const notify = vi.fn();
    const renewals = schedule(notify);
    renewals.start();
    await vi.waitFor(() => expect(notify).toHaveBeenCalledTimes(1));
    expect(queued()).toHaveLength(1);

    fx.db.prepare("UPDATE job SET state = 'failed', dedupe_key = NULL").run();
    await vi.advanceTimersByTimeAsync(RENEWAL_CHECK_INTERVAL_MS);
    await vi.waitFor(() => expect(notify).toHaveBeenCalledTimes(2));
    renewals.stop();
    await vi.advanceTimersByTimeAsync(3 * RENEWAL_CHECK_INTERVAL_MS);
    expect(notify).toHaveBeenCalledTimes(2);
  });

  it('n écrit plus rien après l arrêt, même si un contrôle était en cours', async () => {
    await publish();
    offset = 20 * DAY_MS;
    const notify = vi.fn();
    const renewals = schedule(notify);
    renewals.start();
    renewals.stop();
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(queued()).toEqual([]);
    expect(notify).not.toHaveBeenCalled();
  });
});
