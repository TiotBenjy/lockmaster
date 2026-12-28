import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { listJobs } from '#db/repos/jobs.js';
import { createIdGenerator } from '#domain/id.js';
import { PUBLISH_JOB_KIND, RESYNC_JOB_KIND } from '#publish/job.js';
import { requestPublish, requestTargetResync } from '#publish/requests.js';
import { publishChannel } from '#publish/service.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { FakeRandom } from '#test/fakes/random.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Demandes de publication (API, CLI) : elles mettent des jobs en file et sont auditées, sans jamais
// publier elles-mêmes (seul `serve` publie, ADR-0003).

let signer: TestSigner;
let fx: PublishFixture;

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
});
afterEach(() => fx.close());

function context() {
  return {
    actor: 'system',
    ip: null,
    now: Date.now(),
    newId: createIdGenerator({ now: () => new Date() }, new FakeRandom('requests')),
  };
}

const auditCount = (action: string) =>
  (fx.db.prepare('SELECT count(*) AS n FROM audit_event WHERE action = ?').get(action) as { n: number }).n;

describe('requestPublish', () => {
  it('met en file la publication de chaque canal d un dépôt, sans doubler un job en attente', () => {
    const recorder = new SqliteAuditLog(fx.db);
    const selection = { repo: fx.repoName, channel: null, target: null };
    expect(requestPublish(fx.db, recorder, ['local'], selection, context())).toBe(2);
    expect(requestPublish(fx.db, recorder, ['local'], selection, context())).toBe(0);
    expect(listJobs(fx.db, PUBLISH_JOB_KIND)).toHaveLength(2);
    expect(auditCount('publish.request')).toBe(2);
  });

  it('met en file une resynchronisation pour une seule cible, et refuse une cible ou un canal inconnus', () => {
    const recorder = new SqliteAuditLog(fx.db);
    const selection = { repo: fx.repoName, channel: 'stable', target: 'local' };
    expect(requestPublish(fx.db, recorder, ['local'], selection, context())).toBe(1);
    expect(listJobs(fx.db, RESYNC_JOB_KIND)[0]?.payload).toEqual({
      target: 'local',
      repo: fx.repoName,
      channel: 'stable',
    });
    expect(() => requestPublish(fx.db, recorder, ['local'], { ...selection, target: 'autre' }, context())).toThrow(
      expect.objectContaining({ code: 'TARGET_NOT_FOUND' }),
    );
    expect(() => requestPublish(fx.db, recorder, ['local'], { ...selection, channel: 'absent' }, context())).toThrow(
      expect.objectContaining({ code: 'CHANNEL_NOT_FOUND' }),
    );
  });
});

describe('requestTargetResync', () => {
  it('met en file la resynchronisation des seuls canaux déjà publiés, avec une entrée d audit', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    await publishChannel(fx.deps([new MemoryTarget('local')]), fx.repoName, 'stable');
    const recorder = new SqliteAuditLog(fx.db);
    expect(requestTargetResync(fx.db, recorder, ['local'], 'local', context())).toBe(1);
    expect(auditCount('publish.target.resync')).toBe(1);
    expect(() => requestTargetResync(fx.db, recorder, ['local'], 'autre', context())).toThrow(
      expect.objectContaining({ code: 'TARGET_NOT_FOUND' }),
    );
  });
});
