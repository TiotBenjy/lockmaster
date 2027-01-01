import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { listJobs } from '#db/repos/jobs.js';
import { referencedPackagePaths } from '#db/repos/publication.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { createIdGenerator } from '#domain/id.js';
import { JobRunner } from '#jobs/runner.js';
import { AptPublisher } from '#publish/apt/apt-publisher.js';
import { PUBLISH_JOB_KIND, publishJobHandler, RESYNC_JOB_KIND, resyncJobHandler } from '#publish/job.js';
import { retirePackage } from '#publish/retire.js';
import type { RetireRequest } from '#publish/retire.types.js';
import { RETIRE_JOB_KIND, removeRetiredFiles, retireJobHandler } from '#publish/retire-job.js';
import { publishChannel, resyncTarget } from '#publish/service.js';
import type { PublishDeps } from '#publish/types.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { FakeRandom } from '#test/fakes/random.js';
import { testDeps } from '#test/helpers/deps.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Courses entre un retrait (transaction synchrone d'un appelant hors de l'exécuteur de publication) et une
// publication en cours (docs/04 §5, ADR-0003) : la génération en construction ne doit ni s'enregistrer ni
// basculer avec le paquet retiré, le ramassage d'un autre canal ne supprime pas les paquets sains, une
// resynchronisation ne remet pas en service une génération plus ancienne que la courante.

let signer: TestSigner;
let fx: PublishFixture;
const newId = createIdGenerator({ now: () => new Date() }, new FakeRandom('courses'));
const poolPath = (name: string, version = '1.0-1') =>
  `apt/${fx.repoName}/pool/main/a/${name}/${name}_${version}_amd64.deb`;

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
});
afterEach(() => fx.close());

function retire(request: RetireRequest): void {
  tx(fx.db, (t) => retirePackage(t, { recorder: new SqliteAuditLog(fx.db), newId }, request));
}

const retireForCve = (packageId: string) =>
  retire({
    packageId,
    cause: 'cve',
    actor: 'system',
    now: Date.now(),
    decision: { verdict: 'block', ruleId: 'kev', reason: 're-matching : verdict aggravé' },
  });
const retireForMalware = (packageId: string) =>
  retire({ packageId, cause: 'malware', actor: 'system', now: Date.now() });

/** Signataire qui suspend la signature jusqu'à `release` : une publication reste en vol pendant ce temps. */
function gatedSigner() {
  let release: () => void = () => undefined;
  let reached: () => void = () => undefined;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const called = new Promise<void>((resolve) => {
    reached = resolve;
  });
  const gated: PublishDeps['signer'] = {
    signApkIndex: signer.client.signApkIndex,
    signRpmRepomd: signer.client.signRpmRepomd,
    async signAptRelease(keyId, content, context) {
      reached();
      await gate;
      return signer.client.signAptRelease(keyId, content, context);
    },
  };
  return { gated, called, release };
}

/** Générations non purgées qui publient encore le contenu du paquet. */
function unpurgedWith(packageId: string): number {
  const row = fx.db
    .prepare(
      `SELECT count(*) AS n FROM generation_entry e
       JOIN generation g ON g.channel_id = e.channel_id AND g.number = e.number
       JOIN package_version p ON p.artifact = e.artifact
       WHERE p.id = ? AND g.state <> 'purged'`,
    )
    .get(packageId) as { n: number };
  return row.n;
}

async function drainRetire(deps: PublishDeps): Promise<void> {
  const handlers = { [RETIRE_JOB_KIND]: retireJobHandler(deps, newId) };
  await new JobRunner({ db: fx.db, clock: { now: () => new Date() }, logger: deps.logger, handlers }).drain();
}

describe('retrait pendant une construction de génération', () => {
  it('paquet jamais publié : la génération en vol est refusée, rien n est envoyé', async () => {
    const id = await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('memoire');
    const signing = gatedSigner();
    const deps = fx.deps([target], { signer: signing.gated });

    const publishing = publishChannel(deps, fx.repoName, 'stable');
    await signing.called;
    retireForMalware(id);
    signing.release();

    await expect(publishing).rejects.toMatchObject({ code: 'PUBLISH_CONTENT_CHANGED' });
    expect(unpurgedWith(id)).toBe(0);
    expect(target.public.has(poolPath('acme-outil'))).toBe(false);
    expect(listJobs(fx.db, RETIRE_JOB_KIND)).toHaveLength(1);
    await drainRetire(fx.deps([target]));
    expect(target.public.has(poolPath('acme-outil'))).toBe(false);
  });

  it('paquet déjà publié : aucune génération non purgée ne le garde et le fichier quitte la cible', async () => {
    const target = new MemoryTarget('memoire');
    const id = await fx.addPackage('acme-outil', '1.0-1');
    await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    await fx.addPackage('acme-autre', '1.0-1');
    const signing = gatedSigner();

    const publishing = publishChannel(fx.deps([target], { signer: signing.gated }), fx.repoName, 'stable');
    await signing.called;
    retireForCve(id);
    signing.release();

    await expect(publishing).rejects.toMatchObject({ code: 'PUBLISH_CONTENT_CHANGED' });
    expect(unpurgedWith(id)).toBe(0);
    await drainRetire(fx.deps([target]));
    expect(target.public.has(poolPath('acme-outil'))).toBe(false);
  });

  it('retrait après l enregistrement de la génération : aucune bascule sur une génération purgée', async () => {
    const id = await fx.addPackage('acme-outil', '1.0-1');
    const first = new MemoryTarget('une');
    const second = new MemoryTarget('deux');
    let retired = false;
    first.beforeWritePrivate = async () => {
      if (retired) return;
      retired = true;
      retireForMalware(id);
    };

    const result = await publishChannel(fx.deps([first, second]), fx.repoName, 'stable');

    expect(result.targets).toEqual([
      { target: 'une', status: 'failed', number: 1, code: 'PUBLISH_GENERATION_PURGED' },
      { target: 'deux', status: 'failed', number: 1, code: 'PUBLISH_GENERATION_PURGED' },
    ]);
    expect(await first.readLink(`apt/${fx.repoName}/dists/stable`)).toBeNull();
    expect(await second.readLink(`apt/${fx.repoName}/dists/stable`)).toBeNull();
    expect(second.public.has(poolPath('acme-outil'))).toBe(false);
    expect(fx.channel().currentGeneration).toBeNull();
    expect(unpurgedWith(id)).toBe(0);
    await drainRetire(fx.deps([first, second]));
    expect(first.public.has(poolPath('acme-outil'))).toBe(false);
  });

  it('le job de retrait purge, avec audit, une génération enregistrée après le retrait', async () => {
    const id = await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('memoire');
    retireForMalware(id);
    // Génération enregistrée malgré tout (écriture hors des gardes) : le job la purge à son passage.
    tx(fx.db, (t) => {
      t.prepare(
        "INSERT INTO generation (channel_id, number, created_at, key_fingerprint, package_count, manifest_sha256, state) VALUES (?, 1, 1, 'x', 1, 'x', 'retained')",
      ).run(fx.channel().id);
      t.prepare(
        'INSERT INTO generation_entry (channel_id, number, path, artifact) SELECT ?, 1, ?, artifact FROM package_version WHERE id = ?',
      ).run(fx.channel().id, poolPath('acme-outil'), id);
    });

    await drainRetire(fx.deps([target]));

    expect(unpurgedWith(id)).toBe(0);
    const audit = fx.db.prepare("SELECT details FROM audit_event WHERE action = 'publish.generation.purge'").get() as {
      details: string;
    };
    expect(JSON.parse(audit.details)).toEqual({ number: 1, package: id, reason: 'retire' });
  });
});

describe('ramassage et resynchronisation après un retrait', () => {
  it('la publication d un autre canal ne supprime pas les paquets sains du canal retiré', async () => {
    const target = new MemoryTarget('memoire');
    const retiredId = await fx.addPackage('acme-outil', '1.0-1');
    await fx.addPackage('acme-sain', '1.0-1');
    await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    await fx.addPackage('acme-essai', '1.0-1', { channel: 'testing' });
    await publishChannel(fx.deps([target]), fx.repoName, 'testing');
    retireForCve(retiredId);

    await publishChannel(fx.deps([target]), fx.repoName, 'testing');

    expect(target.public.has(poolPath('acme-sain'))).toBe(true);
    expect(target.public.has(poolPath('acme-outil'))).toBe(false);
  });

  it('un snapshot d une génération purgée par le ramassage ordinaire retient encore ses paquets', async () => {
    const target = new MemoryTarget('memoire');
    await fx.addPackage('acme-outil', '1.0-1');
    await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    tx(fx.db, (t) => {
      t.prepare(
        "INSERT INTO snapshot (id, channel_id, number, name, created_by, created_at) VALUES ('s1', ?, 1, 'avant', 'cli:test', 1)",
      ).run(fx.channel().id);
      t.prepare("UPDATE generation SET state = 'purged' WHERE number = 1").run();
    });

    expect(referencedPackagePaths(fx.db, 'memoire').has(poolPath('acme-outil'))).toBe(true);
  });

  it('une resynchronisation ne remet pas en service une génération antérieure à la courante', async () => {
    const target = new MemoryTarget('memoire');
    await fx.addPackage('acme-sain', '1.0-1');
    await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    const id = await fx.addPackage('acme-outil', '1.0-1');
    await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    retireForCve(id);
    const deps = fx.deps([target]);

    await expect(resyncTarget(deps, 'memoire', fx.repoName, 'stable')).rejects.toMatchObject({
      code: 'PUBLISH_GENERATION_STALE',
    });
    expect(await target.readLink(`apt/${fx.repoName}/dists/stable`)).toBe('../_gen/stable/000002');
    expect(fx.channel().currentGeneration).toBe(2);

    tx(fx.db, (t) => t.prepare('DELETE FROM job').run());
    const job = {
      id: 'resync-1',
      kind: RESYNC_JOB_KIND,
      payload: { target: 'memoire', repo: fx.repoName, channel: 'stable' },
      state: 'running' as const,
      attempts: 1,
      runAfter: 0,
      error: null,
      dedupeKey: null,
    };
    await resyncJobHandler(deps, newId)(job, new AbortController().signal);
    expect(listJobs(fx.db, PUBLISH_JOB_KIND)).toHaveLength(1);
  });

  it('le staging d une génération purgée reste tant qu elle est active, puis part à la publication suivante', async () => {
    const target = new MemoryTarget('memoire');
    const id = await fx.addPackage('acme-outil', '1.0-1');
    await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    const staged = join(fx.stagingDir, `apt/${fx.repoName}/_gen/stable/000001`);
    expect(existsSync(staged)).toBe(true);
    retireForCve(id);

    await drainRetire(fx.deps([target]));
    // Encore active sur la cible : la vérification compare ce qu'elle sert à son staging.
    expect(existsSync(staged)).toBe(true);

    await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    expect(existsSync(staged)).toBe(false);
  });
});

describe('retrait : chemins et publieurs', () => {
  it('un job rejoué ne supprime pas le fichier sain qui a repris le même chemin', async () => {
    const first = new MemoryTarget('une');
    const second = new MemoryTarget('deux');
    const id = await fx.addPackage('acme-outil', '1.0-1');
    await publishChannel(fx.deps([first, second]), fx.repoName, 'stable');
    const path = poolPath('acme-outil');
    retireForCve(id);
    second.failNext = 'remove';
    await expect(removeRetiredFiles(fx.deps([first, second]), newId, id)).rejects.toMatchObject({
      code: 'RETIRE_TARGET_FAILED',
    });
    // Variante d'epoch : même nom de fichier dans le pool, publiable maintenant que P est purgé.
    const variantId = await fx.addPackage('acme-outil', '1:1.0-1', { variant: 'q' });
    await publishChannel(fx.deps([first, second]), fx.repoName, 'stable');
    expect(first.public.has(path)).toBe(true);

    await removeRetiredFiles(fx.deps([first, second]), newId, id);

    expect(first.public.has(path)).toBe(true);
    expect(second.public.has(path)).toBe(false);
    const row = fx.db.prepare("SELECT artifact FROM target_file WHERE target = 'une' AND path = ?").get(path);
    const variant = fx.db.prepare('SELECT artifact FROM package_version WHERE id = ?').get(variantId);
    expect(row).toEqual(variant);
  });

  it('valide les chemins à supprimer par le publieur du format du dépôt', async () => {
    const target = new MemoryTarget('memoire');
    const id = await fx.addPackage('acme-outil', '1.0-1');
    await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    retireForCve(id);
    class RefusingPublisher extends AptPublisher {
      override assertPackagePath(): string {
        throw new LockmasterError('TEST_PATH_REFUSED', 'refus du publieur');
      }
    }
    const publishers = new Map([['deb' as const, new RefusingPublisher()]]);

    await expect(removeRetiredFiles(fx.deps([target], { publishers }), newId, id)).rejects.toMatchObject({
      code: 'TEST_PATH_REFUSED',
    });
    expect(target.public.has(poolPath('acme-outil'))).toBe(true);
  });

  it('une publication refusée faute de contenu publiable est un succès du job, journalisé', async () => {
    const id = await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('memoire');
    const signing = gatedSigner();
    const { logger, logs } = testDeps();
    const job = {
      id: 'publish-1',
      kind: PUBLISH_JOB_KIND,
      payload: { repo: fx.repoName, channel: 'stable' },
      state: 'running' as const,
      attempts: 1,
      runAfter: 0,
      error: null,
      dedupeKey: null,
    };

    const running = publishJobHandler(fx.deps([target], { signer: signing.gated, logger }), newId)(
      job,
      new AbortController().signal,
    );
    await signing.called;
    retireForMalware(id);
    signing.release();

    await expect(running).resolves.toBeUndefined();
    expect(logs.lines).toContainEqual(expect.objectContaining({ event: 'publish.content_changed', channel: 'stable' }));
  });
});
