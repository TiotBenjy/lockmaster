import { chmodSync, cpSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { listJobs } from '#db/repos/jobs.js';
import { LockmasterError } from '#domain/errors.js';
import { createIdGenerator } from '#domain/id.js';
import { publishJobHandler, RESYNC_JOB_KIND, resyncJobHandler } from '#publish/job.js';
import { publishChannel, resyncTarget } from '#publish/service.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { FakeRandom } from '#test/fakes/random.js';
import { TwoLinkPublisher } from '#test/fakes/two-link-publisher.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Isolation des cibles et rejeu (M3) : une cible en échec n'empêche ni les autres ni le pipeline ; elle
// est resynchronisée plus tard avec la MÊME génération, relue en staging (jamais reconstruite : deux
// cibles ne servent pas deux « génération N » différentes). Un job de resynchronisation est mis en file
// pour chaque cible en échec, et échoue tant que la cible reste en panne (rejoué par la file).

let signer: TestSigner;
let fx: PublishFixture;
const ids = createIdGenerator({ now: () => new Date() }, new FakeRandom('resync'));

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
});
afterEach(() => fx.close());

const inRelease = (number: number) => `apt/${fx.repoName}/_gen/stable/${String(number).padStart(6, '0')}/InRelease`;

function fileText(target: MemoryTarget, path: string): string {
  const node = target.public.get(path);
  if (node?.kind !== 'file') throw new Error(`absent : ${path}`);
  return new TextDecoder().decode(node.data);
}

function job(kind: string, payload: Record<string, unknown>) {
  return {
    id: 'job',
    kind,
    payload,
    state: 'running' as const,
    attempts: 1,
    runAfter: 0,
    error: null,
    dedupeKey: null,
  };
}

describe('resynchronisation d une cible', () => {
  it('renvoie la génération déjà signée sur la cible en échec, sans en construire une autre', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const healthy = new MemoryTarget('sain');
    const broken = new MemoryTarget('panne');
    broken.failNext = 'prepare';
    const deps = fx.deps([healthy, broken]);
    const result = await publishChannel(deps, fx.repoName, 'stable');
    expect(result.targets.map((outcome) => outcome.status)).toEqual(['active', 'failed']);

    const outcome = await resyncTarget(deps, 'panne', fx.repoName, 'stable');
    expect(outcome).toEqual({ target: 'panne', status: 'active', number: 1 });
    expect(fileText(broken, inRelease(1))).toBe(fileText(healthy, inRelease(1)));
    const generations = fx.db.prepare('SELECT count(*) AS n FROM generation').get();
    expect(generations).toEqual({ n: 1 });
  });

  it('refuse une cible inconnue et ne fait rien pour un canal jamais publié', async () => {
    const deps = fx.deps([new MemoryTarget('local')]);
    await expect(resyncTarget(deps, 'absente', fx.repoName, 'stable')).rejects.toMatchObject({
      code: 'TARGET_NOT_FOUND',
    });
    expect(await resyncTarget(deps, 'local', fx.repoName, 'stable')).toBeNull();
  });
});

describe('jobs de publication et de resynchronisation', () => {
  it('met en file une resynchronisation par cible en échec, une seule à la fois', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const broken = new MemoryTarget('panne');
    const deps = fx.deps([new MemoryTarget('sain'), broken]);
    const payload = { repo: fx.repoName, channel: 'stable' };
    broken.failNext = 'prepare';
    await publishJobHandler(deps, ids)(job('publish', payload), new AbortController().signal);
    broken.failNext = 'prepare';
    await publishJobHandler(deps, ids)(job('publish', payload), new AbortController().signal);
    const resyncs = listJobs(fx.db, RESYNC_JOB_KIND);
    expect(resyncs).toHaveLength(1);
    expect(resyncs[0]?.payload).toEqual({ target: 'panne', repo: fx.repoName, channel: 'stable' });
  });

  it('fait échouer le job de resynchronisation tant que la cible reste en panne', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const broken = new MemoryTarget('panne');
    const deps = fx.deps([broken]);
    broken.failNext = 'prepare';
    await publishChannel(deps, fx.repoName, 'stable');
    const resync = resyncJobHandler(deps, ids);
    const payload = { target: 'panne', repo: fx.repoName, channel: 'stable' };
    broken.failNext = 'prepare';
    await expect(resync(job(RESYNC_JOB_KIND, payload), new AbortController().signal)).rejects.toMatchObject({
      code: 'TARGET_RESYNC_FAILED',
    });
    await resync(job(RESYNC_JOB_KIND, payload), new AbortController().signal);
    expect(broken.public.has(inRelease(1))).toBe(true);
  });
});

describe('génération relue en staging (G3)', () => {
  it('ne renvoie pas une génération proche de son Valid-Until : met en file une nouvelle publication', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const broken = new MemoryTarget('panne');
    broken.failNext = 'prepare';
    await publishChannel(fx.deps([broken]), fx.repoName, 'stable');
    const later = new Date(Date.now() + 7 * 86_400_000);
    const lateDeps = fx.deps([broken], { clock: { now: () => later } });
    await expect(resyncTarget(lateDeps, 'panne', fx.repoName, 'stable')).rejects.toMatchObject({
      code: 'PUBLISH_GENERATION_STALE',
    });
    const payload = { target: 'panne', repo: fx.repoName, channel: 'stable' };
    await resyncJobHandler(lateDeps, ids)(job(RESYNC_JOB_KIND, payload), new AbortController().signal);
    expect(broken.public.has(inRelease(1))).toBe(false);
    expect(listJobs(fx.db, 'publish').map((queued) => queued.payload)).toEqual([
      { repo: fx.repoName, channel: 'stable' },
    ]);
  });

  it('renvoie une génération fraîche avec la plus courte validité acceptée, sans nouvelle publication', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const broken = new MemoryTarget('panne');
    broken.failNext = 'prepare';
    const shortest = { validUntilDays: 1 };
    await publishChannel(fx.deps([broken], shortest), fx.repoName, 'stable');
    const resync = job(RESYNC_JOB_KIND, { target: 'panne', repo: fx.repoName, channel: 'stable' });
    await resyncJobHandler(fx.deps([broken], shortest), ids)(resync, new AbortController().signal);
    expect(broken.public.has(inRelease(1))).toBe(true);
    expect(listJobs(fx.db, 'publish')).toEqual([]);

    const inHours = (hours: number) => ({ now: () => new Date(Date.now() + hours * 3_600_000) });
    const resyncAt = (hours: number) =>
      resyncTarget(fx.deps([broken], { ...shortest, clock: inHours(hours) }), 'panne', fx.repoName, 'stable');
    expect(await resyncAt(13)).toMatchObject({ status: 'active', number: 1 });
    await expect(resyncAt(19)).rejects.toMatchObject({ code: 'PUBLISH_GENERATION_STALE' });
  });

  it('ne renvoie pas une génération dont le staging a été altéré', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const broken = new MemoryTarget('panne');
    broken.failNext = 'prepare';
    const deps = fx.deps([broken]);
    await publishChannel(deps, fx.repoName, 'stable');
    const staged = join(fx.stagingDir, `apt/${fx.repoName}/_gen/stable/000001/InRelease`);
    chmodSync(staged, 0o600);
    writeFileSync(staged, readFileSync(staged, 'utf8').replace('Suite: stable', 'Suite: altere'));
    await expect(resyncTarget(deps, 'panne', fx.repoName, 'stable')).rejects.toBeDefined();
    expect(broken.public.has(inRelease(1))).toBe(false);
  });
});

describe('staging corrompu à la resynchronisation', () => {
  it.each(['InRelease', 'Release.gpg', 'main/binary-amd64/Packages', 'main/binary-amd64/Packages.gz'])(
    'met en file une nouvelle publication au lieu d échouer sans fin (%s)',
    async (file) => {
      await fx.addPackage('acme-outil', '1.0-1');
      const broken = new MemoryTarget('panne');
      broken.failNext = 'prepare';
      const deps = fx.deps([broken]);
      await publishChannel(deps, fx.repoName, 'stable');
      writeFileSync(join(fx.stagingDir, `apt/${fx.repoName}/_gen/stable/000001/${file}`), 'corrompu');

      const payload = { target: 'panne', repo: fx.repoName, channel: 'stable' };
      await resyncJobHandler(deps, ids)(job(RESYNC_JOB_KIND, payload), new AbortController().signal);
      expect(broken.public.has(inRelease(1))).toBe(false);
      expect(listJobs(fx.db, 'publish').map((queued) => queued.payload)).toEqual([
        { repo: fx.repoName, channel: 'stable' },
      ]);

      // La publication mise en file construit une génération neuve, sans relire celle qui est corrompue.
      const rebuilt = await publishChannel(deps, fx.repoName, 'stable');
      expect(rebuilt.targets).toEqual([{ target: 'panne', status: 'active', number: 2 }]);
    },
  );
});

describe('audit d un staging invalide', () => {
  const invalidStagings = () =>
    fx.db.prepare("SELECT target, details FROM audit_event WHERE action = 'publish.staging.invalid'").all();

  async function resyncAfter(corrupt: (directory: string) => void): Promise<void> {
    await fx.addPackage('acme-outil', '1.0-1');
    const broken = new MemoryTarget('panne');
    broken.failNext = 'prepare';
    const deps = fx.deps([broken]);
    await publishChannel(deps, fx.repoName, 'stable');
    corrupt(join(fx.stagingDir, `apt/${fx.repoName}/_gen/stable/000001`));
    const payload = { target: 'panne', repo: fx.repoName, channel: 'stable' };
    await resyncJobHandler(deps, ids)(job(RESYNC_JOB_KIND, payload), new AbortController().signal);
    expect(listJobs(fx.db, 'publish')).toHaveLength(1);
  }

  const entry = (code: string) => ({
    target: `${fx.repoName}/stable`,
    details: JSON.stringify({ code, number: 1 }),
  });

  it('garde la trace d un index falsifié, alors que le job réussit', async () => {
    await resyncAfter((directory) => writeFileSync(join(directory, 'main/binary-amd64/Packages'), 'corrompu'));
    expect(invalidStagings()).toEqual([entry('PUBLISH_STAGING_INVALID')]);
  });

  it('garde le code d origine d une signature refusée', async () => {
    await resyncAfter((directory) => writeFileSync(join(directory, 'InRelease'), 'corrompu'));
    expect(invalidStagings()).toEqual([entry('OPENPGP_SIGNATURE_INVALID')]);
  });

  it('refuse une génération valide d un autre canal, copiée à la place', async () => {
    await publishChannel(fx.deps([new MemoryTarget('autre')]), fx.repoName, 'testing');
    await resyncAfter((directory) => {
      rmSync(directory, { recursive: true });
      cpSync(join(fx.stagingDir, `apt/${fx.repoName}/_gen/testing/000001`), directory, { recursive: true });
    });
    expect(invalidStagings()).toEqual([entry('PUBLISH_STAGING_INVALID')]);
  });

  it('garde la trace d un lien posé dans le staging', async () => {
    await resyncAfter((directory) => symlinkSync('/etc/passwd', join(directory, 'fuite')));
    expect(invalidStagings()).toEqual([entry('PUBLISH_STAGING_INVALID')]);
  });
});

describe('empreinte de la génération en staging', () => {
  const payload = () => ({ target: 'panne', repo: fx.repoName, channel: 'stable' });
  const audits = () =>
    fx.db.prepare("SELECT details FROM audit_event WHERE action LIKE 'publish.staging.%'").all() as {
      details: string;
    }[];

  it('refuse, audite et reconstruit une ancienne génération du même canal copiée à la place de la dernière', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const broken = new MemoryTarget('panne');
    const deps = fx.deps([broken]);
    await publishChannel(deps, fx.repoName, 'stable');
    await fx.addPackage('acme-outil', '1.0-2');
    broken.failNext = 'prepare';
    await publishChannel(deps, fx.repoName, 'stable');

    // Signatures valides, bon canal, bonne clé : seule l'empreinte distingue la génération 1 de la 2.
    const generations = join(fx.stagingDir, `apt/${fx.repoName}/_gen/stable`);
    rmSync(join(generations, '000002'), { recursive: true });
    cpSync(join(generations, '000001'), join(generations, '000002'), { recursive: true });

    await resyncJobHandler(deps, ids)(job(RESYNC_JOB_KIND, payload()), new AbortController().signal);
    expect(broken.public.has(inRelease(2))).toBe(false);
    expect(audits().map((audit) => JSON.parse(audit.details))).toEqual([
      { code: 'PUBLISH_STAGING_INVALID', number: 2 },
    ]);
    expect(listJobs(fx.db, 'publish')).toHaveLength(1);
    const rebuilt = await publishChannel(deps, fx.repoName, 'stable');
    expect(rebuilt.targets).toEqual([{ target: 'panne', status: 'active', number: 3 }]);
  });

  it('reconstruit sans audit de falsification une génération antérieure à l empreinte', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const broken = new MemoryTarget('panne');
    broken.failNext = 'prepare';
    const deps = fx.deps([broken]);
    await publishChannel(deps, fx.repoName, 'stable');
    fx.db.prepare('UPDATE generation SET files_sha256 = NULL').run();
    await expect(resyncTarget(deps, 'panne', fx.repoName, 'stable')).rejects.toMatchObject({
      code: 'PUBLISH_GENERATION_STALE',
    });
    await resyncJobHandler(deps, ids)(job(RESYNC_JOB_KIND, payload()), new AbortController().signal);
    expect(broken.public.has(inRelease(1))).toBe(false);
    expect(audits()).toEqual([]);
    expect(listJobs(fx.db, 'publish')).toHaveLength(1);
  });
});

describe('staging intact dont la signature ne se vérifie pas', () => {
  const DAY_MS = 86_400_000;
  const audits = () =>
    fx.db.prepare("SELECT action, details FROM audit_event WHERE action LIKE 'publish.staging.%'").all();

  it.each([
    ['horloge reculée', -30 * DAY_MS],
    ['certificat expiré', 20 * 366 * DAY_MS],
  ])('ne bascule rien et ne l audite pas comme falsifié (%s)', async (_case, shift) => {
    await fx.addPackage('acme-outil', '1.0-1');
    const broken = new MemoryTarget('panne');
    broken.failNext = 'prepare';
    await publishChannel(fx.deps([broken]), fx.repoName, 'stable');

    const shifted = fx.deps([broken], { clock: { now: () => new Date(Date.now() + shift) } });
    const resync = job(RESYNC_JOB_KIND, { target: 'panne', repo: fx.repoName, channel: 'stable' });
    await expect(resyncJobHandler(shifted, ids)(resync, new AbortController().signal)).rejects.toMatchObject({
      code: 'PUBLISH_SIGNATURE_UNVERIFIABLE',
    });
    expect(broken.public.has(inRelease(1))).toBe(false);
    expect(audits()).toEqual([
      {
        action: 'publish.staging.unverifiable',
        details: JSON.stringify({ code: 'OPENPGP_SIGNATURE_INVALID', number: 1 }),
      },
    ]);
    // Pas de reconstruction : signée à une date fausse, elle irait aussi sur les cibles saines.
    expect(listJobs(fx.db, 'publish')).toEqual([]);

    // Horloge corrigée : le rejeu du job renvoie la même génération.
    await resyncJobHandler(fx.deps([broken]), ids)(resync, new AbortController().signal);
    expect(broken.public.has(inRelease(1))).toBe(true);
  });
});

describe('staging intact refusé par son publieur', () => {
  /** Publieur d'une version ultérieure : il refuse, avec `code`, ce que la version précédente a construit. */
  class StricterPublisher extends TwoLinkPublisher {
    readonly #code: string;

    constructor(code: string) {
      super();
      this.#code = code;
    }

    override async verifySignatures(): Promise<void> {
      throw new LockmasterError(this.#code, 'règle ajoutée depuis la construction');
    }
  }

  async function resyncRefusedWith(code: string): Promise<{ target: MemoryTarget; resync: Promise<void> }> {
    await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('panne');
    target.failNext = 'prepare';
    await publishChannel(
      fx.deps([target], { publishers: new Map([['deb', new TwoLinkPublisher()]]) }),
      fx.repoName,
      'stable',
    );
    const upgraded = fx.deps([target], { publishers: new Map([['deb', new StricterPublisher(code)]]) });
    const payload = { target: 'panne', repo: fx.repoName, channel: 'stable' };
    const resync = resyncJobHandler(upgraded, ids)(job(RESYNC_JOB_KIND, payload), new AbortController().signal);
    return { target, resync: Promise.resolve(resync) };
  }
  const stagingAudits = () =>
    fx.db.prepare("SELECT action FROM audit_event WHERE action LIKE 'publish.staging.%'").all();

  it('est reconstruit, sans audit de falsification, si une règle a été durcie', async () => {
    const { target, resync } = await resyncRefusedWith('PUBLISH_STAGING_INVALID');
    await resync;
    expect(target.public.size).toBe(0);
    expect(stagingAudits()).toEqual([]);
    expect(listJobs(fx.db, 'publish').map((queued) => queued.payload)).toEqual([
      { repo: fx.repoName, channel: 'stable' },
    ]);
  });

  // Codes d'un index APK dont la signature RSA est fausse, ou dont la clé publique est illisible.
  it.each(['PUBLISH_SIGNATURE_INVALID', 'APK_KEY_INVALID'])(
    "n'est ni renvoyé ni reconstruit si sa signature est refusée (%s)",
    async (code) => {
      const { target, resync } = await resyncRefusedWith(code);
      await expect(resync).rejects.toMatchObject({ code: 'PUBLISH_SIGNATURE_UNVERIFIABLE' });
      expect(target.public.size).toBe(0);
      expect(stagingAudits()).toEqual([{ action: 'publish.staging.unverifiable' }]);
      expect(listJobs(fx.db, 'publish')).toEqual([]);
    },
  );
});

describe('clé du dépôt à la resynchronisation', () => {
  it("ne renvoie pas une génération signée par une clé qui n'est plus active : met en file une publication", async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const broken = new MemoryTarget('panne');
    broken.failNext = 'prepare';
    const deps = fx.deps([broken]);
    await publishChannel(deps, fx.repoName, 'stable');
    fx.db.prepare("UPDATE signing_key SET state = 'retired' WHERE purpose = 'repo'").run();
    const payload = { target: 'panne', repo: fx.repoName, channel: 'stable' };
    await resyncJobHandler(deps, ids)(job(RESYNC_JOB_KIND, payload), new AbortController().signal);
    expect(broken.public.has(inRelease(1))).toBe(false);
    expect(listJobs(fx.db, 'publish').map((queued) => queued.payload)).toEqual([
      { repo: fx.repoName, channel: 'stable' },
    ]);
  });
});
