import { createHash } from 'node:crypto';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { insertPackage } from '#db/repos/packages.js';
import {
  insertGeneration,
  markTargetActive,
  markTargetPushing,
  publishablePackages,
  referencedPackagePaths,
  setGenerationState,
} from '#db/repos/publication.js';
import { listChannels } from '#db/repos/repositories.js';
import { requestResignature } from '#db/repos/resignature.js';
import { artifactFamily } from '#db/repos/retirement.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseRpm } from '#formats/rpm/format.js';
import { admitToEntryChannel } from '#pipeline/admission.js';
import { BlobClaims } from '#pipeline/limits.js';
import { resignJobHandler } from '#pipeline/resign.js';
import { RESIGN_JOB_KIND } from '#pipeline/resign-request.js';
import { retirePackage } from '#publish/retire.js';
import { removeRetiredFiles } from '#publish/retire-job.js';
import { rpmPublisherSources } from '#publish/rpm/sources.js';
import { publishChannel } from '#publish/service.js';
import type { PublishDeps } from '#publish/types.js';
import { FakeMalwareScanner } from '#test/fakes/malware-scanner.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { InProcessAnalyzer } from '#test/fakes/package-analyzer.js';
import { FakeRandom } from '#test/fakes/random.js';
import { buildRpm } from '#test/fixtures/builders/rpm.js';
import { testDeps } from '#test/helpers/deps.js';
import { insertFormatRepository } from '#test/helpers/format-repository.js';
import { advancePackage } from '#test/helpers/publish.js';
import { createRpmPublishFixture, type RpmPublishFixture, rpmGenerators } from '#test/helpers/publish-rpm.js';
import { OBSOLETES_TAGS } from '#test/helpers/resign.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Du vrai job `package.resign` au publieur et au retrait (docs/03 §3.4, docs/04 §2.5 et §5, SEC-25) : ce que le job
// écrit en base suffit à publier le paquet, puis à retrouver tous ses fichiers successifs.

const MIB = 1024 * 1024;
const PACKAGE_ID = 'paquet';
const clock = { now: () => new Date() };
const newId = createIdGenerator(clock, new FakeRandom('rpm-job'));

let signer: TestSigner;
let fx: RpmPublishFixture;
let target: MemoryTarget;
let deps: PublishDeps;

beforeAll(async () => {
  signer = await startTestSigner(clock, rpmGenerators);
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createRpmPublishFixture(signer);
  target = new MemoryTarget('local');
  deps = fx.base.deps([target]);
});
afterEach(() => fx.close());

const publish = () => publishChannel(deps, fx.repoName, 'stable');
const current = () => publishablePackages(fx.base.db, fx.channel().id)[0]?.sha256 ?? '';
const pathOf = (sha256: string) =>
  `rpm/${fx.repoName}/stable/x86_64/Packages/${sha256.slice(0, 16)}/acme-outil-1.0-1.el9.x86_64.rpm`;

/** Paquet reçu, approuvé et admis comme le fait le pipeline ; rend l'empreinte de l'original. */
async function approve(): Promise<string> {
  const identity = { name: 'acme-outil', version: '1.0', release: '1.el9', arch: 'x86_64' };
  const bytes = buildRpm({ ...identity, omit: OBSOLETES_TAGS });
  const parsed = await parseRpm(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
  async function* body() {
    yield bytes;
  }
  await fx.base.blobs.write(body(), { maxBytes: MIB });
  const { id: repoId, name: repoName } = fx.repo();
  tx(fx.base.db, (t) => {
    const now = Date.now();
    insertPackage(t, { id: PACKAGE_ID, repoId, parsed, state: 'received', uploadedBy: null, now });
    advancePackage(t, PACKAGE_ID, 'approved', now);
    admitToEntryChannel(t, newId, { packageId: PACKAGE_ID, repoId, repoName, by: null, now });
  });
  return parsed.digests.sha256;
}

async function runResignJob(beforeRead?: (sha256: string) => void): Promise<void> {
  const honest = new InProcessAnalyzer();
  const handler = resignJobHandler({
    db: fx.base.db,
    recorder: new SqliteAuditLog(fx.base.db),
    clock,
    newId,
    logger: testDeps().logger,
    blobs: fx.base.blobs,
    analyzer: {
      inspect: honest.inspect.bind(honest),
      parse: async (input) => {
        const parsed = await honest.parse(input);
        beforeRead?.(parsed.digests.sha256);
        return parsed;
      },
    },
    inspector: honest,
    formatLimits: { ...DEFAULT_LIMITS, maxPackageBytes: MIB },
    malware: new FakeMalwareScanner(),
    clamavReady: () => true,
    clamavEpoch: () => 0,
    signer: signer.client,
    disk: { freeBytes: async () => 1024 * MIB },
    minFreeDiskBytes: MIB,
    claims: new BlobClaims(),
    notifyJobs: () => {},
  });
  const job = { id: 'job', kind: RESIGN_JOB_KIND, payload: { packageId: PACKAGE_ID } };
  await handler(job as unknown as Parameters<typeof handler>[0], new AbortController().signal);
}

/** Nouvelle re-signature du même paquet ; une signature est datée à la seconde. */
async function resignAgain(): Promise<string> {
  const previous = current();
  await new Promise((resolve) => setTimeout(resolve, 1100));
  tx(fx.base.db, (t) => requestResignature(t, { packageId: PACKAGE_ID, requestedBy: null, now: Date.now() }));
  await runResignJob();
  expect(current()).not.toBe(previous);
  return current();
}

const retire = () =>
  tx(fx.base.db, (t) =>
    retirePackage(
      t,
      { recorder: new SqliteAuditLog(fx.base.db), newId },
      { packageId: PACKAGE_ID, cause: 'malware', actor: 'system', now: Date.now() },
    ),
  );

describe('paquet re-signé par le job', () => {
  it('est publié, et le reste pendant qu une nouvelle re-signature attend', async () => {
    await approve();
    await runResignJob();
    expect(await publish()).toMatchObject({ number: 1, targets: [{ status: 'active' }] });
    expect(await target.readPublic(pathOf(current()))).not.toBeNull();
    tx(fx.base.db, (t) => requestResignature(t, { packageId: PACKAGE_ID, requestedBy: null, now: Date.now() }));
    expect(await rpmPublisherSources(fx.base).resignedHeader(PACKAGE_ID)).toBeDefined();
  });

  it('retiré, tous ses fichiers successifs quittent les cibles, original compris dans la recherche', async () => {
    const original = await approve();
    await runResignJob();
    const first = current();
    await publish();
    const second = await resignAgain();
    await publish();

    expect(artifactFamily(fx.base.db, second)).toEqual(new Set([original, first, second]));
    expect(retire()).toMatchObject({ status: 'retired', purged: 2 });
    const { paths } = await removeRetiredFiles(deps, newId, PACKAGE_ID);
    expect(paths).toEqual([pathOf(first), pathOf(second)].sort());
    for (const path of paths) expect(await target.readPublic(path), path).toBeNull();
  });

  it('un artefact déjà connu sans origine est rattaché à l original', async () => {
    const original = await approve();
    let resigned = '';
    await runResignJob((sha256) => {
      resigned = sha256;
      fx.base.db
        .prepare(
          `INSERT INTO artifact (sha256, sha512, sha1, md5, size, format, created_at)
           VALUES (?, ?, ?, ?, 1, 'rpm', 0)`,
        )
        .run(sha256, '0'.repeat(128), '0'.repeat(40), '0'.repeat(32));
    });
    expect(current()).toBe(resigned);
    expect(artifactFamily(fx.base.db, resigned)).toEqual(new Set([original, resigned]));
  });

  it('un ancien fichier encore servi par une génération purgée est gardé, jusqu au retrait du paquet', async () => {
    await approve();
    await runResignJob();
    const first = current();
    await publish();
    await resignAgain();
    fx.base.db.prepare("UPDATE generation SET state = 'purged' WHERE number = 1").run();
    expect(referencedPackagePaths(fx.base.db, 'local').has(pathOf(first))).toBe(true);
    retire();
    expect(referencedPackagePaths(fx.base.db, 'local').has(pathOf(first))).toBe(false);
  });
});

describe('base altérée', () => {
  it('refuse un fichier signé par la clé du dépôt que rien n enregistre comme re-signé', async () => {
    await approve();
    await runResignJob();
    fx.base.db.exec('DELETE FROM channel_entry; DELETE FROM package_resignature');
    expect(await rpmPublisherSources(fx.base).resignedHeader(PACKAGE_ID)).toBeUndefined();
  });

  it('refuse un paquet dont le fichier n est plus celui que la re-signature a enregistré', async () => {
    const original = await approve();
    await runResignJob();
    const { resignedHeader } = rpmPublisherSources(fx.base);
    expect(await resignedHeader(PACKAGE_ID)).toBeDefined();
    fx.base.db.exec('DROP TRIGGER package_artifact_resigned');
    fx.base.db.prepare('UPDATE package_version SET artifact = ?').run(original);
    expect(await resignedHeader(PACKAGE_ID)).toBeUndefined();
  });

  it('un blob illisible n est pas un paquet re-signé', async () => {
    await approve();
    await runResignJob();
    const blobs = { ...fx.base.blobs, source: () => new BufferSource(createHash('sha256').digest()) };
    const sources = rpmPublisherSources({ db: fx.base.db, blobs: Object.assign(Object.create(fx.base.blobs), blobs) });
    expect(await sources.resignedHeader(PACKAGE_ID)).toBeUndefined();
  });
});

describe('deux dépôts dans la même base', () => {
  it('refuse un paquet enregistré comme signé par la clé de l autre dépôt', async () => {
    const { db } = fx.base;
    const otherKey = insertFormatRepository(db, 'rpm').signingKey?.fingerprint;
    expect(otherKey).toBeDefined();
    await approve();
    await runResignJob();
    db.exec('DROP TRIGGER package_resignature_result_u');
    db.prepare('UPDATE package_resignature SET key_fingerprint = ?').run(otherKey);
    expect(await rpmPublisherSources(fx.base).resignedHeader(PACKAGE_ID)).toBeUndefined();
  });

  it('un paquet sain ne retient pas le même fichier, retiré de l autre dépôt', async () => {
    const { db } = fx.base;
    await approve();
    await runResignJob();
    const channelId = listChannels(db, insertFormatRepository(db, 'rpm').id)[0]?.id ?? '';
    const path = 'rpm/autre/stable/x86_64/Packages/acme-outil.rpm';
    tx(db, (t) => {
      insertGeneration(t, {
        channelId,
        number: 1,
        createdAt: 1,
        keyFingerprint: 'a'.repeat(40),
        packageCount: 1,
        manifestSha256: 'b'.repeat(64),
        filesSha256: 'c'.repeat(64),
        entries: [{ path, artifact: current() }],
      });
      markTargetPushing(t, 'local', channelId, 1, 1);
      markTargetActive(t, 'local', channelId, 1, 1);
    });
    expect(referencedPackagePaths(db, 'local').has(path)).toBe(true);
    tx(db, (t) => setGenerationState(t, channelId, 1, 'purged'));
    expect(referencedPackagePaths(db, 'local').has(path)).toBe(false);
  });
});
