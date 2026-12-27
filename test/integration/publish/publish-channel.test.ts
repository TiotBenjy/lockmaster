import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { verifyClearsigned } from '#crypto/openpgp.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { addChannelEntry, insertPackage, removeChannelEntry } from '#db/repos/packages.js';
import type { PackageState } from '#db/repos/packages.types.js';
import { findRepository, listChannels } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseDeb } from '#formats/deb/format.js';
import { keyringPaths } from '#publish/push.js';
import { publishChannel } from '#publish/service.js';
import type { PublishDeps } from '#publish/types.js';
import { createRepository } from '#repos/create.js';
import { MemoryBlobs } from '#test/fakes/blobs.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { FakeRandom } from '#test/fakes/random.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { testDeps } from '#test/helpers/deps.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Publication d'un canal APT (ADR-0003) : génération construite une fois, signée par le signataire,
// vérifiée avec la clé publique du dépôt, puis envoyée sur chaque cible (paquets, génération, clés,
// zone privée, bascule du lien, état), avec ramassage au-delà des K générations conservées. Une cible
// en échec n'empêche pas les autres ; seuls les paquets `approved` sont publiés.

const REPO = 'interne';
const decoder = new TextDecoder();
let signer: TestSigner;
let db: Db;
let stagingDir: string;
let blobs: MemoryBlobs;
const base = testDeps();

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());

beforeEach(async () => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, Date.now());
  stagingDir = mkdtempSync(join(tmpdir(), 'lockmaster-staging-'));
  blobs = new MemoryBlobs();
  await createRepository(
    {
      signer: signer.client,
      recorder: new SqliteAuditLog(db),
      transaction: (fn) => tx(db, fn),
      clock: { now: () => new Date() },
      newId: createIdGenerator({ now: () => new Date() }, new FakeRandom('repo')),
      actor: 'cli:test',
      logger: base.logger,
    },
    {
      name: `${REPO}${counter}`,
      format: 'deb',
      distro: 'debian-12',
      codename: null,
      components: ['main'],
      archs: ['amd64'],
      channels: ['stable'],
      originLabel: `lockmaster-${REPO}${counter}`,
      allowedNames: ['acme-*'],
      public: true,
    },
  );
});
afterEach(() => {
  db.close();
  rmSync(stagingDir, { recursive: true, force: true });
  counter++;
});

let counter = 0;
const repoName = () => `${REPO}${counter}`;

function context() {
  const repo = findRepository(db, repoName());
  if (repo === undefined) throw new Error('dépôt absent');
  const channel = listChannels(db, repo.id)[0];
  if (channel === undefined) throw new Error('canal absent');
  return { repo, channel };
}

function deps(targets: MemoryTarget[], patch: Partial<PublishDeps> = {}): PublishDeps {
  return {
    db,
    transaction: (fn) => tx(db, fn),
    recorder: new SqliteAuditLog(db),
    signer: signer.client,
    blobs,
    targets,
    clock: { now: () => new Date() },
    logger: base.logger,
    stagingDir,
    generationsKept: 5,
    validUntilDays: 7,
    actor: 'system',
    ...patch,
  };
}

let packageCounter = 0;
/** Ajoute au canal un vrai .deb, dans l'état donné ; rend son identifiant. */
async function addPackage(name: string, version: string, state: PackageState = 'approved'): Promise<string> {
  const bytes = buildDeb({
    control: { ...DEFAULT_CONTROL, Package: name, Source: name, Version: version, Architecture: 'amd64' },
  });
  const parsed = await parseDeb(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
  await blobs.write(
    (async function* () {
      yield bytes;
    })(),
    { maxBytes: 1 << 20 },
  );
  packageCounter++;
  const id = `pkg-${packageCounter}`;
  const { repo, channel } = context();
  tx(db, (t) => {
    insertPackage(t, { id, repoId: repo.id, parsed, state, uploadedBy: null, now: Date.now() });
    addChannelEntry(t, channel.id, id, null, Date.now());
  });
  return id;
}

function publicText(target: MemoryTarget, path: string): string {
  const node = target.public.get(path);
  if (node?.kind !== 'file') throw new Error(`fichier absent sur la cible : ${path}`);
  return decoder.decode(node.data);
}

const auditActions = () =>
  (
    db.prepare("SELECT action FROM audit_event WHERE action LIKE 'publish.%' ORDER BY seq").all() as {
      action: string;
    }[]
  ).map((row) => row.action);

describe('publishChannel', () => {
  it('publie paquets, génération signée, lien, clés, marqueur public et état sur la cible', async () => {
    await addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    const result = await publishChannel(deps([target]), repoName(), 'stable');

    expect(result.targets).toEqual([{ target: 'local', status: 'active', number: 1 }]);
    const prefix = `apt/${repoName()}`;
    expect(target.public.get(`${prefix}/pool/main/a/acme-outil/acme-outil_1.0-1_amd64.deb`)?.kind).toBe('file');
    expect(await target.readLink(`${prefix}/dists/stable`)).toBe('../_gen/stable/000001');
    const inRelease = publicText(target, `${prefix}/_gen/stable/000001/InRelease`);
    const { repo } = context();
    const signed = await verifyClearsigned(repo.signingKey?.publicKey ?? '', inRelease, new Date());
    expect(signed).toBe(publicText(target, `${prefix}/_gen/stable/000001/Release`));
    expect(publicText(target, `${prefix}/_gen/stable/000001/main/binary-amd64/Packages`)).toContain(
      'Package: acme-outil',
    );
    expect(publicText(target, keyringPaths(repoName()).armored)).toBe(repo.signingKey?.publicKey);
    expect(target.private.has(`public-repos/${repoName()}`)).toBe(true);
    expect(JSON.parse(decoder.decode(target.state ?? new Uint8Array()))).toEqual({
      format: 1,
      target: 'local',
      generations: { [`${repoName()}/stable`]: 1 },
    });
    expect(auditActions()).toEqual(['publish.generation.build', 'publish.target.switch']);
    expect(context().channel.currentGeneration).toBe(1);
  });

  it('ne publie que les paquets approved', async () => {
    await addPackage('acme-outil', '1.0-1');
    await addPackage('acme-attente', '1.0-1', 'pending_review');
    const target = new MemoryTarget('local');
    await publishChannel(deps([target]), repoName(), 'stable');
    const packages = publicText(target, `apt/${repoName()}/_gen/stable/000001/main/binary-amd64/Packages`);
    expect(packages).toContain('acme-outil');
    expect(packages).not.toContain('acme-attente');
    expect([...target.public.keys()].some((path) => path.includes('acme-attente'))).toBe(false);
  });

  it('bascule vers la génération suivante et garde les index précédents en by-hash', async () => {
    await addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    await publishChannel(deps([target]), repoName(), 'stable');
    const firstIndex = publicText(target, `apt/${repoName()}/_gen/stable/000001/main/binary-amd64/Packages`);
    await addPackage('acme-outil', '1.1-1');
    await publishChannel(deps([target]), repoName(), 'stable');

    expect(await target.readLink(`apt/${repoName()}/dists/stable`)).toBe('../_gen/stable/000002');
    const digest = createHash('sha512').update(firstIndex).digest('hex');
    const byHashPath = `apt/${repoName()}/_gen/stable/000002/main/binary-amd64/by-hash/SHA512/${digest}`;
    expect(publicText(target, byHashPath)).toBe(firstIndex);
  });

  it("isole une cible en échec : l'autre bascule, l'échec est enregistré, la suivante rattrape", async () => {
    await addPackage('acme-outil', '1.0-1');
    const broken = new MemoryTarget('distante');
    const healthy = new MemoryTarget('local');
    broken.failNext = 'putGeneration';
    const result = await publishChannel(deps([broken, healthy]), repoName(), 'stable');

    expect(result.targets).toEqual([
      { target: 'distante', status: 'failed', number: 1, code: 'TARGET_UNAVAILABLE' },
      { target: 'local', status: 'active', number: 1 },
    ]);
    const failed = db.prepare("SELECT state, error FROM target_generation WHERE target = 'distante'").get();
    expect(failed).toEqual({ state: 'failed', error: 'TARGET_UNAVAILABLE' });
    expect(context().channel.currentGeneration).toBe(1);

    const retry = await publishChannel(deps([broken, healthy]), repoName(), 'stable');
    expect(retry.targets.map((outcome) => outcome.status)).toEqual(['active', 'active']);
    expect(await broken.readLink(`apt/${repoName()}/dists/stable`)).toBe('../_gen/stable/000002');
  });

  it('ramasse au-delà des K générations : dossiers, fichiers de paquets, base et staging', async () => {
    const oldId = await addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    const kept = deps([target], { generationsKept: 2 });
    await publishChannel(kept, repoName(), 'stable');
    tx(db, (t) => removeChannelEntry(t, context().channel.id, oldId));
    await addPackage('acme-outil', '2.0-1');
    await publishChannel(kept, repoName(), 'stable');
    await publishChannel(kept, repoName(), 'stable');

    const prefix = `apt/${repoName()}`;
    expect(target.public.has(`${prefix}/_gen/stable/000001/InRelease`)).toBe(false);
    expect(target.public.has(`${prefix}/_gen/stable/000002/InRelease`)).toBe(true);
    expect(target.public.has(`${prefix}/pool/main/a/acme-outil/acme-outil_1.0-1_amd64.deb`)).toBe(false);
    expect(target.public.has(`${prefix}/pool/main/a/acme-outil/acme-outil_2.0-1_amd64.deb`)).toBe(true);
    const states = db.prepare('SELECT number, state FROM generation ORDER BY number').all();
    expect(states).toEqual([
      { number: 1, state: 'purged' },
      { number: 2, state: 'retained' },
      { number: 3, state: 'active' },
    ]);
    expect(existsSync(join(stagingDir, `${prefix}/_gen/stable/000001`))).toBe(false);
    expect(existsSync(join(stagingDir, `${prefix}/_gen/stable/000003`))).toBe(true);
  });

  it('refuse une signature qui ne couvre pas le Release construit, sans rien envoyer ni enregistrer', async () => {
    await addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    let previous: { inRelease: string; releaseGpg: string } | undefined;
    const replaying: PublishDeps['signer'] = {
      signAptRelease: async (keyId, content, signContext) => {
        const signature = await signer.client.signAptRelease(keyId, content, signContext);
        const replayed = previous ?? signature;
        previous = signature;
        return replayed;
      },
    };
    await publishChannel(deps([target], { signer: replaying }), repoName(), 'stable');
    await addPackage('acme-outil', '1.1-1');
    await expect(publishChannel(deps([target], { signer: replaying }), repoName(), 'stable')).rejects.toMatchObject({
      code: 'PUBLISH_SIGNATURE_INVALID',
    });
    expect(await target.readLink(`apt/${repoName()}/dists/stable`)).toBe('../_gen/stable/000001');
    expect(db.prepare('SELECT count(*) AS n FROM generation').get()).toEqual({ n: 1 });
  });

  it('refuse de publier sans cible ou pour un canal inconnu', async () => {
    await expect(publishChannel(deps([]), repoName(), 'stable')).rejects.toMatchObject({ code: 'PUBLISH_NO_TARGET' });
    await expect(publishChannel(deps([new MemoryTarget()]), repoName(), 'absent')).rejects.toMatchObject({
      code: 'CHANNEL_NOT_FOUND',
    });
    await expect(publishChannel(deps([new MemoryTarget()]), 'inconnu', 'stable')).rejects.toMatchObject({
      code: 'REPO_NOT_FOUND',
    });
  });
});
