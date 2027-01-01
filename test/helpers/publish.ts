import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { addChannelEntry, insertPackage } from '#db/repos/packages.js';
import type { PackageState } from '#db/repos/packages.types.js';
import { findRepository, listChannels } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseDeb } from '#formats/deb/format.js';
import { KeyedLocks } from '#publish/locks.js';
import type { PublishTarget } from '#publish/targets/types.js';
import type { PublishDeps } from '#publish/types.js';
import { createRepository } from '#repos/create.js';
import { MemoryBlobs } from '#test/fakes/blobs.js';
import { FakeRandom } from '#test/fakes/random.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { testDeps } from '#test/helpers/deps.js';
import type { TestSigner } from '#test/helpers/test-signer.js';

// Mise en place des tests de publication : base en mémoire, dépôt deb créé par le signataire de test
// (canaux stable et testing, architecture amd64), blobs en mémoire et dossier de staging temporaire.

export interface PackageOptions {
  state?: PackageState;
  channel?: string;
  architecture?: string;
  /** Dépôt propriétaire du paquet, s'il diffère de celui du canal (cas d'une base incohérente). */
  ownerRepoId?: string;
  /** Contenu différent à version égale (champ Description modifié). */
  variant?: string;
}

export interface PublishFixture {
  db: Db;
  blobs: MemoryBlobs;
  stagingDir: string;
  repoName: string;
  deps(targets: PublishTarget[], patch?: Partial<PublishDeps>): PublishDeps;
  channel(name?: string): { id: string; name: string; currentGeneration: number | null };
  addPackage(name: string, version: string, options?: PackageOptions): Promise<string>;
  createDebRepository(name: string): Promise<void>;
  close(): void;
}

let fixtureCounter = 0;
const logger = testDeps().logger;

function now(): Date {
  return new Date();
}

export async function createPublishFixture(signer: TestSigner): Promise<PublishFixture> {
  fixtureCounter++;
  const repoName = `interne${fixtureCounter}`;
  const db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, Date.now());
  const stagingDir = mkdtempSync(join(tmpdir(), 'lockmaster-staging-'));
  const blobs = new MemoryBlobs();

  /** Crée un dépôt deb public dans la même base (canaux stable et testing, architecture amd64). */
  async function createDebRepository(name: string): Promise<void> {
    await createRepository(
      {
        signer: signer.client,
        recorder: new SqliteAuditLog(db),
        transaction: (fn) => tx(db, fn),
        clock: { now },
        newId: createIdGenerator({ now }, new FakeRandom(`repo-${name}`)),
        actor: 'cli:test',
        logger,
      },
      {
        name,
        format: 'deb',
        distro: 'debian-12',
        codename: null,
        components: ['main'],
        archs: ['amd64'],
        channels: ['stable', 'testing'],
        originLabel: `lockmaster-${name}`,
        allowedNames: ['acme-*'],
        public: true,
      },
    );
  }

  await createDebRepository(repoName);

  function channel(name = 'stable') {
    const repo = findRepository(db, repoName);
    if (repo === undefined) throw new Error('dépôt absent');
    const found = listChannels(db, repo.id).find((candidate) => candidate.name === name);
    if (found === undefined) throw new Error(`canal absent : ${name}`);
    return found;
  }

  const locks = new KeyedLocks();
  let packageCounter = 0;
  async function addPackage(name: string, version: string, options: PackageOptions = {}): Promise<string> {
    const control: Record<string, string> = {
      ...DEFAULT_CONTROL,
      Package: name,
      Source: name,
      Version: version,
      Architecture: options.architecture ?? 'amd64',
    };
    if (options.variant !== undefined) control['Description'] = `variante ${options.variant}`;
    const bytes = buildDeb({ control });
    const parsed = await parseDeb(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
    await blobs.write(
      (async function* () {
        yield bytes;
      })(),
      { maxBytes: 1 << 20 },
    );
    packageCounter++;
    const id = `pkg-${packageCounter}`;
    const repo = findRepository(db, repoName);
    if (repo === undefined) throw new Error('dépôt absent');
    const channelId = channel(options.channel).id;
    const state = options.state ?? 'approved';
    // L'insertion dans un état intermédiaire du pipeline est refusée (0003_package_state) : le paquet est
    // inséré reçu, puis amené à l'état voulu.
    const isPipelineState = state === 'validating' || state === 'scanning' || state === 'pending_review';
    tx(db, (t) => {
      insertPackage(t, {
        id,
        repoId: options.ownerRepoId ?? repo.id,
        parsed,
        state: isPipelineState ? 'received' : state,
        uploadedBy: null,
        now: Date.now(),
      });
      if (isPipelineState) {
        const update = t.prepare('UPDATE package_version SET state = ? WHERE id = ?');
        if (state === 'pending_review') update.run('scanning', id);
        update.run(state, id);
      }
      addChannelEntry(t, channelId, id, null, Date.now());
    });
    return id;
  }

  function deps(targets: PublishTarget[], patch: Partial<PublishDeps> = {}): PublishDeps {
    return {
      db,
      transaction: (fn) => tx(db, fn),
      recorder: new SqliteAuditLog(db),
      signer: signer.client,
      blobs,
      targets,
      clock: { now },
      logger,
      stagingDir,
      generationsKept: 5,
      validUntilDays: 7,
      actor: 'system',
      locks,
      ...patch,
    };
  }

  function close(): void {
    db.close();
    rmSync(stagingDir, { recursive: true, force: true });
  }

  return { db, blobs, stagingDir, repoName, deps, channel, addPackage, createDebRepository, close };
}
