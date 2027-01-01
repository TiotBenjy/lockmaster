import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { insertDecision } from '#db/repos/decisions.js';
import { addChannelEntry, insertPackage, updatePackageState } from '#db/repos/packages.js';
import type { PackageState } from '#db/repos/packages.types.js';
import { findRepository, listChannels } from '#db/repos/repositories.js';
import { type Tx, tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { DEFAULT_RULE_ID } from '#domain/policy-values.js';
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
  /** Champ Depends, à la place de celui du constructeur, qu'aucun vrai client ne peut satisfaire. */
  depends?: string;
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
    if (options.depends !== undefined) control['Depends'] = options.depends;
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
    // Seule l'insertion en received est permise (0007_package_insert_received) : le paquet est inséré reçu,
    // puis amené à l'état voulu par les transitions que la base accepte.
    tx(db, (t) => {
      const at = Date.now();
      insertPackage(t, {
        id,
        repoId: options.ownerRepoId ?? repo.id,
        parsed,
        state: 'received',
        uploadedBy: null,
        now: at,
      });
      advancePackage(t, id, options.state ?? 'approved', at);
      addChannelEntry(t, channelId, id, null, at);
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

/** Étapes depuis received, dans l'ordre où la base les accepte (0003_package_state, 0007). */
const PATHS_FROM_RECEIVED: Readonly<Partial<Record<PackageState, readonly PackageState[]>>> = {
  received: [],
  validating: ['validating'],
  scanning: ['scanning'],
  pending_review: ['scanning', 'pending_review'],
  approved: ['scanning', 'approved'],
};

/**
 * Amène un paquet inséré en received (seule insertion permise) jusqu'à `state`, par les mises à jour que les
 * triggers acceptent : approved passe par scanning et une décision de politique allow, comme le pipeline
 * (docs/04 §1). Indépendant du format (deb, rpm, apk). Les analyses (scan_run) ne sont pas écrites : réservé
 * aux tests de publication et de lecture, pas à ceux du pipeline.
 */
export function advancePackage(t: Tx, packageId: string, state: PackageState, now: number): void {
  const path = PATHS_FROM_RECEIVED[state];
  if (path === undefined) throw new Error(`état ${state} non atteignable par advancePackage`);
  let from: PackageState = 'received';
  for (const to of path) {
    if (to === 'approved') {
      const reason = `politique : ${DEFAULT_RULE_ID}`;
      const decision = { id: `${packageId}-allow`, packageId, verdict: 'allow' as const, source: 'policy' as const };
      insertDecision(t, { ...decision, ruleId: DEFAULT_RULE_ID, actor: null, reason, now });
    }
    const change = { id: packageId, from, to, rejection: null, validationStartedAt: null, now };
    if (!updatePackageState(t, change)) throw new Error(`paquet ${packageId} absent ou pas en ${from}`);
    from = to;
  }
}
