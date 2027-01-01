import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { detachSignBinary, type GeneratedOpenPgpKey, generateOpenPgpKey } from '#crypto/openpgp.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { listJobs } from '#db/repos/jobs.js';
import { readPackageMetadata } from '#db/repos/package-metadata.js';
import type { PackageMetadataRow } from '#db/repos/package-metadata.types.js';
import { findPackageById, insertPackage } from '#db/repos/packages.js';
import { publishablePackages } from '#db/repos/publication.js';
import { findRepository, insertRepository, listChannels, type RepositoryRecord } from '#db/repos/repositories.js';
import { findResignature } from '#db/repos/resignature.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseRpm } from '#formats/rpm/format.js';
import { createLogger } from '#log';
import { admitToEntryChannel } from '#pipeline/admission.js';
import { BlobClaims } from '#pipeline/limits.js';
import { resignJobHandler } from '#pipeline/resign.js';
import type { ResignDeps } from '#pipeline/resign.types.js';
import { RESIGN_JOB_KIND } from '#pipeline/resign-request.js';
import { MemoryBlobs } from '#test/fakes/blobs.js';
import { FakeMalwareScanner } from '#test/fakes/malware-scanner.js';
import { InProcessAnalyzer } from '#test/fakes/package-analyzer.js';
import { FakeRandom } from '#test/fakes/random.js';
import { buildRpm, type RpmSpec } from '#test/fixtures/builders/rpm.js';
import { LogCapture } from '#test/helpers/deps.js';
import { advancePackage } from '#test/helpers/publish.js';

// Mise en place des tests de la re-signature d'un RPM approuvé (SEC-25) : base et blobs en mémoire, dépôts rpm dont
// la clé RSA est réelle (RSAHEADER n'admet que RSA), signataire dans le processus. Le vrai signataire et rpm sont
// couverts par test/e2e/publish/resign-rpm.test.ts.

const MIB = 1024 * 1024;
/** OBSOLETENAME, OBSOLETEFLAGS, OBSOLETEVERSION : le RPM de test remplace par défaut un nom hors des motifs. */
export const OBSOLETES_TAGS = [1090, 1114, 1115] as const;

export const generateRpmKey = (): Promise<GeneratedOpenPgpKey> =>
  generateOpenPgpKey({
    name: 'Lockmaster (test)',
    type: 'rsa4096',
    date: new Date(Date.now() - 60_000),
    validityDays: 30,
  });

/** Signataire d'une seule clé, qui compte ses signatures ; `before` s'exécute avant chacune (panne, course). */
export class LocalRpmSigner {
  signatures = 0;
  isReachable = true;
  before: () => void | Promise<void> = () => {};
  constructor(public key: GeneratedOpenPgpKey) {}

  async ping(): Promise<boolean> {
    return this.isReachable;
  }

  async signRpmHeader(_keyId: string, header: Uint8Array): Promise<Buffer> {
    await this.before();
    this.signatures++;
    return Buffer.from(await detachSignBinary(this.key.privateKey, header, new Date()));
  }
}

/** Dépôts rpm en mode `resign`, un canal `stable` chacun. */
export class ResignFixture {
  readonly db: Db = openDatabase(':memory:', { create: true });
  readonly blobs = new MemoryBlobs();
  readonly logs = new LogCapture();
  readonly malware = new FakeMalwareScanner();
  readonly signer: LocalRpmSigner;
  readonly repo: RepositoryRecord;
  readonly #clock = { now: () => new Date() };
  readonly #newId = createIdGenerator(this.#clock, new FakeRandom('resign'));
  readonly #key: GeneratedOpenPgpKey;

  constructor(key: GeneratedOpenPgpKey) {
    migrateDatabase(this.db, Date.now());
    this.#key = key;
    this.signer = new LocalRpmSigner(key);
    this.repo = this.addRepository('interne');
  }

  addRepository(name: string, key = this.#key): RepositoryRecord {
    const now = Date.now();
    const signingKey = { id: `cle-${name}`, kind: 'openpgp' as const, createdAt: now, expiresAt: null };
    tx(this.db, (t) =>
      insertRepository(t, {
        id: `repo-${name}`,
        name,
        format: 'rpm',
        distro: 'rocky-9',
        codename: null,
        components: ['main'],
        archs: ['x86_64'],
        channels: [{ id: `canal-${name}`, name: 'stable' }],
        originLabel: `lockmaster-${name}`,
        allowedNames: ['acme-*'],
        public: true,
        createdAt: now,
        key: { ...signingKey, fingerprint: key.fingerprint, publicKey: key.publicKey },
      }),
    );
    const repo = findRepository(this.db, name);
    if (repo === undefined) throw new Error('dépôt absent');
    return repo;
  }

  deps(patch: Partial<ResignDeps> = {}): ResignDeps {
    return {
      db: this.db,
      recorder: new SqliteAuditLog(this.db),
      clock: this.#clock,
      newId: this.#newId,
      logger: createLogger({ level: 'info', format: 'json' }, this.logs),
      blobs: this.blobs,
      analyzer: new InProcessAnalyzer(),
      inspector: new InProcessAnalyzer(),
      formatLimits: { ...DEFAULT_LIMITS, maxPackageBytes: MIB },
      malware: this.malware,
      clamavReady: () => true,
      clamavEpoch: () => 0,
      signer: this.signer,
      disk: { freeBytes: async () => 1024 * MIB },
      minFreeDiskBytes: MIB,
      claims: new BlobClaims(),
      notifyJobs: () => {},
      ...patch,
    };
  }

  /** Paquet reçu puis approuvé par la politique, admis comme le fait le pipeline. */
  async approve(spec: RpmSpec = {}, repo = this.repo): Promise<{ id: string; original: string }> {
    return this.approveBytes(buildRpm({ name: 'acme-app', omit: OBSOLETES_TAGS, ...spec }), repo);
  }

  async approveBytes(bytes: Uint8Array, repo = this.repo): Promise<{ id: string; original: string }> {
    const parsed = await parseRpm(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
    await this.store(bytes);
    const id = this.#newId();
    const now = Date.now();
    tx(this.db, (t) => {
      insertPackage(t, { id, repoId: repo.id, parsed, state: 'received', uploadedBy: null, now });
      advancePackage(t, id, 'approved', now);
      admitToEntryChannel(t, this.#newId, { packageId: id, repoId: repo.id, repoName: repo.name, by: null, now });
    });
    return { id, original: parsed.digests.sha256 };
  }

  async store(bytes: Uint8Array): Promise<string> {
    async function* body() {
      yield bytes;
    }
    return (await this.blobs.write(body(), { maxBytes: 16 * MIB })).sha256;
  }

  /** Un passage du job ; rend le code d'erreur s'il échoue (il serait alors rejoué), sinon `null`. */
  async runJob(packageId: string, patch: Partial<ResignDeps> = {}, signal?: AbortSignal): Promise<string | null> {
    const job = { ...this.jobs(RESIGN_JOB_KIND)[0], payload: { packageId } } as Parameters<
      ReturnType<typeof resignJobHandler>
    >[0];
    try {
      await resignJobHandler(this.deps(patch))(job, signal ?? new AbortController().signal);
      return null;
    } catch (error) {
      return (error as { code?: string }).code ?? String(error);
    }
  }

  jobs(kind: string) {
    return listJobs(this.db, kind);
  }

  package(id: string) {
    const found = findPackageById(this.db, id);
    if (found === undefined) throw new Error('paquet absent');
    return found;
  }

  /** Champs de contrôle et données d'index, relus de la ligne du paquet. */
  metadata(id: string) {
    const row = this.db.prepare('SELECT metadata, files FROM package_version WHERE id = ?').get(id);
    const { control, index } = readPackageMetadata(row as PackageMetadataRow);
    if (index === undefined) throw new Error('paquet sans données d index');
    return { control, index };
  }

  resignature(id: string) {
    return findResignature(this.db, id);
  }

  /** Ce que le publieur lirait dans le canal du dépôt. */
  published(repo = this.repo): string[] {
    const channel = listChannels(this.db, repo.id)[0];
    if (channel === undefined) throw new Error('canal absent');
    return publishablePackages(this.db, channel.id).map((row) => row.sha256);
  }

  audits(action: string): Record<string, unknown>[] {
    const rows = this.db.prepare('SELECT details FROM audit_event WHERE action = ? ORDER BY seq').all(action);
    return (rows as { details: string }[]).map((row) => JSON.parse(row.details) as Record<string, unknown>);
  }

  close(): void {
    this.db.close();
  }
}
