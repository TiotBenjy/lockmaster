import { createHash } from 'node:crypto';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { listJobs } from '#db/repos/jobs.js';
import { findPackageById } from '#db/repos/packages.js';
import { publishablePackages } from '#db/repos/publication.js';
import { LockmasterError } from '#domain/errors.js';
import { ingestPackage } from '#pipeline/ingest.js';
import type { IngestDeps, IngestInput } from '#pipeline/ingest.types.js';
import { UploadQuota } from '#pipeline/limits.js';
import type { AnalysisTarget, PackageAnalyzer } from '#pipeline/sandbox/types.js';
import { InProcessAnalyzer } from '#test/fakes/package-analyzer.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { ingestDeps, uploader } from '#test/helpers/ingest.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Réception d'un paquet (docs/04 §2.1, §2.2) : blob écrit en flux, format validé, identité lue dans le
// contenu (S10), nom possédé par le dépôt (SEC-02), architecture acceptée, doublon idempotent ou 409,
// entrée d'audit dans la même transaction. Le drapeau de test de M3 approuve sans scan et met en file
// la publication du premier canal ; sans lui, le paquet reste `received` et son pipeline est mis en file.

const NOW = new Date('2026-12-27T10:00:00Z');
let signer: TestSigner;
let fx: PublishFixture;
// Identifiant de jeton factice, assemblé à l'exécution : jamais de littéral `token:<identifiant>`
// qu'un détecteur de secrets prendrait pour un jeton.
const CI_TOKEN_ID = '01KDH0000000000000000000T1';
const UPLOADER = uploader('compte-ci', `token:${CI_TOKEN_ID}`);

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
  createLocalAccount(fx.db, {
    id: UPLOADER.userId,
    username: 'ci',
    passwordHash: 'scrypt$x' as PasswordHash,
    now: NOW.getTime(),
  });
});
afterEach(() => fx.close());

function deps(patch: Partial<IngestDeps> = {}): IngestDeps {
  return ingestDeps(fx, patch);
}

function deb(fields: Record<string, string> = {}): Uint8Array {
  return buildDeb({ control: { ...DEFAULT_CONTROL, Package: 'acme-app', Version: '1.0', ...fields } });
}

async function* chunks(bytes: Uint8Array): AsyncIterable<Uint8Array> {
  yield bytes;
}

function input(bytes: Uint8Array, patch: Partial<IngestInput> = {}): IngestInput {
  return { repoName: fx.repoName, body: chunks(bytes), uploader: UPLOADER, ...patch };
}

function auditActions(): string[] {
  const rows = fx.db.prepare("SELECT action FROM audit_event WHERE action LIKE 'pkg.%' ORDER BY seq").all();
  return rows.map((row) => (row as { action: string }).action);
}

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? 'erreur sans code';
  }
}

describe('réception sans le drapeau de test', () => {
  it('enregistre le paquet en état received, avec son déposant et une entrée d audit', async () => {
    const result = await ingestPackage(deps(), input(deb()));
    expect(result).toMatchObject({ state: 'received', created: true });
    const record = findPackageById(fx.db, result.packageId);
    expect(record).toMatchObject({ name: 'acme-app', version: '1.0', arch: 'amd64', uploadedBy: UPLOADER.userId });
    expect(auditActions()).toEqual(['pkg.upload']);
    expect(listJobs(fx.db, 'publish')).toEqual([]);
    expect(publishablePackages(fx.db, fx.channel('stable').id)).toEqual([]);
  });

  it('met en file un seul job pipeline.run pour le paquet reçu', async () => {
    const bytes = deb();
    const result = await ingestPackage(deps(), input(bytes));
    await ingestPackage(deps(), input(bytes));
    const jobs = listJobs(fx.db, 'pipeline.run');
    expect(jobs).toHaveLength(1);
    expect(jobs[0]).toMatchObject({ payload: { packageId: result.packageId }, state: 'queued' });
  });

  it('rend le paquet existant pour un même contenu, sans nouvelle entrée ni nouvel audit', async () => {
    const bytes = deb();
    const first = await ingestPackage(deps(), input(bytes));
    const second = await ingestPackage(deps(), input(bytes));
    expect(second).toEqual({ packageId: first.packageId, state: 'received', created: false });
    expect(auditActions()).toEqual(['pkg.upload']);
  });

  it('refuse un autre contenu sous la même identité (PKG_DUPLICATE)', async () => {
    await ingestPackage(deps(), input(deb()));
    expect(await codeOf(() => ingestPackage(deps(), input(deb({ Description: 'autre' }))))).toBe('PKG_DUPLICATE');
  });

  it('refuse une version qui ne diffère que par son epoch : même chemin pool/ (PKG_PATH_COLLISION)', async () => {
    await ingestPackage(deps(), input(deb()));
    expect(await codeOf(() => ingestPackage(deps(), input(deb({ Version: '1:1.0' }))))).toBe('PKG_PATH_COLLISION');
  });

  it('refuse un nom que le dépôt ne possède pas (SEC-02)', async () => {
    expect(await codeOf(() => ingestPackage(deps(), input(deb({ Package: 'openssl' }))))).toBe('PKG_NAME_NOT_ALLOWED');
    expect(auditActions()).toEqual([]);
  });

  it('refuse une architecture que le dépôt ne publie pas, accepte all', async () => {
    expect(await codeOf(() => ingestPackage(deps(), input(deb({ Architecture: 'arm64' }))))).toBe(
      'PKG_ARCH_NOT_ALLOWED',
    );
    const result = await ingestPackage(deps(), input(deb({ Architecture: 'all' })));
    expect(result.created).toBe(true);
  });

  it('refuse un contenu qui n est pas un paquet du format du dépôt (PKG_INVALID)', async () => {
    const garbage = new TextEncoder().encode('ceci n est pas un paquet');
    expect(await codeOf(() => ingestPackage(deps(), input(garbage)))).toBe('PKG_INVALID');
  });

  it('vérifie le sha256 annoncé', async () => {
    const bytes = deb();
    const wrong = createHash('sha256').update('autre').digest('hex');
    expect(await codeOf(() => ingestPackage(deps(), input(bytes, { expectedSha256: wrong })))).toBe(
      'BLOB_HASH_MISMATCH',
    );
    const right = createHash('sha256').update(bytes).digest('hex');
    expect((await ingestPackage(deps(), input(bytes, { expectedSha256: right }))).created).toBe(true);
  });

  it('arrête la réception au-delà de la taille maximale', async () => {
    expect(await codeOf(() => ingestPackage(deps({ maxUploadBytes: 100 }), input(deb())))).toBe('BLOB_TOO_LARGE');
  });

  it('refuse un dépôt inconnu', async () => {
    expect(await codeOf(() => ingestPackage(deps(), input(deb(), { repoName: 'absent' })))).toBe('REPO_NOT_FOUND');
  });
});

describe('limites de la réception (SEC-22, R4)', () => {
  const blobCount = async (bytes: Uint8Array) => fx.blobs.has(createHash('sha256').update(bytes).digest('hex'));

  it('ne garde pas le blob d un upload refusé', async () => {
    const garbage = new TextEncoder().encode('pas un paquet');
    await codeOf(() => ingestPackage(deps(), input(garbage)));
    expect(await blobCount(garbage)).toBe(false);
    const notOwned = deb({ Package: 'openssl' });
    await codeOf(() => ingestPackage(deps(), input(notOwned)));
    expect(await blobCount(notOwned)).toBe(false);
  });

  it.each(['ANALYSIS_TIMEOUT', 'ANALYSIS_CRASHED'])(
    'refuse un paquet qui fait terminer son worker (%s) : PKG_ANALYSIS_FAILED, rien enregistré',
    async (code) => {
      const hostile: PackageAnalyzer = {
        parse: () => Promise.reject(new LockmasterError(code, 'worker terminé')),
        inspect: () => Promise.reject(new LockmasterError(code, 'worker terminé')),
      };
      const bytes = deb();
      expect(await codeOf(() => ingestPackage(deps({ analyzer: hostile }), input(bytes)))).toBe('PKG_ANALYSIS_FAILED');
      expect(await blobCount(bytes)).toBe(false);
      expect(fx.db.prepare('SELECT count(*) AS n FROM package_version').get()).toEqual({ n: 0 });
      expect(auditActions()).toEqual([]);
    },
  );

  it('demande de réessayer quand le pool d analyse est saturé (UPLOAD_RETRY), sans accuser le paquet', async () => {
    const busy: PackageAnalyzer = {
      parse: () => Promise.reject(new LockmasterError('ANALYSIS_BUSY', 'file pleine')),
      inspect: () => Promise.reject(new LockmasterError('ANALYSIS_BUSY', 'file pleine')),
    };
    const bytes = deb();
    expect(await codeOf(() => ingestPackage(deps({ analyzer: busy }), input(bytes)))).toBe('UPLOAD_RETRY');
    expect(await blobCount(bytes)).toBe(false);
  });

  it('passe au pool le fichier du blob, le format du dépôt et les limites configurées', async () => {
    const seen: AnalysisTarget[] = [];
    const recording = new InProcessAnalyzer();
    const spy: PackageAnalyzer = {
      parse: (target) => {
        seen.push(target);
        return recording.parse(target);
      },
      inspect: (target, consume) => recording.inspect(target, consume),
    };
    const bytes = deb();
    await ingestPackage(deps({ analyzer: spy }), input(bytes));
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    expect(seen).toEqual([
      { format: 'deb', path: fx.blobs.filePath(sha256), size: bytes.length, limits: deps().formatLimits },
    ]);
  });

  it('garde le blob d un contenu déjà enregistré, même refusé ensuite sous une autre identité', async () => {
    const bytes = deb();
    await ingestPackage(deps(), input(bytes));
    await ingestPackage(deps(), input(bytes));
    expect(await blobCount(bytes)).toBe(true);
  });

  it('refuse un upload quand l espace disque libre est sous le minimum (STORAGE_FULL)', async () => {
    const full = deps({ disk: { freeBytes: async () => 10 }, minFreeDiskBytes: 1024 });
    expect(await codeOf(() => ingestPackage(full, input(deb())))).toBe('STORAGE_FULL');
  });

  it('compte les octets reçus par compte et par jour, uploads refusés compris', async () => {
    const bytes = deb();
    const quota = new UploadQuota(bytes.length * 2 + 10, { now: () => NOW });
    const limited = deps({ quota });
    await codeOf(() => ingestPackage(limited, input(new Uint8Array(bytes.length)))); // refusé, mais compté
    await ingestPackage(limited, input(bytes));
    expect(await codeOf(() => ingestPackage(limited, input(deb({ Version: '2.0' }))))).toBe('PKG_QUOTA_EXCEEDED');
  });

  it('n enregistre rien si les droits ont été retirés pendant l envoi', async () => {
    const revoked = { ...UPLOADER, stillAllowed: () => false };
    const bytes = deb();
    expect(await codeOf(() => ingestPackage(deps(), input(bytes, { uploader: revoked })))).toBe('UPLOAD_NOT_ALLOWED');
    expect(auditActions()).toEqual([]);
    expect(await blobCount(bytes)).toBe(false);
  });

  it('enregistre l adresse du déposant dans l audit', async () => {
    await ingestPackage(deps(), input(deb()));
    const row = fx.db.prepare("SELECT ip FROM audit_event WHERE action = 'pkg.upload'").get();
    expect(row).toEqual({ ip: '192.0.2.10' });
  });

  it('compte une version supprimée dans la détection de collision du chemin pool/', async () => {
    const first = await ingestPackage(deps(), input(deb()));
    fx.db.prepare("UPDATE package_version SET state = 'deleted' WHERE id = ?").run(first.packageId);
    expect(await codeOf(() => ingestPackage(deps(), input(deb({ Version: '1:1.0' }))))).toBe('PKG_PATH_COLLISION');
  });
});

describe('drapeau de test de M3', () => {
  it('approuve le paquet, l ajoute au premier canal et met en file une seule publication', async () => {
    const testDeps = deps({ approveWithoutScanForTests: true });
    const result = await ingestPackage(testDeps, input(deb()));
    await ingestPackage(testDeps, input(deb({ Version: '1.1' })));
    expect(result.state).toBe('approved');
    const stable = fx.channel('stable');
    expect(publishablePackages(fx.db, stable.id).map((pkg) => pkg.version)).toEqual(['1.0', '1.1']);
    const jobs = listJobs(fx.db, 'publish');
    expect(jobs).toHaveLength(1);
    expect(jobs[0]?.payload).toEqual({ repo: fx.repoName, channel: 'stable' });
  });
});
