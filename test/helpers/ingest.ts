import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { createIdGenerator } from '#domain/id.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import type { IngestDeps, Uploader } from '#pipeline/ingest.types.js';
import { BlobClaims, UploadQuota } from '#pipeline/limits.js';
import { InProcessAnalyzer } from '#test/fakes/package-analyzer.js';
import { FakeRandom } from '#test/fakes/random.js';
import type { PublishFixture } from '#test/helpers/publish.js';

// Dépendances de la réception des paquets pour les tests : blobs en mémoire de la fixture de publication,
// disque toujours assez grand, quota large, analyse dans le processus de test.

const MIB = 1024 * 1024;

export function ingestDeps(fx: PublishFixture, patch: Partial<IngestDeps> = {}): IngestDeps {
  const clock = { now: () => new Date() };
  return {
    db: fx.db,
    blobs: fx.blobs,
    recorder: new SqliteAuditLog(fx.db),
    clock,
    newId: createIdGenerator(clock, new FakeRandom('ingest')),
    maxUploadBytes: MIB,
    formatLimits: { ...DEFAULT_LIMITS, maxPackageBytes: MIB },
    analyzer: new InProcessAnalyzer(),
    quota: new UploadQuota(1024 * MIB, clock),
    disk: { freeBytes: async () => 1024 * MIB },
    minFreeDiskBytes: MIB,
    claims: new BlobClaims(),
    approveWithoutScanForTests: false,
    ...patch,
  };
}

/** Déposant toujours autorisé (les tests du contrôle d'accès passent par l'API). */
export function uploader(userId: string, actor: string): Uploader {
  return { userId, actor, ip: '192.0.2.10', stillAllowed: () => true };
}
