import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { createIdGenerator } from '#domain/id.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import type { PipelineDeps } from '#pipeline/run.types.js';
import { FakeMalwareScanner } from '#test/fakes/malware-scanner.js';
import { InProcessAnalyzer } from '#test/fakes/package-analyzer.js';
import { FakeRandom } from '#test/fakes/random.js';
import { FakeVulnScanner } from '#test/fakes/vuln-scanner.js';
import { testDeps } from '#test/helpers/deps.js';
import type { PublishFixture } from '#test/helpers/publish.js';

// Dépendances du pipeline de sécurité pour les tests : faux antivirus et faux analyseur CVE, analyse dans le
// processus de test, blobs en mémoire de la fixture de publication.

const MIB = 1024 * 1024;

export interface PipelineTestDeps extends PipelineDeps {
  malware: FakeMalwareScanner;
  vulns: FakeVulnScanner;
  /** Nombre de réveils de l'exécuteur de jobs demandés. */
  readonly notified: () => number;
}

export function pipelineDeps(fx: PublishFixture, patch: Partial<PipelineDeps> = {}): PipelineTestDeps {
  const clock = { now: () => new Date() };
  let notifications = 0;
  return {
    db: fx.db,
    recorder: new SqliteAuditLog(fx.db),
    clock,
    newId: createIdGenerator(clock, new FakeRandom('pipeline')),
    logger: testDeps().logger,
    blobs: fx.blobs,
    analyzer: new InProcessAnalyzer(),
    formatLimits: { ...DEFAULT_LIMITS, maxPackageBytes: MIB },
    malware: new FakeMalwareScanner(),
    vulns: new FakeVulnScanner(),
    clamavReady: () => true,
    clamavEpoch: () => 0,
    notifyJobs: () => {
      notifications++;
    },
    notified: () => notifications,
    ...patch,
  } as PipelineTestDeps;
}
