import { LockmasterError } from '#domain/errors.js';
import { parseDbStatus, parseScanOutput } from './grype-output.js';
import { createGrypeRunner } from './grype-process.js';
import { sbomDistro } from './sbom.js';
import type { SbomDistro } from './sbom.types.js';
import type { GrypeOptions, VulnDatabase, VulnScanner } from './types.js';

// Client Grype (ADR-0005, docs/04 §2.4) : analyse le SBOM d'un paquet contre la base locale, sans jamais la
// mettre à jour (job `feeds.refresh`). Fail closed : une liste vide n'est rendue que si Grype a lu le paquet
// pour la bonne distribution et si la base couvre celle-ci.

/** Écart d'horloge toléré entre l'hôte et la machine qui a construit la base. */
const CLOCK_SKEW_MS = 24 * 3600 * 1000;

export function createGrypeScanner(options: GrypeOptions): VulnScanner {
  const runner = createGrypeRunner(options);
  const newDeadline = () => performance.now() + options.timeoutMs;
  /** Couples distribution et base déjà vérifiés : une base remplacée est vérifiée de nouveau. */
  const covered = new Set<string>();

  /** Grype sort à 0 sans résultat pour une distribution absente de sa base : une recherche, elle, échoue. */
  async function assertCovered(distro: SbomDistro, database: VulnDatabase, deadline: number, signal?: AbortSignal) {
    const key = `${distro.id} ${database.builtAt.toISOString()}`;
    if (covered.has(key)) return;
    await runner.run({ kind: 'distro-coverage', distroId: distro.id }, deadline, signal);
    covered.add(key);
  }

  return {
    async scan(sbom, signal) {
      const distro = sbomDistro(sbom);
      const deadline = newDeadline();
      const report = parseScanOutput(await runner.run({ kind: 'scan', sbom }, deadline, signal), distro);
      assertUsable(report.database, options);
      if (report.findings.length === 0) await assertCovered(distro, report.database, deadline, signal);
      return report;
    },
    async dbStatus(signal) {
      const database = parseDbStatus(await runner.run({ kind: 'db-status' }, newDeadline(), signal));
      assertUsable(database, options);
      return database;
    },
  };
}

/** Âge vérifié ici aussi : le refus d'une base trop vieille ne dépend pas du seul réglage passé à Grype. */
export function assertUsable(
  database: VulnDatabase,
  { clock, maxDbAgeMs }: Pick<GrypeOptions, 'clock' | 'maxDbAgeMs'>,
): void {
  const ageMs = clock.now().getTime() - database.builtAt.getTime();
  if (ageMs > maxDbAgeMs) throw new LockmasterError('GRYPE_DB_STALE', 'base de vulnérabilités trop vieille');
  // Une date future rendrait la base éternellement fraîche.
  if (ageMs < -CLOCK_SKEW_MS) {
    throw new LockmasterError('GRYPE_DB_INVALID', "base de vulnérabilités datée du futur : vérifier l'horloge");
  }
}
