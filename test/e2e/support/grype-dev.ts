import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { createGrypeScanner } from '#scan/grype.js';
import { FakeRandom } from '#test/fakes/random.js';
import { REPO_ROOT } from '#test/helpers/run-script.js';

// Grype réel des tests e2e (docs/10, « Grype réel ») : binaire épinglé et base officielle, préparés à la main
// dans out/grype/ par `sh packaging/grype-dev.sh --db`. Absents, le test échoue en citant cette commande :
// aucun e2e ne remplace Grype par un faux.

export const GRYPE_BINARY = join(REPO_ROOT, 'out/grype/bin/grype');
export const GRYPE_DB_DIR = join(REPO_ROOT, 'out/grype/db');

const DAY_MS = 24 * 3600 * 1000;
const TEN_YEARS_MS = 3650 * DAY_MS;

/** Échoue en citant la commande de préparation si le binaire ou la base manque. */
export function assertGrypePrepared(): void {
  const missing = [GRYPE_BINARY, join(GRYPE_DB_DIR, '6/vulnerability.db')].filter((path) => !existsSync(path));
  if (missing.length > 0) {
    throw new Error(`Grype non préparé (${missing.join(', ')}) : lancer « sh packaging/grype-dev.sh --db »`);
  }
}

/**
 * Pour les e2e qui passent par `serve` : la base doit aussi respecter `scanners.grype.max_db_age`, que la
 * configuration borne à 90 jours. Plus vieille, chaque analyse échouerait (fail closed) : le test le dit d'emblée.
 */
export async function assertGrypeDatabaseYoungerThan(maxAgeDays: number, workDir: string): Promise<void> {
  assertGrypePrepared();
  const scanner = createGrypeScanner({
    binary: GRYPE_BINARY,
    dbDir: GRYPE_DB_DIR,
    workDir,
    timeoutMs: 120_000,
    maxDbAgeMs: TEN_YEARS_MS,
    clock: { now: () => new Date() },
    random: new FakeRandom('grype-dev'),
  });
  const { builtAt } = await scanner.dbStatus();
  const ageDays = (Date.now() - builtAt.getTime()) / DAY_MS;
  if (ageDays > maxAgeDays) {
    throw new Error(
      `base Grype construite le ${builtAt.toISOString()}, plus vieille que ${maxAgeDays} jours (max_db_age de serve) : relancer « sh packaging/grype-dev.sh --db »`,
    );
  }
}
