import { setImmediate as nextTurn } from 'node:timers/promises';
import { z } from 'zod';
import { packagesWithoutCosts, recordIndexCosts } from '#db/repos/index-costs.js';
import { enqueueJob, isJobDelayed } from '#db/repos/jobs.js';
import { findArtifact, findPackageById, findPackageDescription } from '#db/repos/packages.js';
import { findRepositoryById } from '#db/repos/repositories.js';
import { type Tx, tx } from '#db/tx.js';
import type { ContentInventory } from '#domain/content-inventory.js';
import { LockmasterError } from '#domain/errors.js';
import type { IndexCosts } from '#domain/index-budget.types.js';
import { FormatError } from '#formats/common/errors.js';
import type { JobHandler } from '#jobs/types.js';
import { FORMAT_RULES } from './format-rules/registry.js';
import type { IndexedPackage } from './format-rules/types.js';
import { assertKnownCosts } from './index-budget.js';
import type {
  IndexCostDeps,
  IndexCostRequest,
  IndexCostRequestDeps,
  IndexedRepository,
} from './index-cost-job.types.js';
import type { InnerStreamConsumer } from './sandbox/types.js';

// Coûts d'index des paquets (docs/04 §3.1) : calcul à l'analyse, et recalcul de ceux qui manquent, pour les paquets
// reçus avant que la base ne les garde. Le pipeline et la re-signature recalculent ceux de leur dépôt avant de juger un
// paquet ; une approbation humaine, qui ne peut pas attendre la relecture des archives, met ce job en file.

export const INDEX_COST_JOB_KIND = 'repository.index-cost';
const payloadSchema = z.strictObject({ repoId: z.string().min(1).max(64) });
/** Attente avant de relire un paquet qui vient d'échouer. */
const RETRY_DELAY_MS = 60_000;
const dedupeKeyOf = (repoId: string) => `index-cost:${repoId}`;

/** Met en file le recalcul d'un dépôt ; un seul attend par dépôt. */
export function enqueueIndexCosts(t: Tx, { id, repoId, now, createdBy }: IndexCostRequest): boolean {
  return enqueueJob(t, {
    id,
    kind: INDEX_COST_JOB_KIND,
    payload: { repoId },
    dedupeKey: dedupeKeyOf(repoId),
    runAfter: now,
    createdBy,
  });
}

/** Coûts d'un paquet lu, un par budget de son format ; lève INDEX_COST_UNKNOWN s'il en manque un. */
export async function computeIndexCosts(
  { format }: Pick<IndexedRepository, 'format'>,
  pkg: IndexedPackage,
  inventory: ContentInventory | undefined,
  signal?: AbortSignal,
): Promise<IndexCosts> {
  const rules = FORMAT_RULES[format];
  const costs = await rules.indexCosts(pkg, inventory, signal);
  assertKnownCosts(costs, rules.indexBudgets, `${pkg.name} ${pkg.version}`);
  return costs;
}

/** Contenu déjà analysé à sa réception : ses flux sont lus jusqu'au bout pour l'inventaire, et oubliés. */
const discard: InnerStreamConsumer = async (_name, data) => {
  for await (const _chunk of data);
};

async function recompute(
  deps: IndexCostDeps,
  repo: IndexedRepository,
  packageId: string,
  signal?: AbortSignal,
): Promise<void> {
  const { db, blobs, analyzer, formatLimits } = deps;
  const pkg = findPackageById(db, packageId);
  const description = findPackageDescription(db, packageId);
  const artifact = pkg === undefined ? undefined : findArtifact(db, pkg.artifact);
  if (description === undefined || artifact === undefined) {
    throw new LockmasterError('BLOB_NOT_FOUND', 'contenu du paquet non enregistré');
  }
  let inventory: ContentInventory | undefined;
  if (FORMAT_RULES[repo.format].indexCostsNeedInventory) {
    const { digests, size } = artifact;
    const target = { format: repo.format, path: blobs.filePath(digests.sha256), size, limits: formatLimits };
    const options = signal === undefined ? {} : { signal };
    inventory = (await analyzer.inspect(target, discard, options)).inventory;
  }
  const costs = await computeIndexCosts(repo, { ...description, ...artifact }, inventory, signal);
  tx(db, (t) => recordIndexCosts(t, packageId, costs));
}

function codeOf(error: unknown): string {
  if (error instanceof LockmasterError || error instanceof FormatError) return error.code;
  return 'INDEX_COST_FAILED';
}

/** Recalcule les coûts manquants d'un dépôt ; un paquet en échec n'arrête pas les autres. Rend le nombre d'échecs. */
export async function completeIndexCosts(
  deps: IndexCostDeps,
  repo: IndexedRepository,
  signal?: AbortSignal,
): Promise<number> {
  const kinds = FORMAT_RULES[repo.format].indexBudgets.map((budget) => budget.kind);
  if (kinds.length === 0) return 0;
  let failures = 0;
  for (const packageId of packagesWithoutCosts(deps.db, repo.id, kinds)) {
    // Un coût rpm se calcule sans rien attendre : tout un catalogue bloquerait le processus plusieurs secondes.
    await nextTurn();
    signal?.throwIfAborted();
    try {
      await recompute(deps, repo, packageId, signal);
    } catch (error) {
      if (signal?.aborted) throw error;
      failures++;
      deps.logger.warn({ event: 'index_cost.failed', packageId, code: codeOf(error) });
    }
  }
  return failures;
}

/**
 * Recalcul fait avant de juger un paquet. Après un échec, le rejeu revient au job : chaque envoi relirait sinon le même
 * paquet illisible. Jusqu'à l'échéance de ce job, rien n'est lu ici, et un total incomplet reste une erreur pour
 * l'appelant. Une fois dû, il peut attendre son tour derrière d'autres analyses : le calcul se fait alors sur place.
 */
export async function prepareIndexCosts(
  deps: IndexCostRequestDeps,
  repo: IndexedRepository,
  signal?: AbortSignal,
): Promise<void> {
  const { db, newId, clock } = deps;
  if (isJobDelayed(db, dedupeKeyOf(repo.id), clock.now().getTime())) return;
  const failures = await completeIndexCosts(deps, repo, signal);
  if (failures === 0) return;
  const now = clock.now().getTime() + RETRY_DELAY_MS;
  tx(db, (t) => enqueueIndexCosts(t, { id: newId(), repoId: repo.id, now, createdBy: null }));
}

export function indexCostJobHandler(deps: IndexCostDeps): JobHandler {
  return async (job, signal) => {
    const payload = payloadSchema.safeParse(job.payload);
    if (!payload.success) {
      // Sans plafond d'essais, une demande illisible serait rejouée à jamais.
      deps.logger.error({ event: 'index_cost.invalid_job', jobId: job.id });
      return;
    }
    const repo = findRepositoryById(deps.db, payload.data.repoId);
    if (repo === undefined) return;
    const failures = await completeIndexCosts(deps, repo, signal);
    if (failures > 0) throw new LockmasterError('INDEX_COST_UNKNOWN', `${failures} paquet(s) sans coût calculable`);
  };
}
