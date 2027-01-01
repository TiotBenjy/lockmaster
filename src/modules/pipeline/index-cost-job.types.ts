import type { RepositoryRecord } from '#db/repos/repositories.js';
import type { PipelineDeps } from './run.types.js';

// Types du recalcul des coûts d'index. Le code est dans index-cost-job.ts.

export type IndexCostDeps = Readonly<Pick<PipelineDeps, 'db' | 'blobs' | 'analyzer' | 'formatLimits' | 'logger'>>;

export type IndexedRepository = Pick<RepositoryRecord, 'id' | 'format'>;

export interface IndexCostRequest {
  readonly id: string;
  readonly repoId: string;
  readonly now: number;
  readonly createdBy: string | null;
}
