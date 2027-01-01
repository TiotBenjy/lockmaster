import type { ApiPrincipal } from '#auth/api-tokens.types.js';
import type { IngestInput, IngestResult } from '#pipeline/ingest.types.js';
import type {
  RematchEscalationView,
  RematchFailureView,
  RematchReport,
  RematchReportQuery,
} from '#pipeline/rematch-report.types.js';
import type {
  DecisionWaiverRequest,
  ReviewDecisionResult,
  ReviewItem,
  ReviewSort,
  ReviewVerdict,
} from '#pipeline/review.types.js';
import type { WaiverRequest, WaiverView } from '#pipeline/waivers.types.js';
import type { TargetOverview } from '#publish/targets-overview.types.js';
import type { ClientSetupServices } from './client-setup.types.js';

// Services appelés par les routes de l'API (/api/v1). Les routes n'accèdent jamais à la base
// (CONVENTIONS.md) : elles reçoivent ces fonctions, assemblées par `serve`.

export interface ApiServices extends ClientSetupServices {
  uploadPackage(input: IngestInput): Promise<IngestResult>;
  /** Relit jeton, compte et droits `pkg:upload` sur le dépôt (fin d'un upload long). */
  stillAllowed(authorization: string | undefined, repoName: string): boolean;
  /** http.max_upload_bytes : un Content-Length supérieur est refusé avant toute lecture. */
  maxUploadBytes: number;
  /** limits.uploads_concurrent_per_principal. */
  uploadsPerPrincipal: number;
  listTargets(): TargetOverview[];
  /** Met en file la resynchronisation complète d'une cible ; TARGET_NOT_FOUND si elle est inconnue. */
  requestTargetResync(target: string, actor: string, ip: string | null): number;
  /** File de revue filtrée par la portée de l'appelant (review:decide ou system:read). */
  reviewQueue(principal: ApiPrincipal, query: { repo?: string; sort: ReviewSort }): ReviewItem[];
  /** Dépôt d'un paquet, pour la portée de la route de décision ; undefined s'il est inconnu. */
  packageRepository(packageId: string): string | undefined;
  decidePackage(principal: ApiPrincipal, ip: string | null, input: DecisionRequest): ReviewDecisionResult;
  /** Exceptions visibles par l'appelant (waiver:manage ou system:read, selon leur dépôt). */
  listWaivers(principal: ApiPrincipal): WaiverView[];
  /** Crée une exception ; ACCESS_DENIED si l'appelant n'a pas waiver:manage sur son dépôt (global : rôle global). */
  createWaiver(principal: ApiPrincipal, ip: string | null, request: WaiverRequest): WaiverView;
  /** Dépôt d'une exception (null : globale), undefined si elle est inconnue. */
  waiverRepository(id: string): string | null | undefined;
  revokeWaiver(principal: ApiPrincipal, ip: string | null, id: string): void;
  /** Aggravations du re-matching dans les dépôts lisibles par l'appelant (repo:read), `repo` pour filtrer. */
  rematchEscalations(principal: ApiPrincipal, page: RematchPage): RematchReport<RematchEscalationView>;
  rematchFailures(principal: ApiPrincipal, page: RematchPage): RematchReport<RematchFailureView>;
}

export interface DecisionRequest {
  packageId: string;
  verdict: ReviewVerdict;
  reason: string;
  waiver?: DecisionWaiverRequest;
}

/** Page demandée d'un rapport du re-matching : dépôt facultatif, nombre de lignes borné par la route. */
export type RematchPage = Pick<RematchReportQuery, 'repo' | 'limit'>;
