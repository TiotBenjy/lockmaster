import type { IngestInput, IngestResult } from '#pipeline/ingest.types.js';
import type { TargetOverview } from '#publish/targets-overview.types.js';

// Services appelés par les routes de l'API (/api/v1). Les routes n'accèdent jamais à la base
// (CONVENTIONS.md) : elles reçoivent ces fonctions, assemblées par `serve`.

export interface ApiServices {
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
}
