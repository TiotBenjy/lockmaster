import type { IngestInput, IngestResult } from '#pipeline/ingest.types.js';

// Services appelés par les routes de l'API (/api/v1). Les routes n'accèdent jamais à la base
// (CONVENTIONS.md) : elles reçoivent ces fonctions, assemblées par `serve`.

export interface ApiServices {
  uploadPackage(input: IngestInput): Promise<IngestResult>;
  /** http.max_upload_bytes : un Content-Length supérieur est refusé avant toute lecture. */
  maxUploadBytes: number;
  /** limits.uploads_concurrent_per_principal. */
  uploadsPerPrincipal: number;
}
