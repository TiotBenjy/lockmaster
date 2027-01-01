import type { ContentInventory } from '#domain/content-inventory.js';
import type { ParsedPackage } from '#domain/package.js';
import type { RpmInspectionReport } from '#formats/rpm/resign.types.js';
import type { AnalysisTarget } from './types.js';

// Messages entre le fil principal et un worker d'analyse. Le code est dans protocol.ts.

/** Fil principal -> worker : une tâche à la fois, puis un crédit par morceau de flux lu. */
export type TaskMessage =
  | { readonly type: 'parse'; readonly target: AnalysisTarget }
  | { readonly type: 'inspect'; readonly target: AnalysisTarget }
  | { readonly type: 'inspect-rpm'; readonly target: AnalysisTarget }
  | { readonly type: 'credit' };

/** Codes d'échec qu'un worker peut rendre ; tout autre code est une réponse inattendue. */
export type WorkerFailureCode =
  | 'FORMAT_TRUNCATED'
  | 'FORMAT_INVALID'
  | 'FORMAT_LIMIT_EXCEEDED'
  | 'FORMAT_UNSUPPORTED_COMPRESSION'
  | 'FORMAT_CORRUPT_STREAM'
  | 'FORMAT_ABORTED'
  | 'BLOB_NOT_FOUND'
  | 'ANALYSIS_FAILED';

/** Worker -> fil principal. */
export type WorkerMessage =
  | { readonly type: 'parsed'; readonly parsed: ParsedPackage }
  | { readonly type: 'stream'; readonly name: string }
  | { readonly type: 'chunk'; readonly data: Uint8Array }
  | { readonly type: 'stream-end' }
  | { readonly type: 'inspected'; readonly streams: readonly string[]; readonly inventory: ContentInventory }
  | { readonly type: 'rpm-inspected'; readonly report: RpmInspectionReport }
  | { readonly type: 'failed'; readonly code: WorkerFailureCode; readonly message: string };
