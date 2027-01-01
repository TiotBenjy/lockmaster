import type { ContentInventory } from '#domain/content-inventory.js';
import type { PackageFormatName, ParsedPackage } from '#domain/package.js';
import type { FormatLimits } from '#formats/common/limits.js';
import type { InspectedRpm } from '#formats/rpm/resign.types.js';

// Analyse des paquets non fiables hors du fil principal (docs/01 §4). Le code est dans pool.ts (workers)
// et handler.ts (ce qui tourne dans un worker).

/** Blob stocké à analyser : son chemin vient du stockage (sha256), jamais du paquet. */
export interface AnalysisTarget {
  readonly format: PackageFormatName;
  readonly path: string;
  readonly size: number;
  readonly limits: FormatLimits;
}

/**
 * Lecteur d'un flux interne décompressé (antivirus, SEC-01) : il le lit en entier ; une erreur ou un
 * abandon avant la fin interrompt l'analyse (fail closed).
 */
export type InnerStreamConsumer = (name: string, data: AsyncIterable<Uint8Array>) => Promise<void>;

export interface InspectionResult {
  /** Noms des flux lus en entier, dans l'ordre. */
  readonly streams: readonly string[];
  /** Inventaire des fichiers installés (règle `sensitive-content`), toujours présent. */
  readonly inventory: ContentInventory;
}

export interface AnalysisOptions {
  /** Annulation par l'appelant (attente dans la file comprise). */
  readonly signal?: AbortSignal;
  /**
   * Échéance propre à cette tâche, comptée à partir de l'obtention d'un worker (pas de l'attente dans
   * la file) ; la plus courte de celle-ci et de celle du pool s'applique.
   */
  readonly deadlineMs?: number;
}

export interface PackageAnalyzer {
  /** Lit et valide le paquet ; une anomalie du paquet lève une `FormatError`. */
  parse(target: AnalysisTarget, options?: AnalysisOptions): Promise<ParsedPackage>;
  /** Diffuse chaque flux interne à `consume`, un à la fois, puis rend l'inventaire. */
  inspect(target: AnalysisTarget, consume: InnerStreamConsumer, options?: AnalysisOptions): Promise<InspectionResult>;
}

/** Inspection complète d'un RPM avant sa re-signature (docs/03 §3.4) : seul ce résultat permet de le signer. */
export interface RpmInspector {
  inspectRpm(target: AnalysisTarget, options?: AnalysisOptions): Promise<InspectedRpm>;
}

export interface WorkerPoolOptions {
  /** Workers simultanés (`[limits] analysis_workers`). */
  readonly size: number;
  /** Échéance d'une tâche, lecture des flux par l'appelant comprise : au-delà, le worker est terminé. */
  readonly deadlineMs: number;
  /** Tas V8 maximal d'un worker (`[limits] analysis_heap_mb`). */
  readonly heapMb: number;
  /** Tâches en attente d'un worker au-delà desquelles une tâche est refusée (ANALYSIS_BUSY). */
  readonly maxQueued: number;
  /** Script du worker et options de Node ; par défaut celui livré à côté du code (worker-script.ts). */
  readonly script?: WorkerScript;
}

export interface WorkerScript {
  readonly url: URL;
  readonly execArgv: readonly string[];
}
