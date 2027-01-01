/** Données remises par le pool à chaque worker d'analyse, à sa création. */
export interface AnalysisWorkerData {
  /** Mémoire partagée qui interdit d'arrêter le worker pendant la création d'un flux zlib (zlib-gate.ts). */
  readonly zlibGate: Int32Array<SharedArrayBuffer>;
}
