// Types du conteneur clamd des tests e2e (implémentation : clamd-server.ts).

/** Limites écrites dans clamd.conf (tailles au format de clamd : `4M`, `1M`...). */
export interface ClamdLimits {
  readonly streamMaxLength: string;
  readonly maxScanSize: string;
  readonly maxFileSize: string;
  readonly alertExceedsMax: boolean;
  /** MaxRecursion et MaxFiles ; absents, les valeurs par défaut de clamd (17 et 10 000). */
  readonly maxRecursion?: number;
  readonly maxFiles?: number;
}

export interface ClamdServer {
  /** Socket Unix monté depuis le conteneur (`unix:///...`). */
  readonly unixAddress: string;
  /** Port TCP publié sur 127.0.0.1 (`tcp://127.0.0.1:<port>`). */
  readonly tcpAddress: string;
  logs(): Promise<string>;
  stop(): Promise<void>;
}
