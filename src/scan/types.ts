// Analyseur antivirus (ADR-0005, docs/04 §2.3). Implémentation : clamd.ts (protocole clamd). Une
// analyse ne rend « propre » que si le flux entier a été analysé et que clamd l'a dit explicitement ;
// toute autre issue (taille, limite de clamd, réponse inattendue, coupure, délai, annulation) lève une
// erreur et le paquet n'est jamais publié (fail closed, invariant 1).

export type MalwareVerdict = { readonly status: 'clean' } | { readonly status: 'found'; readonly signature: string };

/** Version du moteur et de la base de signatures (`scan_run.db_version`, âge surveillé). */
export interface SignatureVersion {
  readonly engine: string;
  readonly databaseVersion: number;
  readonly databaseDate: Date;
}

export interface MalwareScanner {
  /** Analyse un flux, lu en entier ; lève une erreur pour toute issue autre qu'un verdict explicite. */
  scan(data: AsyncIterable<Uint8Array>, signal?: AbortSignal): Promise<MalwareVerdict>;
  /** Lève une erreur si l'analyseur ne répond pas. */
  health(signal?: AbortSignal): Promise<void>;
  signatureVersion(signal?: AbortSignal): Promise<SignatureVersion>;
}

export interface ClamdOptions {
  /** `unix:///chemin` ou `tcp://hôte:port` (scanners.clamav.address). */
  readonly address: string;
  /** Durée maximale d'une commande, analyse comprise (scanners.clamav.timeout). */
  readonly timeoutMs: number;
  /** Au-delà, l'analyse échoue sans attendre clamd (scanners.clamav.max_stream_bytes). */
  readonly maxStreamBytes: number;
}
