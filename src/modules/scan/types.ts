import type { Clock, RandomSource } from '#domain/ports.js';
import type { CycloneDxBom } from './sbom.types.js';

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

// Analyseur CVE (ADR-0005, docs/04 §2.4). Implémentation : grype.ts. Une liste de vulnérabilités vide n'est
// rendue que si l'analyse a abouti, sur une base valide qui couvre la distribution du paquet ; toute autre
// issue lève une erreur (fail closed, invariant 1).

export type VulnSeverity = 'unknown' | 'negligible' | 'low' | 'medium' | 'high' | 'critical';
export type VulnFixState = 'fixed' | 'not-fixed' | 'wont-fix' | 'unknown';

export interface VulnFinding {
  /** CVE si l'avis en cite une, sinon identifiant de l'avis (ELSA, ALAS...). */
  readonly vulnId: string;
  /** Sévérité donnée par la distribution, qui tient compte de ses correctifs. */
  readonly severity: VulnSeverity;
  /** Score CVSS le plus haut, distribution et NVD confondues ; null si aucun score n'est publié. */
  readonly cvss: number | null;
  readonly fixState: VulnFixState;
  readonly fixVersions: readonly string[];
}

/** Base de vulnérabilités utilisée (`scan_run.db_version`, âge surveillé). */
export interface VulnDatabase {
  readonly schemaVersion: string;
  readonly builtAt: Date;
}

export interface VulnReport {
  readonly scannerVersion: string;
  readonly database: VulnDatabase;
  /**
   * Distribution en fin de vie d'après la base : ses avis ne sont plus tenus à jour, une liste courte ou vide
   * ne prouve donc rien. Signalé seulement : la suite à donner relève de la politique, pas de l'analyseur.
   */
  readonly distroEndOfLife: boolean;
  readonly findings: readonly VulnFinding[];
}

export interface VulnScanner {
  /** Analyse le SBOM d'un paquet ; lève une erreur pour toute issue autre qu'une analyse complète. */
  scan(sbom: CycloneDxBom, signal?: AbortSignal): Promise<VulnReport>;
  /** Lève une erreur si l'analyseur est inutilisable ou si sa base est absente, altérée ou trop vieille. */
  dbStatus(signal?: AbortSignal): Promise<VulnDatabase>;
}

export interface GrypeOptions {
  /** Chemin absolu du binaire (scanners.grype.binary). */
  readonly binary: string;
  /** Dossier de la base de vulnérabilités (scanners.grype.db_dir). */
  readonly dbDir: string;
  /** Dossier des fichiers temporaires de l'application (`data/tmp`). */
  readonly workDir: string;
  /** Durée maximale d'une analyse complète (scanners.grype.timeout). */
  readonly timeoutMs: number;
  /** Au-delà, la base est refusée (scanners.grype.max_db_age). */
  readonly maxDbAgeMs: number;
  /** Taille maximale de chaque sortie de Grype (128 Mio par défaut, docs/02 §3.7). */
  readonly maxOutputBytes?: number;
  /** Adresse https des bases, contactée par `db update` seulement (adresse par défaut de Grype sinon). */
  readonly dbUpdateUrl?: string;
  /** Certificat d'autorité (chemin absolu) pour cette adresse, passé à `db update` seulement. */
  readonly dbCaCert?: string;
  readonly clock: Clock;
  readonly random: RandomSource;
}

/** Lance Grype isolé de la configuration de l'hôte (implémentation : grype-process.ts). */
export interface GrypeRunner {
  /** Rend la sortie standard d'une commande sortie à 0 avant `deadline` (`performance.now()`), sinon lève une erreur. */
  run(command: GrypeCommand, deadline: number, signal?: AbortSignal): Promise<string>;
}

/**
 * Commandes lancées par le client : jamais de donnée de paquet, seulement un fichier SBOM et une distribution.
 * `cacheDir` désigne une génération de base précise (mise à jour) ; sans lui, la base est `GrypeOptions.dbDir`.
 * Seule `db-update` a accès au réseau (SEC-15).
 */
export type GrypeCommand =
  | { readonly kind: 'scan'; readonly sbom: CycloneDxBom }
  | { readonly kind: 'db-status'; readonly cacheDir?: string }
  | { readonly kind: 'distro-coverage'; readonly distroId: string }
  | { readonly kind: 'db-update'; readonly cacheDir: string };
