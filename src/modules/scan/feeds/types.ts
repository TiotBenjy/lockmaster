import type { AuditRecorder } from '#audit/types.js';
import type { Db } from '#db/connection.js';
import type { Clock } from '#domain/ports.js';
import type { DailyTime } from '#jobs/daily.types.js';
import type { JobHandler } from '#jobs/types.js';
import type { Logger } from '#log';
import type { OutboundHttp } from '#net/types.js';

// Types des flux de sécurité KEV et EPSS (docs/04 §6). Le code est dans kev.ts, epss.ts, refresh.ts et
// job.ts.
//
// Codes d'erreur stables : FEED_INVALID (format, fichier vide, compression), FEED_SHRUNK (bien moins
// d'entrées que la version en place : fichier tronqué ou anormal), plus les codes NET_* du téléchargement.
// Un échec laisse les données en place.

export type FeedName = 'kev' | 'epss';

/** Entrée du catalogue KEV de la CISA. */
export interface KevEntry {
  readonly cveId: string;
  /** AAAA-MM-JJ. */
  readonly dateAdded: string;
  readonly dueDate: string;
  /** `knownRansomwareCampaignUse` vaut `Known`. */
  readonly ransomware: boolean;
}

export interface KevCatalog {
  readonly catalogVersion: string;
  readonly entries: readonly KevEntry[];
}

export interface EpssEntry {
  readonly cveId: string;
  /** Probabilité d'exploitation, de 0 à 1. */
  readonly score: number;
  readonly percentile: number;
}

export interface EpssScores {
  /** Métadonnées de la ligne de commentaire du fichier, recopiées sans interprétation. */
  readonly modelVersion: string;
  readonly scoreDate: string;
  readonly entries: readonly EpssEntry[];
}

export interface FeedRefreshResult {
  readonly feed: FeedName;
  /** `unchanged` : même contenu (sha256) que la version en place, seule la date de lecture change. */
  readonly status: 'updated' | 'unchanged';
  readonly version: string;
  readonly count: number;
}

export interface FeedSources {
  readonly kevUrl: string;
  readonly epssUrl: string;
  /** Hôtes vers lesquels une redirection d'un flux est suivie (`[feeds] redirect_hosts`). */
  readonly redirectHosts: readonly string[];
  /** Échéance d'un téléchargement. */
  readonly timeoutMs: number;
}

export interface FeedRefreshDeps {
  readonly db: Db;
  readonly http: OutboundHttp;
  readonly recorder: AuditRecorder;
  readonly clock: Clock;
  readonly logger: Logger;
  readonly sources: FeedSources;
}

/** Mise à jour de la base de vulnérabilités de Grype (`grype db update`), fournie par le client Grype. */
export interface VulnDatabaseUpdater {
  update(signal?: AbortSignal): Promise<void>;
}

/**
 * Mise à jour de la base Grype vue de feeds.refresh : elle part dans son propre job (grype.db_update), traité
 * par un exécuteur à part, car un téléchargement de plusieurs Gio retarderait la publication.
 */
export interface VulnDatabaseSchedule {
  /** Met le job en file s'il n'y est pas déjà, et réveille son exécuteur. */
  enqueue(): void;
  /** Vrai si une base est installée (lien `current`). */
  isInstalled(): boolean;
}

export interface VulnDatabaseScheduleOptions {
  readonly db: Db;
  readonly clock: Clock;
  readonly newId: () => string;
  /** scanners.grype.db_dir. */
  readonly rootDir: string;
  /** Réveille l'exécuteur du job grype.db_update. */
  readonly notify: () => void;
}

export interface GrypeDbUpdateJobDeps {
  readonly updater: VulnDatabaseUpdater;
  readonly logger: Logger;
  readonly observer?: FeedFailureObserver;
  /**
   * Prévenu après chaque tentative, réussie ou non : met le re-matching CVE en file, une fois par cycle
   * quotidien et par base Grype installée (docs/04 §5).
   */
  readonly databasesUpdated?: () => void;
}

/**
 * Prévenu de l'échec d'un flux après sa journalisation. Point d'extension des notifications (tâche
 * re-matching de M4) : aucun envoi n'existe encore.
 */
export interface FeedFailureObserver {
  feedFailed(feed: FeedName | 'grype', code: string): void;
}

export interface FeedsJobDeps extends FeedRefreshDeps {
  /** `[feeds] offline` : aucun téléchargement, les flux viennent des bundles air-gap. */
  readonly offline: boolean;
  /** Présent si `scanners.grype.auto_update` est vrai, hors mode hors ligne. */
  readonly vulnDatabase?: VulnDatabaseSchedule;
  readonly observer?: FeedFailureObserver;
  /**
   * Prévenu à la fin de chaque rafraîchissement, flux en échec compris (ou hors ligne), sauf si la mise à jour
   * de la base Grype a été mise en file : c'est alors grype.db_update qui le prévient. Met le re-matching CVE
   * en file, une fois par cycle quotidien et par base Grype installée (docs/04 §5).
   */
  readonly databasesUpdated?: () => void;
}

export interface FeedsRefreshOptions {
  readonly jobDeps: FeedsJobDeps;
  readonly newId: () => string;
  /** `[feeds] refresh_at`, heure locale. */
  readonly refreshAt: DailyTime;
  /** Réveille la file de jobs après une mise en file. */
  readonly notifyJobs: () => void;
}

/** Job feeds.refresh et sa planification quotidienne, assemblés pour `serve`. */
export interface FeedsRefreshService {
  readonly handler: JobHandler;
  /**
   * Démarre la planification ; met aussi un rafraîchissement en file tout de suite si un flux n'a encore
   * jamais été lu (première installation), hors mode hors ligne.
   */
  start(): void;
  stop(): void;
}
