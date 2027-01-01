import type { PackageRecord, PackageState } from '#db/repos/packages.types.js';
import type { AuditEventTable, DecisionTable, ScanRunTable } from '#db/schema.js';
import type { ReviewItem } from '#pipeline/review.types.js';
import type { installation } from '#test/helpers/cli.js';

// Types de l'installation Lockmaster des tests e2e (implémentation : lockmaster-instance.ts).

export type Installation = ReturnType<typeof installation>;

/** Réponse de l'upload (202, ou 200 pour un contenu déjà reçu). */
export interface UploadResponse {
  readonly id: string;
  readonly state: PackageState;
}

/** Entrée d'audit d'un paquet, détails relus en JSON. */
export type AuditRow = Pick<AuditEventTable, 'actor' | 'action'> & { readonly details: Record<string, unknown> };

export type DecisionRow = Pick<DecisionTable, 'verdict' | 'source' | 'actor' | 'reason' | 'rule_id'>;

export type ScanRunRow = Pick<ScanRunTable, 'scanner' | 'status' | 'summary'>;

export interface LockmasterInstance {
  readonly install: Installation;
  readonly repo: string;
  /** Clé publique du dépôt en armure, telle que `repo create` l'affiche (installée hors bande, SEC-03). */
  readonly publicKey: string;
  /** Racine de la cible locale de publication. */
  readonly targetRoot: string;
  /** Compte `ci`, maintainer : dépose, et décide sur les paquets des autres seulement (4 yeux). */
  readonly uploaderToken: string;
  /** Compte `relecteur`, maintainer : second compte de la revue. */
  readonly reviewerToken: string;
  /**
   * La cible locale est servie par nginx à cette URL (réseau des conteneurs, injoignable depuis l'hôte : pas
   * de sonde). Avant startServe.
   */
  serveTargetThrough(url: string): void;
  /** Démarre `serve` avec la configuration du moment : vrai clamd, vrai Grype. */
  startServe(): Promise<void>;
  stopServe(): Promise<void>;
  /** Upload par l'API avec le jeton de `ci` ; échoue si la réponse n'est pas 202. */
  upload(bytes: Uint8Array): Promise<UploadResponse>;
  /** Attend la fin du pipeline de sécurité ; l'état `error` échoue aussitôt en citant les analyses. */
  waitForDecision(packageId: string): Promise<PackageState>;
  /** POST /api/v1/packages/:id/decisions avec le jeton donné. */
  decide(token: string, packageId: string, verdict: 'allow' | 'block', reason: string): Promise<Response>;
  /** GET /api/v1/review avec le jeton donné. */
  reviewQueue(token: string): Promise<ReviewItem[]>;
  packageRecord(packageId: string): PackageRecord | undefined;
  auditOf(packageId: string): AuditRow[];
  decisionsOf(packageId: string): DecisionRow[];
  scanRunsOf(packageId: string): ScanRunRow[];
  close(): Promise<void>;
}
