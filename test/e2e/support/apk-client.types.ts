// Types du client apk des tests e2e (implémentation : apk-client.ts).

import type { AptCommandResult } from './apt-client.types.js';

export type ApkClientDistribution = 'ALPINE_3_20' | 'ALPINE_3_22';

/** Code de sortie et fin de la sortie d'une commande, donnée non fiable jamais interprétée. */
export type ApkCommandResult = AptCommandResult;

export interface ApkClientOptions {
  readonly distribution: ApkClientDistribution;
  /** Réseau du serveur de dépôt (RepoServer.network). */
  readonly network: string;
  /** URL du canal, ex. `https://<nginx>:8443/apk/<repo>/stable`. */
  readonly repositoryUrl: string;
  /** Étiquette du dépôt : ses paquets ne s'installent que demandés avec `@<tag>` (SEC-02). */
  readonly tag: string;
  /** Clé publique du dépôt (PEM), déposée sous ce nom exact dans le trousseau d'apk. */
  readonly publicKey: { readonly file: string; readonly text: string };
  /** Chemin hôte du certificat de test du serveur (RepoServer.caPath). */
  readonly caPath: string;
}

export interface ApkClient {
  /** `apk <arguments>` ; chaque argument est contrôlé avant d'être passé au shell du conteneur. */
  apk(...args: string[]): Promise<ApkCommandResult>;
  /** Contenu d'un fichier du conteneur, ou undefined s'il n'existe pas. */
  readFile(path: string): Promise<string | undefined>;
  writeFile(path: string, data: Uint8Array): Promise<void>;
  stop(): Promise<void>;
}
