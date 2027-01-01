// Types des clients apt et dnf configurés selon la page (implémentation : configured-client.ts).

import type { ClientSetup } from '#domain/client-setup.types.js';
import type { AptClientDistribution, AptCommandResult } from './apt-client.types.js';

export type DnfClientDistribution = 'ROCKY_9' | 'ROCKY_10';

export interface ConfiguredClientOptions {
  readonly distribution: AptClientDistribution | DnfClientDistribution;
  /** Réseau du serveur de dépôt (RepoServer.network). */
  readonly network: string;
  /** Configuration rendue par buildClientSetup : ses fichiers sont écrits tels quels. */
  readonly setup: ClientSetup;
  /** Chemin hôte du certificat de test du serveur (RepoServer.caPath). */
  readonly caPath: string;
}

export interface ConfiguredClient {
  /** Lance une commande écrite par le test ; sortie non fiable, jamais interprétée. */
  run(command: string): Promise<AptCommandResult>;
  /** Commande de la page, confirmations acceptées (`-y`) ; `packages` remplace le nom de paquet d'exemple. */
  command(purpose: 'refresh' | 'install', ...packages: string[]): Promise<AptCommandResult>;
  /** Version installée (`version-release` pour rpm), ou undefined. */
  installedVersion(packageName: string): Promise<string | undefined>;
  stop(): Promise<void>;
}
