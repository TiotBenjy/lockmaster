// Types du client apt des tests e2e (implémentation : apt-client.ts).

export type AptClientDistribution = 'DEBIAN_12' | 'DEBIAN_13';

export interface AptClientOptions {
  readonly distribution: AptClientDistribution;
  /** Réseau du serveur de dépôt (RepoServer.network). */
  readonly network: string;
  /** URL du dépôt, ex. `https://<nginx>:8443/apt/pub` (RepoServer.url + chemin). */
  readonly repositoryUrl: string;
  readonly suite: string;
  /** Défaut : `main`. */
  readonly components?: readonly string[];
  /** Trousseau binaire (.gpg) déposé comme fichier de `Signed-By` (docs/03 §2.5). */
  readonly keyring: Uint8Array;
  /** Chemin hôte du certificat de test du serveur (RepoServer.caPath), donné à apt par `Acquire::https::CaInfo`. */
  readonly caPath: string;
}

/** Résultat d'une commande apt : la sortie est une donnée non fiable, bornée, jamais interprétée. */
export interface AptCommandResult {
  readonly exitCode: number;
  /** Fin de la sortie (stdout et stderr), au plus 8 Kio. */
  readonly output: string;
}

/** Bilan de la boucle `apt-get update` en arrière-plan. */
export interface UpdateLoopReport {
  readonly runs: number;
  readonly failures: number;
  /** Fin de la sortie des premiers échecs (au plus 3, 4 Kio chacune), pour le diagnostic. */
  readonly failureOutputs: readonly string[];
}

export interface AptClient {
  /** `apt-get update` (mêmes mécanismes que `apt update`, sans l'interface instable en mode script). */
  update(): Promise<AptCommandResult>;
  /** `apt-get install -y` d'un seul paquet, sans les paquets recommandés. */
  install(packageName: string): Promise<AptCommandResult>;
  /** Version installée selon dpkg, ou `undefined` si le paquet n'est pas installé. */
  installedVersion(packageName: string): Promise<string | undefined>;
  /** Exécute un script sh dans le conteneur client (vérifications du test). */
  sh(script: string): Promise<string>;
  /** Lance `apt-get update` en boucle dans le conteneur : une exécution à la fois, jusqu'à stopUpdateLoop. */
  startUpdateLoop(): Promise<void>;
  /** Arrête la boucle (après l'exécution en cours) et rend ses compteurs. */
  stopUpdateLoop(): Promise<UpdateLoopReport>;
  stop(): Promise<void>;
}
