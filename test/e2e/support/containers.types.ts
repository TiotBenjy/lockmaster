// Types des conteneurs des tests e2e (implémentation : containers.ts).

export interface Container {
  /** Script sh exécuté dans le conteneur, stdin facultatif ; rend la sortie standard. */
  sh(script: string, input?: string | Uint8Array): Promise<string>;
  /** Script sh lancé en arrière-plan dans le conteneur : rend la main sans attendre sa fin. */
  shDetached(script: string): Promise<void>;
  /** Contenu d'un fichier du conteneur. */
  read(path: string): Promise<Uint8Array>;
  stop(): Promise<void>;
}

export interface ContainerOptions {
  /** Réseau créé par createNetwork : le conteneur joint les autres par leur nom. */
  readonly network?: string;
}
