// Types du serveur de dépôt nginx des tests e2e (implémentation : repo-server.ts).

import type { HttpRequestOptions, HttpResponse } from './http-request.types.js';

export interface RepoServerOptions {
  /** Dossier hôte qui contient `public/` et `private/` (monté en lecture seule sur /srv/lockmaster-repo). */
  readonly root: string;
}

export interface RepoServer {
  /** URL HTTPS pour les conteneurs du réseau (par le nom du conteneur nginx), sans `/` final. */
  readonly url: string;
  /** Réseau à joindre pour atteindre `url`. */
  readonly network: string;
  /** Certificat de test (auto-signé, donc aussi son propre CA) : à donner aux clients. */
  readonly caPath: string;
  /** GET depuis l'hôte, sur le port HTTPS publié (127.0.0.1), certificat vérifié contre `caPath`. */
  https(path: string, options?: HttpRequestOptions): Promise<HttpResponse>;
  /** GET depuis l'hôte, sur le port HTTP publié (redirige vers HTTPS). */
  http(path: string): Promise<HttpResponse>;
  /** Journal du conteneur nginx (journal d'accès JSON compris), pour le diagnostic d'un échec. */
  logs(): Promise<string>;
  stop(): Promise<void>;
}
