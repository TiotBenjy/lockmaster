// Types du client HTTP sortant (docs/01 §3, docs/02 A11, SEC-13). Le code est dans client.ts.
//
// Codes d'erreur stables : NET_URL_INVALID (pas https, identifiants dans l'URL), NET_ADDRESS_FORBIDDEN
// (adresse non publique, résolue ou littérale), NET_REDIRECT_REFUSED (autre hôte, autre port, http),
// NET_TOO_MANY_REDIRECTS, NET_HTTP_STATUS (réponse finale autre que 200), NET_TOO_LARGE, NET_TIMEOUT,
// NET_ABORTED, NET_UNAVAILABLE (DNS, connexion, TLS refusé).

export interface HttpGetOptions {
  /** Taille maximale du corps reçu ; au-delà, NET_TOO_LARGE. */
  readonly maxBytes: number;
  /** Échéance de l'ensemble (redirections et corps compris). */
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
  /**
   * Hôtes vers lesquels une redirection est suivie, en plus de l'hôte de départ. Vide par défaut : une
   * redirection vers un autre hôte est refusée.
   */
  readonly redirectHosts?: readonly string[];
}

export interface HttpDownload {
  /** URL finale, après redirections. */
  readonly url: string;
  readonly body: Uint8Array;
}

/** Lecture d'une ressource distante en https ; seule voie de sortie réseau de l'application. */
export interface OutboundHttp {
  get(url: string, options: HttpGetOptions): Promise<HttpDownload>;
}

/** Adresses d'un nom d'hôte, IPv4 et IPv6. */
export type AddressResolver = (hostname: string) => Promise<readonly string[]>;

/** Options réservées aux tests : serveur local, résolveur scripté, certificat de test. */
export interface OutboundHttpOptions {
  /** Résolution DNS ; par défaut celle du système (`dns.lookup`). */
  readonly resolve?: AddressResolver;
  /**
   * Adresses joignables ; par défaut les seules adresses publiques (`isPublicAddress`). Remplacé
   * seulement par les tests, pour joindre un serveur local.
   */
  readonly isAllowedAddress?: (address: string) => boolean;
  /**
   * Autorités de certification qui REMPLACENT le magasin de Node (option `ca` de `node:https`). Réservé aux
   * tests, comme `resolve` et `isAllowedAddress` : le code livré appelle `createOutboundHttp()` sans option
   * (contrôlé par test/integration/net/test-only-options.test.ts).
   */
  readonly ca?: string;
}
