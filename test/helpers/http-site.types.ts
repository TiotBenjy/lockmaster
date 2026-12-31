import type { OutboundHttp } from '#net/types.js';

// Site HTTP scripté par les tests du client sortant : le même script sert le vrai serveur HTTPS local
// (https-site.ts) et le faux (test/fakes/outbound-http.ts).

export type SiteHost = 'main' | 'other';

export type SiteRoute =
  | {
      readonly kind: 'body';
      readonly body: Uint8Array | string;
      readonly status?: number;
      /** Après `body`, des données sans fin (vrai serveur seulement). */
      readonly endless?: true;
    }
  | {
      readonly kind: 'redirect';
      readonly status?: 301 | 302 | 303 | 307 | 308;
      readonly host: SiteHost;
      readonly path: string;
      /** `http` pour une redirection qui descend de https vers http. */
      readonly scheme?: 'http' | 'https';
      /** Même hôte, autre port que celui du site. */
      readonly otherPort?: true;
      /** Corps sans fin derrière l'en-tête de redirection (vrai serveur seulement). */
      readonly endlessBody?: true;
    }
  /** Annonce `contentLength` octets puis n'envoie rien. */
  | { readonly kind: 'declared'; readonly contentLength: number }
  /** Ne répond jamais. */
  | { readonly kind: 'hang' };

/** Routes par hôte puis par chemin. */
export type SiteScript = Readonly<Record<SiteHost, Readonly<Record<string, SiteRoute>>>>;

export interface SiteClient {
  readonly http: OutboundHttp;
  /** URL d'un chemin sur un hôte du site. */
  readonly urlOf: (host: SiteHost, path: string) => string;
  /** Nom de l'hôte, tel que l'attend `redirectHosts`. */
  readonly hostnameOf: (host: SiteHost) => string;
}

/** Fabrique un client relié au site scripté ; `close` est appelé après chaque test. */
export type SiteClientFactory = (script: SiteScript) => Promise<SiteClient & { close(): Promise<void> }>;
