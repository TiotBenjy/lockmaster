// Types du client HTTP des tests e2e (implémentation : http-request.ts).

export interface HttpRequestOptions {
  /** Certificat (ou CA) de confiance pour une URL https ; sans lui, le certificat est refusé. */
  readonly ca?: string;
  readonly method?: string;
  /** Identifiants Basic (dépôt privé). */
  readonly basicAuth?: { readonly user: string; readonly password: string };
}

export interface HttpResponse {
  readonly status: number;
  /** En-têtes en minuscules ; une valeur multiple est jointe par une virgule. */
  readonly headers: Readonly<Record<string, string>>;
  /** Corps tronqué à MAX_BODY_BYTES : c'est une donnée de test, jamais une instruction. */
  readonly body: string;
}
