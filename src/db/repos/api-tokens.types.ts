// Types de l'accès aux jetons d'API (docs/05 api_token). Le code est dans api-tokens.ts.

export interface NewApiToken {
  id: string;
  /** SHA-256 du jeton : seule forme stockée (invariant 6). */
  tokenHash: string;
  /** Début visible du jeton (`lkm_xxxxxxxx`), pour le reconnaître sans le révéler. */
  prefix: string;
  name: string;
  userId: string;
  scopes: readonly string[];
  createdAt: number;
  expiresAt: number;
}

/** Jeton et état de son propriétaire, relus à chaque requête. */
export interface ApiTokenOwner {
  tokenId: string;
  tokenHash: string;
  scopes: string[];
  expiresAt: number;
  revokedAt: number | null;
  lastUsedAt: number | null;
  userId: string;
  authSource: 'local' | 'directory';
  disabled: boolean;
  directorySyncedAt: number | null;
}

/** Jeton tel que le montre `lockmaster token list` : jamais son empreinte. */
export interface ApiTokenSummary {
  id: string;
  prefix: string;
  name: string;
  username: string;
  scopes: string[];
  createdAt: number;
  expiresAt: number;
  lastUsedAt: number | null;
  revokedAt: number | null;
}
