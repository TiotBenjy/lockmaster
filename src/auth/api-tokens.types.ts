import type { AuditRecorder } from '#audit/types.js';
import type { IdGenerator } from '#domain/id.js';
import type { Clock } from '#domain/ports.js';

// Types des jetons d'API (docs/02 §3.3 et §3.5). Le code est dans api-tokens.ts.

/** Appelant authentifié par un jeton d'API. */
export interface ApiPrincipal {
  kind: 'token';
  tokenId: string;
  userId: string;
  scopes: readonly string[];
}

export interface CreateApiTokenInput {
  username: string;
  name: string;
  scopes: readonly string[];
  lifetimeMs: number;
}

export interface CreateApiTokenDeps {
  recorder: AuditRecorder;
  clock: Clock;
  newId: IdGenerator;
  actor: string;
}

export interface CreatedApiToken {
  id: string;
  /** Valeur à remettre une seule fois : jamais stockée ni journalisée. */
  token: string;
  prefix: string;
  expiresAt: number;
}

export interface TokenAuthenticationOptions {
  now: number;
  /** auth.directory.max_staleness : au-delà, un compte d'annuaire n'est plus reconnu (ADR-0010 §3). */
  maxDirectoryStalenessMs: number;
}
