import type { Db } from '#db/connection.js';
import type { ClientSetup, SetupClient } from '#domain/client-setup.types.js';
import type { TargetEndpoint } from '#publish/verify.types.js';

// Types du service de configuration client (implémentation : client-setup.ts).

export interface ClientSetupDeps {
  db: Db;
  /** Cibles de publication dans l'ordre de la configuration : la première est la principale. */
  endpoints: readonly Pick<TargetEndpoint, 'name' | 'publicUrl'>[];
}

export interface ClientSetupRequest {
  repoName: string;
  client: SetupClient;
  /** Canal suivi ; par défaut le dernier de la chaîne de promotion. */
  channel?: string | undefined;
  /** Cible de publication ; par défaut la principale. */
  target?: string | undefined;
}

export interface RepositoryClientSetup extends ClientSetup {
  repo: string;
  target: string;
}
