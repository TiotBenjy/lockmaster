import type { ClientSetupRequest, RepositoryClientSetup } from '#repos/client-setup.types.js';

// Service appelé par la route de configuration client (implémentation : src/modules/repos/client-setup.ts).

export interface ClientSetupServices {
  clientSetup(request: ClientSetupRequest): Promise<RepositoryClientSetup>;
}
