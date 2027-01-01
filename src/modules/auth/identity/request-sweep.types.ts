import type { Logger } from '#log';
import type { IdentityService } from './identity.types.js';

// Types du balayage des demandes à 4 yeux. Le code est dans request-sweep.ts.

export interface RequestSweepOptions {
  identity: Pick<IdentityService, 'settle' | 'listRequests'>;
  logger: Logger;
}
