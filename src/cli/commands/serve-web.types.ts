import type { Deps } from '#app';
import type { AuditRecorder } from '#audit/types.js';
import type { IdentityService } from '#auth/identity/identity.types.js';
import type { RequestSweep } from '#auth/identity/request-sweep.js';
import type { SessionPurge } from '#auth/session-purge.types.js';
import type { WebAccess } from '#auth/web-access.types.js';
import type { Db } from '#db/connection.js';
import type { AuthRouteServices } from '#http/auth/types.js';

// Types de l'assemblage de l'interface web pour `serve`. Le code est dans serve-web.ts.

export interface ServeWebOptions {
  deps: Deps;
  db: Db;
  recorder: AuditRecorder;
  newId: () => string;
  notifyJobs: () => void;
}

export interface ServeWeb {
  access: WebAccess;
  auth: AuthRouteServices;
  /** Purge des sessions expirées : son gestionnaire de job et sa planification. */
  sessionPurge: SessionPurge;
  /** Administration des comptes, des groupes et des rôles. */
  identity: IdentityService;
  /** Demandes à 4 yeux expirées ou différées, à clore ou à appliquer (SEC-18). */
  requestSweep: RequestSweep;
}
