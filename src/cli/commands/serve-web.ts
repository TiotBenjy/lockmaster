import { missingMfaRoles } from '#auth/account-standing.js';
import { createIdentityService } from '#auth/identity/identity-service.js';
import { RequestSweep } from '#auth/identity/request-sweep.js';
import { LocalLogin } from '#auth/local-login.js';
import { createSessionPurge } from '#auth/session-purge.js';
import { createSessionService } from '#auth/session-service.js';
import { createWebAccess } from '#auth/web-access.js';
import { PasswordHasher } from '#crypto/password.js';
import { generateSecretToken } from '#crypto/tokens.js';
import type { ServeWeb, ServeWebOptions } from './serve-web.types.js';

// Assemblage de l'interface web pour `serve` : sessions, contrôle d'accès, connexion locale, purge.

const DEFAULT_THREAD_POOL = 4;
const MAX_CONCURRENT_HASHES = 4;
/** Fils laissés aux I/O de fichiers et au DNS (src/infra/crypto/password.ts). */
const RESERVED_THREADS = 2;

/** Jusqu'à 4 calculs à la fois (512 Mio) ; moins si le lanceur n'a pas agrandi le pool de fils. */
function createPasswordHasher(maxQueue: number): PasswordHasher {
  const threadPoolSize = Number(process.env['UV_THREADPOOL_SIZE']) || DEFAULT_THREAD_POOL;
  const concurrency = Math.max(1, Math.min(MAX_CONCURRENT_HASHES, threadPoolSize - RESERVED_THREADS));
  return new PasswordHasher({ threadPoolSize, concurrency, maxQueue });
}

export function createServeWeb({ deps, db, recorder, newId, notifyJobs }: ServeWebOptions): ServeWeb {
  const { config, clock, logger } = deps;
  const { security } = config;
  const sessions = { idleTimeoutMs: security.session_idle_timeout, maxLifetimeMs: security.session_max_lifetime };
  const mfaRequiredRoles = security.mfa_required_roles;
  const missing = missingMfaRoles(mfaRequiredRoles);
  if (missing.length > 0) {
    logger.warn(
      { event: 'auth.mfa_roles_incomplete', missing },
      'security.mfa_required_roles omits roles for which MFA stays mandatory',
    );
  }
  // Un seul hacheur : la mémoire de scrypt est bornée pour tout le processus (SEC-22).
  const passwords = createPasswordHasher(config.limits.scrypt_queue_max);
  const identity = createIdentityService({
    db,
    recorder,
    clock,
    newId,
    logger,
    passwords,
    sessions,
    mfaRequiredRoles,
  });
  const login = new LocalLogin({
    db,
    recorder,
    clock,
    logger,
    passwords,
    identifierKey: generateSecretToken().token,
    sessions,
    mfaRequiredRoles,
    maxFailures: security.login_max_failures,
    lockoutMs: security.login_lockout,
    localLoginDisabled: config.auth.directory.disable_local_login,
  });
  return {
    access: createWebAccess({ db, clock, sessions, mfaRequiredRoles }),
    auth: {
      login,
      sessions: createSessionService({ db, recorder, clock }),
      loginRatePerMinute: security.login_rate_per_minute,
    },
    sessionPurge: createSessionPurge({ db, clock, logger, newId, sessions, notifyJobs }),
    identity,
    requestSweep: new RequestSweep({ identity, logger }),
  };
}
