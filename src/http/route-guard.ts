import { isPermission, type Permission } from '#auth/permissions.js';
import { isRepositoryScoped } from '#auth/scope.js';
import { LockmasterError } from '#domain/errors.js';

// Autorisation refusée par défaut (CONVENTIONS.md, invariant 7) : chaque route déclare `config.perm`
// (+ `repoParam` pour une portée dépôt), `config.public: true`, `config.mfaPending: true` pour les deux routes
// ouvertes à toute session, ou `config.anySession: true` sous `/me/`. Appelée par le hook `onRoute` :
// une route non déclarée empêche le démarrage du serveur. L'application à chaque requête est faite
// par le hook `onRequest` de src/http/server.ts.

export interface RouteDeclaration {
  public?: boolean;
  perm?: Permission;
  /** Paramètre de l'URL qui nomme le dépôt visé. */
  repoParam?: string;
  /**
   * Dépôt de la ressource visée, lu par le service (paquet, waiver) : nom du dépôt, null pour une ressource
   * globale, undefined pour une ressource inconnue (refusée comme un dépôt interdit).
   */
  repoOf?: (params: unknown) => string | null | undefined;
  /**
   * Liste filtrée par dépôt (GET, URL sans paramètre) : la permission doit valoir sur un dépôt au moins ; le
   * service filtre.
   */
  anyRepo?: true;
  /**
   * Écriture dont le dépôt visé est dans le corps, encore illisible au contrôle d'accès : la permission doit
   * valoir sur un dépôt au moins, et le service DOIT revérifier la portée sur le dépôt du corps.
   */
  scopeFromBody?: true;
  /** Lecture d'administration : `system:read` global suffit aussi (docs/06 §2, GET seulement). */
  readAlternative?: true;
  /**
   * Corps long à recevoir (envoi d'un paquet) : une fois l'appelant autorisé, `http.request_timeout` remplace
   * le délai court de src/http/body-deadline.ts. Écriture sous permission seulement.
   */
  longBody?: true;
  /**
   * Route volontairement globale malgré une permission à portée dépôt (création de dépôt) : la permission
   * doit valoir globalement, un rôle ou un jeton limité à un dépôt ne suffit pas.
   */
  globalScope?: true;
  /**
   * Route de l'interface web ouverte à toute session, même si son second facteur est attendu (SEC-10), sans
   * permission. Réservée aux URL de `MFA_PENDING_URLS`.
   */
  mfaPending?: true;
  /**
   * Route de l'interface web ouverte à toute session complète (second facteur validé s'il est exigé), sans
   * permission : ce qui appartient à l'appelant (ses jetons). Réservée aux URL sous `/me/`.
   */
  anySession?: true;
}

interface RouteLike {
  url: string;
  method: string | string[];
  config?: unknown;
}

function reject(route: RouteLike, reason: string): LockmasterError {
  const methods = Array.isArray(route.method) ? route.method.join(',') : route.method;
  return new LockmasterError('ROUTE_WITHOUT_PERMISSION', `route ${methods} ${route.url} : ${reason}`);
}

/** Vrai si `name` est exactement un paramètre de l'URL (`/:name/`, `/:name` final ou `/:name(regex)`). */
function hasParam(url: string, name: string): boolean {
  return url.split('/').some((segment) => segment === `:${name}` || segment.startsWith(`:${name}(`));
}

/** Vrai si l'URL contient un paramètre (`:id`) ou un joker (`*`). */
function isParametric(url: string): boolean {
  return url.includes(':') || url.includes('*');
}

const SCOPE_KEYS = ['repoParam', 'repoOf', 'anyRepo', 'scopeFromBody'] as const;

function isReadOnly(route: RouteLike): boolean {
  const methods = Array.isArray(route.method) ? route.method : [route.method];
  return methods.every((method) => method === 'GET' || method === 'HEAD');
}

/** Une seule façon de désigner le dépôt visé, chacune bien formée. */
function assertScope(route: RouteLike, config: Record<string, unknown>): void {
  const declared = SCOPE_KEYS.filter((key) => config[key] !== undefined);
  if (declared.length > 1) throw reject(route, `${declared.join(' et ')} sont exclusifs`);
  const { repoParam, repoOf, anyRepo, scopeFromBody, readAlternative } = config;
  if (repoParam !== undefined && (typeof repoParam !== 'string' || !hasParam(route.url, repoParam))) {
    throw reject(route, `repoParam « ${String(repoParam)} » n'est pas un paramètre de l'URL`);
  }
  if (repoOf !== undefined && typeof repoOf !== 'function') throw reject(route, 'repoOf doit être une fonction');
  if (anyRepo !== undefined && anyRepo !== true) throw reject(route, 'anyRepo doit valoir true ou être absent');
  // Une écriture vise un dépôt précis : « un dépôt au moins » n'y suffit jamais sans revérification déclarée.
  if (anyRepo === true && !isReadOnly(route)) throw reject(route, 'anyRepo sur une écriture');
  // SEC-11 : une URL paramétrée vise une ressource précise, dont il faut résoudre le dépôt.
  if (anyRepo === true && isParametric(route.url)) throw reject(route, 'anyRepo sur une URL paramétrée');
  if (scopeFromBody !== undefined && scopeFromBody !== true) {
    throw reject(route, 'scopeFromBody doit valoir true ou être absent');
  }
  if (scopeFromBody === true && isReadOnly(route)) throw reject(route, 'scopeFromBody sur une lecture');
  if (readAlternative !== undefined && readAlternative !== true) {
    throw reject(route, 'readAlternative doit valoir true ou être absent');
  }
  if (readAlternative === true && !isReadOnly(route)) throw reject(route, 'readAlternative sur une écriture');
}

/**
 * SEC-11 : une permission à portée dépôt exige un résolveur de ressource (l'une des clés de `SCOPE_KEYS`) ou la
 * déclaration explicite `globalScope`, qui n'a de sens que pour elle.
 */
export function assertRepositoryScope(route: RouteLike): void {
  const config = (route.config ?? {}) as Record<string, unknown>;
  const { perm, globalScope } = config;
  const needsRepository = isPermission(perm) && isRepositoryScoped(perm);
  const resolver = SCOPE_KEYS.find((key) => config[key] !== undefined);
  if (globalScope === undefined) {
    if (!needsRepository || resolver !== undefined) return;
    throw reject(route, `${perm} est à portée dépôt : ${SCOPE_KEYS.join(', ')} ou globalScope obligatoire`);
  }
  if (globalScope !== true) throw reject(route, 'globalScope doit valoir true ou être absent');
  if (!needsRepository) throw reject(route, 'globalScope sans permission à portée dépôt');
  if (resolver !== undefined) throw reject(route, `globalScope et ${resolver} sont exclusifs`);
}

function assertLongBody(route: RouteLike, config: Record<string, unknown>): void {
  const { longBody } = config;
  if (longBody === undefined) return;
  if (longBody !== true) throw reject(route, 'longBody doit valoir true ou être absent');
  if (isReadOnly(route)) throw reject(route, 'longBody sur une lecture');
}

/** SEC-10 : une session sans second facteur validé n'atteint rien d'autre. Liste fermée, à ne pas étendre. */
const MFA_PENDING_URLS: ReadonlySet<string> = new Set(['/login/mfa', '/logout']);
const EXCLUSIVE_WITH_MFA_PENDING = ['public', 'perm', ...SCOPE_KEYS, 'readAlternative', 'longBody'] as const;

function assertMfaPending(route: RouteLike, config: Record<string, unknown>): void {
  if (config['mfaPending'] !== true) throw reject(route, 'mfaPending doit valoir true ou être absent');
  const other = EXCLUSIVE_WITH_MFA_PENDING.find((key) => config[key] !== undefined);
  if (other !== undefined) throw reject(route, `mfaPending et ${other} sont exclusifs`);
  if (!MFA_PENDING_URLS.has(route.url)) {
    throw reject(route, `mfaPending réservé à ${[...MFA_PENDING_URLS].join(' et ')}`);
  }
}

const OWN_RESOURCES_PREFIX = '/me/';
const EXCLUSIVE_WITH_ANY_SESSION = [...EXCLUSIVE_WITH_MFA_PENDING, 'mfaPending', 'globalScope'] as const;

function assertAnySession(route: RouteLike, config: Record<string, unknown>): void {
  if (config['anySession'] !== true) throw reject(route, 'anySession doit valoir true ou être absent');
  const other = EXCLUSIVE_WITH_ANY_SESSION.find((key) => config[key] !== undefined);
  if (other !== undefined) throw reject(route, `anySession et ${other} sont exclusifs`);
  if (!route.url.startsWith(OWN_RESOURCES_PREFIX)) {
    throw reject(route, `anySession réservé aux URL sous ${OWN_RESOURCES_PREFIX}`);
  }
}

export function assertRouteDeclared(route: RouteLike): void {
  const config = (route.config ?? {}) as Record<string, unknown>;
  if (config['anySession'] !== undefined) {
    assertAnySession(route, config);
    return;
  }
  if (config['mfaPending'] !== undefined) {
    assertMfaPending(route, config);
    return;
  }
  const isPublic = config['public'];
  const perm = config['perm'];
  if (isPublic !== undefined && isPublic !== true) throw reject(route, 'public doit valoir true ou être absent');
  if (isPublic === true && perm !== undefined) throw reject(route, 'public et perm sont exclusifs');
  if (isPublic === true) {
    const extra = [...SCOPE_KEYS, 'readAlternative', 'longBody'].find((key) => config[key] !== undefined);
    if (extra !== undefined) throw reject(route, `${extra} sans permission`);
    return;
  }
  if (!isPermission(perm)) {
    throw reject(route, 'config.perm (permission de docs/02 §3.5) ou config.public: true obligatoire');
  }
  assertScope(route, config);
  assertLongBody(route, config);
}
