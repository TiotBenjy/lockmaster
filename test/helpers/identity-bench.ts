import { createApiToken } from '#auth/api-tokens.js';
import type { AccessChange } from '#auth/identity/access-change.types.js';
import type { ChangeOutcome, IdentityCaller, IdentityDeps, IdentityService } from '#auth/identity/identity.types.js';
import { createIdentityService } from '#auth/identity/identity-service.js';
import { PasswordHasher } from '#crypto/password.js';
import { findAccountById } from '#db/repos/accounts.js';
import { insertGroupRole } from '#db/repos/group-admin.js';
import type { Role } from '#db/schema.js';
import { tx } from '#db/tx.js';
import { createLogger } from '#log';
import { SESSION_POLICY } from './auth-bench.js';
import { testConfig } from './deps.js';
import { LoginBench } from './login-bench.js';

export const MINUTE = 60_000;
export const HOUR_MS = 60 * MINUTE;
export const DAY_MS = 24 * HOUR_MS;

/** La CLI, lancée sur l'hôte. */
export const HOST: IdentityCaller = { kind: 'cli', actor: 'cli:root' };

/** Banc de l'administration des identités : vrai service, vraie base, comptes et sessions du banc de connexion. */
export class IdentityBench extends LoginBench {
  readonly service: IdentityService;
  readonly #deps: IdentityDeps;

  constructor(seed: string) {
    super(seed);
    const { db, recorder, clock, newId, passwords } = this;
    const logger = createLogger(testConfig().log, this.logs);
    const mfaRequiredRoles: Role[] = ['admin', 'maintainer'];
    this.#deps = {
      db,
      recorder,
      clock,
      newId,
      logger,
      passwords,
      sessions: SESSION_POLICY,
      mfaRequiredRoles,
    };
    this.service = createIdentityService(this.#deps);
  }

  /** Même service, dont l'audit échoue sur cette action. */
  serviceWithBrokenAudit(action: string): IdentityService {
    const { recorder } = this;
    return createIdentityService({
      ...this.#deps,
      recorder: {
        record(t, event) {
          if (event.action === action) throw new Error('audit indisponible');
          return recorder.record(t, event);
        },
      },
    });
  }

  adminGroup(): string {
    return this.groupId('groupe-admin-global-normal');
  }

  adminBinding(): string {
    return this.service.group(this.adminGroup()).roles[0]?.id ?? '';
  }

  /** Groupe d'annuaire connu, avec ce membre en cache. */
  addDirectoryGroup(id: string, name: string, accountId: string): void {
    this.db
      .prepare("INSERT INTO directory_group (id, connector, external_id, display_name) VALUES (?, 'ad', ?, ?)")
      .run(id, id, name);
    this.db
      .prepare('INSERT INTO account_directory_group (account_id, directory_group_id, synced_at) VALUES (?, ?, ?)')
      .run(accountId, id, this.now());
  }

  /** Rôle reçu d'un groupe d'annuaire propre à ce compte. */
  grantThroughDirectory(accountId: string, role: Role, repoId: string | null): void {
    const id = this.newId();
    this.addDirectoryGroup(id, `Annuaire ${id}`, accountId);
    const binding = { id: this.newId(), group: { kind: 'directory', id }, role, repoId } as const;
    tx(this.db, (t) => insertGroupRole(t, { ...binding, createdBy: 'system', now: this.now() }));
  }

  /** Session au second facteur validé, ouverte maintenant. */
  session(accountId: string): IdentityCaller {
    const { id } = this.openSession(accountId, { mfaMethod: 'totp' });
    return { kind: 'session', accountId, sessionId: id, ip: '192.0.2.10' };
  }

  /** Jeton d'API en cours de validité, créé pour ce compte avec ces portées. */
  token(accountId: string, scopes: readonly string[] = ['user:manage']): IdentityCaller {
    const { recorder, clock, newId } = this;
    const username = findAccountById(this.db, accountId)?.username ?? '';
    const input = { username, name: 'test', scopes: [...scopes], lifetimeMs: DAY_MS };
    const { id } = tx(this.db, (t) => createApiToken(t, { recorder, clock, newId, actor: 'system' }, input));
    return { kind: 'token', accountId, tokenId: id, ip: '192.0.2.10' };
  }

  /** Connexion par le vrai service ; `cost` : paramètre N du hacheur, pour provoquer un recalcul de l'empreinte. */
  login(username: string, password: string, cost?: number) {
    const params = { N: cost ?? 2 ** 10, r: 8, p: 1 };
    const passwords = new PasswordHasher({ threadPoolSize: 5, concurrency: 3, params });
    return this.localLogin(cost === undefined ? {} : { passwords }).login(this.attempt({ username, password }));
  }

  /** Compte au rôle donné (groupe local du rôle), créé depuis assez longtemps pour approuver. */
  async established(username: string, role: Role | null = null, repoId: string | null = null): Promise<string> {
    const { id } = await this.addAccount(username);
    if (role !== null) this.grant(id, role, repoId);
    this.db.prepare('UPDATE account SET created_at = ? WHERE id = ?').run(this.now() - 30 * DAY_MS, id);
    return id;
  }

  groupId(name: string): string {
    return (this.db.prepare('SELECT id FROM local_group WHERE name = ?').get(name) as { id: string }).id;
  }

  /** Ouvre la demande et rend son identifiant ; échoue si le changement s'est appliqué sans 4 yeux. */
  request(caller: IdentityCaller, change: AccessChange): string {
    return pendingId(this.service.submit(caller, change));
  }

  isMember(groupId: string, accountId: string): boolean {
    const query = 'SELECT 1 FROM local_group_member WHERE group_id = ? AND account_id = ?';
    return this.db.prepare(query).get(groupId, accountId) !== undefined;
  }

  requestState(id: string): string {
    return (this.db.prepare('SELECT state FROM access_request WHERE id = ?').get(id) as { state: string }).state;
  }

  elevatedAt(id: string): number | null {
    const row = this.db.prepare('SELECT elevated_at AS at FROM account WHERE id = ?').get(id) as { at: number | null };
    return row.at;
  }
}

export function pendingId(outcome: ChangeOutcome): string {
  if (outcome.status !== 'pending') throw new Error('changement appliqué sans demande');
  return outcome.request.id;
}
