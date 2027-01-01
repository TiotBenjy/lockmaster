import { randomBytes } from 'node:crypto';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import type { AccountDetail, IdentityCaller, IdentityService } from '#auth/identity/identity.types.js';
import { createIdentityService } from '#auth/identity/identity-service.js';
import { PasswordHasher } from '#crypto/password.js';
import { type Db, databasePath, openDatabase } from '#db/connection.js';
import { findAccountByUsername } from '#db/repos/accounts.js';
import { LockmasterError } from '#domain/errors.js';
import { createIdGenerator } from '#domain/id.js';
import { createLogger } from '#log';
import { type CommandContext, loadContextConfig } from '../context.js';
import { cliActor, optionText, requiredOptionText } from '../options.js';
import { processTerminal, readAdminPassword } from '../prompt.js';

// `lockmaster user add|passwd|disable|enable|release|list` (docs/06 §4) : même service que l'API. Le mot de passe est
// lu dans un fichier ou saisi sans écho, jamais en argument. Aucune commande ne donne de rôle : ils viennent des
// groupes, et admin et maintainer exigent les 4 yeux (SEC-18), que la CLI ne peut pas fournir. Ce sont aussi les
// recours de l'hôte : `passwd` arrête un admin compromis, même le dernier ; `enable` rend la main à celui qu'il a
// écarté ; `release` atteste qu'un compte créé ou modifié par un admin n'est plus qu'aux mains de son titulaire.

const DEFAULT_THREAD_POOL = 4;
const PAGE = 200;

interface UserCommand {
  identity: IdentityService;
  caller: IdentityCaller;
  /** Identifiant du compte nommé par --name ; ACCOUNT_NOT_FOUND s'il n'existe pas. */
  accountId(username: string): string;
}

function identityService(ctx: CommandContext, db: Db): IdentityService {
  const { security, log } = loadContextConfig(ctx);
  const clock = { now: () => new Date() };
  const threadPoolSize = Number(process.env['UV_THREADPOOL_SIZE']) || DEFAULT_THREAD_POOL;
  const journal = { write: (line: string) => void ctx.runtime.stderr.write(line) };
  return createIdentityService({
    db,
    recorder: new SqliteAuditLog(db),
    clock,
    newId: createIdGenerator(clock, { bytes: (length: number) => randomBytes(length) }),
    logger: createLogger(log, journal),
    passwords: new PasswordHasher({ threadPoolSize, concurrency: 1 }),
    sessions: { idleTimeoutMs: security.session_idle_timeout, maxLifetimeMs: security.session_max_lifetime },
    mfaRequiredRoles: security.mfa_required_roles,
  });
}

async function withIdentity(ctx: CommandContext, run: (command: UserCommand) => Promise<string>): Promise<number> {
  const db = openDatabase(databasePath(loadContextConfig(ctx).server.data_dir), { create: false });
  try {
    const accountId = (username: string) => {
      const account = findAccountByUsername(db, username);
      if (account === undefined) throw new LockmasterError('ACCOUNT_NOT_FOUND', 'compte inconnu');
      return account.id;
    };
    const caller: IdentityCaller = { kind: 'cli', actor: cliActor() };
    ctx.runtime.stdout.write(`${await run({ identity: identityService(ctx, db), caller, accountId })}\n`);
    return 0;
  } finally {
    db.close();
  }
}

async function readPassword(ctx: CommandContext, username: string): Promise<string> {
  const source = { nonInteractive: false, fileOption: '--password-file', prompt: `Mot de passe de ${username} : ` };
  const file = optionText(ctx, 'password-file');
  const io = { terminal: processTerminal(), output: ctx.runtime.stderr };
  return readAdminPassword(file === undefined ? source : { ...source, file }, io);
}

export async function userAddCommand(ctx: CommandContext): Promise<number> {
  const username = requiredOptionText(ctx, 'name');
  const displayName = optionText(ctx, 'display-name') ?? '';
  const email = optionText(ctx, 'email') ?? '';
  const password = await readPassword(ctx, username);
  return withIdentity(ctx, async ({ identity, caller }) => {
    const { id } = await identity.createAccount(caller, { username, displayName, email, password });
    return `compte créé : ${id} (${username}), sans aucun rôle : l'ajouter à un groupe`;
  });
}

export async function userPasswdCommand(ctx: CommandContext): Promise<number> {
  const username = requiredOptionText(ctx, 'name');
  const password = await readPassword(ctx, username);
  return withIdentity(ctx, async ({ identity, caller, accountId }) => {
    await identity.setPassword(caller, accountId(username), password);
    return `mot de passe changé : ${username} (sessions et jetons d'API révoqués)`;
  });
}

export async function userDisableCommand(ctx: CommandContext): Promise<number> {
  const username = requiredOptionText(ctx, 'name');
  return withIdentity(ctx, async ({ identity, caller, accountId }) => {
    identity.disableAccount(caller, accountId(username));
    return `compte désactivé : ${username} (sessions et jetons d'API révoqués)`;
  });
}

export async function userEnableCommand(ctx: CommandContext): Promise<number> {
  const username = requiredOptionText(ctx, 'name');
  return withIdentity(ctx, async ({ identity, caller, accountId }) => {
    identity.submit(caller, { kind: 'account.enable', accountId: accountId(username) });
    return `compte réactivé : ${username} (avec les rôles de ses groupes)`;
  });
}

export async function userReleaseCommand(ctx: CommandContext): Promise<number> {
  const username = requiredOptionText(ctx, 'name');
  return withIdentity(ctx, async ({ identity, caller, accountId }) => {
    const id = accountId(username);
    const admins = new Set(identity.releaseAccount(caller, id).map((controller) => controller.username));
    const { email } = identity.account(id);
    const address = email === '' ? 'aucune adresse' : `adresse ${email}`;
    return `contrôle levé : ${username} (tenu par ${[...admins].join(', ')}) ; ${address}, à vérifier auprès du titulaire`;
  });
}

function accountLine({ id, username, disabled, authSource, roles }: AccountDetail): string {
  const names = roles.map(({ role, repo }) => (repo === null ? role : `${role}:${repo}`));
  const roleText = names.length === 0 ? '-' : [...new Set(names)].join(',');
  return [id, username, disabled ? 'désactivé' : 'actif', authSource, roleText].join('\t');
}

export async function userListCommand(ctx: CommandContext): Promise<number> {
  return withIdentity(ctx, async ({ identity }) => {
    const lines: string[] = [];
    let after: string | undefined;
    do {
      const { items, nextCursor } = identity.listAccounts({ after, limit: PAGE });
      for (const { id } of items) lines.push(accountLine(identity.account(id)));
      after = nextCursor ?? undefined;
    } while (after !== undefined);
    return lines.length === 0 ? 'aucun compte' : lines.join('\n');
  });
}
