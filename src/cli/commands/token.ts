import { randomBytes } from 'node:crypto';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { createApiToken, revokeToken } from '#auth/api-tokens.js';
import { parseDuration } from '#config/duration.js';
import { type Db, databasePath, openDatabase } from '#db/connection.js';
import { listApiTokens } from '#db/repos/api-tokens.js';
import type { ApiTokenSummary } from '#db/repos/api-tokens.types.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { type CommandContext, loadContextConfig } from '../context.js';
import { cliActor, optionList, optionText, requiredOptionText, usage } from '../options.js';

// `lockmaster token create|list|revoke` (docs/06 §4, M3). create : jeton d'API pour un compte existant,
// avec ses portées (`pkg:upload:<dépôt>`...) et une expiration obligatoire ; la valeur est affichée une
// seule fois sur la sortie standard, seule son empreinte est stockée. Les droits réels restent limités
// par les rôles du compte, relus à chaque requête. list : jamais d'empreinte ni de valeur. revoke : effet
// immédiat, audité.

function lifetimeOf(ctx: CommandContext): number {
  const text = requiredOptionText(ctx, 'expires');
  try {
    return parseDuration(text);
  } catch {
    throw usage('--expires attend une durée (exemple : 30d, au plus 366d)');
  }
}

async function withDatabase(ctx: CommandContext, action: (db: Db) => void): Promise<number> {
  const config = loadContextConfig(ctx);
  const db = openDatabase(databasePath(config.server.data_dir), { create: false });
  try {
    action(db);
    return 0;
  } finally {
    db.close();
  }
}

function administrationDeps(db: Db) {
  const clock = { now: () => new Date() };
  return {
    recorder: new SqliteAuditLog(db),
    clock,
    newId: createIdGenerator(clock, { bytes: (length: number) => randomBytes(length) }),
    actor: cliActor(),
  };
}

export async function tokenCreateCommand(ctx: CommandContext): Promise<number> {
  const input = {
    username: requiredOptionText(ctx, 'user'),
    name: requiredOptionText(ctx, 'name'),
    scopes: optionList(requiredOptionText(ctx, 'scopes'), []),
    lifetimeMs: lifetimeOf(ctx),
  };
  return withDatabase(ctx, (db) => {
    const deps = administrationDeps(db);
    const created = tx(db, (t) => createApiToken(t, deps, input));
    const lines = [
      `jeton créé : ${created.id} (${input.name}), expire le ${new Date(created.expiresAt).toISOString()}`,
      'Valeur du jeton, affichée une seule fois : la conserver dans le coffre de secrets de la CI.',
      created.token,
    ];
    ctx.runtime.stdout.write(`${lines.join('\n')}\n`);
  });
}

function dateOrDash(at: number | null): string {
  if (at === null) return '-';
  return new Date(at).toISOString();
}

function tokenStatus(token: ApiTokenSummary, now: number): string {
  if (token.revokedAt !== null) return 'révoqué';
  if (token.expiresAt <= now) return 'expiré';
  return 'actif';
}

function tokenLine(token: ApiTokenSummary, now: number): string {
  const columns = [
    token.id,
    token.prefix,
    token.username,
    token.name,
    tokenStatus(token, now),
    token.scopes.join(','),
    `expire ${dateOrDash(token.expiresAt)}`,
    `dernier usage ${dateOrDash(token.lastUsedAt)}`,
  ];
  return columns.join('\t');
}

export async function tokenListCommand(ctx: CommandContext): Promise<number> {
  const username = optionText(ctx, 'user');
  return withDatabase(ctx, (db) => {
    const now = Date.now();
    const lines = listApiTokens(db, username).map((token) => tokenLine(token, now));
    if (lines.length === 0) lines.push('aucun jeton');
    ctx.runtime.stdout.write(`${lines.join('\n')}\n`);
  });
}

export async function tokenRevokeCommand(ctx: CommandContext): Promise<number> {
  const tokenId = requiredOptionText(ctx, 'id');
  return withDatabase(ctx, (db) => {
    const deps = administrationDeps(db);
    tx(db, (t) => revokeToken(t, deps, tokenId));
    ctx.runtime.stdout.write(`jeton révoqué : ${tokenId}\n`);
  });
}
