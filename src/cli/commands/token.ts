import { randomBytes } from 'node:crypto';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { createApiToken } from '#auth/api-tokens.js';
import { parseDuration } from '#config/duration.js';
import { databasePath, openDatabase } from '#db/connection.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { type CommandContext, loadContextConfig } from '../context.js';
import { cliActor, optionList, requiredOptionText, usage } from '../options.js';

// `lockmaster token create` (docs/06 §4, M3) : crée un jeton d'API pour un compte existant, avec ses
// portées (`pkg:upload:<dépôt>`...) et une expiration obligatoire. La valeur est affichée une seule fois
// sur la sortie standard ; seule son empreinte est stockée. Les droits réels restent limités par les
// rôles du compte, relus à chaque requête.

function lifetimeOf(ctx: CommandContext): number {
  const text = requiredOptionText(ctx, 'expires');
  try {
    return parseDuration(text);
  } catch {
    throw usage('--expires attend une durée (exemple : 30d, au plus 366d)');
  }
}

export async function tokenCreateCommand(ctx: CommandContext): Promise<number> {
  const input = {
    username: requiredOptionText(ctx, 'user'),
    name: requiredOptionText(ctx, 'name'),
    scopes: optionList(requiredOptionText(ctx, 'scopes'), []),
    lifetimeMs: lifetimeOf(ctx),
  };
  const config = loadContextConfig(ctx);
  const db = openDatabase(databasePath(config.server.data_dir), { create: false });
  try {
    const clock = { now: () => new Date() };
    const deps = {
      recorder: new SqliteAuditLog(db),
      clock,
      newId: createIdGenerator(clock, { bytes: (length: number) => randomBytes(length) }),
      actor: cliActor(),
    };
    const created = tx(db, (t) => createApiToken(t, deps, input));
    const lines = [
      `jeton créé : ${created.id} (${input.name}), expire le ${new Date(created.expiresAt).toISOString()}`,
      'Valeur du jeton, affichée une seule fois : la conserver dans le coffre de secrets de la CI.',
      created.token,
    ];
    ctx.runtime.stdout.write(`${lines.join('\n')}\n`);
    return 0;
  } finally {
    db.close();
  }
}
