import { randomBytes } from 'node:crypto';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { databasePath, openDatabase } from '#db/connection.js';
import { createIdGenerator } from '#domain/id.js';
import { requestPublish } from '#publish/requests.js';
import type { PublishSelection } from '#publish/requests.types.js';
import { type CommandContext, loadContextConfig } from '../context.js';
import { cliActor, optionText, usage } from '../options.js';

// `lockmaster publish --all | --repo R [--channel C] [--target T]` (docs/06 §4, M3). La commande met des
// jobs en file, que `serve` exécute : seul `serve` publie, sous ses verrous (ADR-0003). Avec --target, les
// canaux choisis sont renvoyés tels qu'ils ont été signés vers cette seule cible (resynchronisation).

function selectionOf(ctx: CommandContext): PublishSelection {
  const all = ctx.options['all'] === true;
  const repo = optionText(ctx, 'repo') ?? null;
  const channel = optionText(ctx, 'channel') ?? null;
  const target = optionText(ctx, 'target') ?? null;
  if (all && repo !== null) throw usage('--all et --repo sont exclusifs');
  if (!all && repo === null) throw usage('--all ou --repo est obligatoire');
  if (repo === null && channel !== null) throw usage('--channel demande --repo');
  return { repo, channel, target };
}

export async function publishCommand(ctx: CommandContext): Promise<number> {
  const selection = selectionOf(ctx);
  const config = loadContextConfig(ctx);
  const targetNames = config.publish.targets.map((target) => target.name);
  const db = openDatabase(databasePath(config.server.data_dir), { create: false });
  try {
    const clock = { now: () => new Date() };
    const context = {
      actor: cliActor(),
      ip: null,
      now: Date.now(),
      newId: createIdGenerator(clock, { bytes: (length: number) => randomBytes(length) }),
    };
    const queued = requestPublish(db, new SqliteAuditLog(db), targetNames, selection, context);
    ctx.runtime.stdout.write(
      `${queued} job(s) mis en file ; serve les exécute (lockmaster targets list pour suivre)\n`,
    );
    return 0;
  } finally {
    db.close();
  }
}
