import { join } from 'node:path';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { type Db, databasePath, openDatabase } from '#db/connection.js';
import { tx } from '#db/tx.js';
import { createLogger } from '#log';
import { createHttpProbe } from '#publish/http-probe.js';
import { targetsOverview } from '#publish/targets-overview.js';
import type { ChannelOnTarget } from '#publish/targets-overview.types.js';
import { verifyTarget } from '#publish/verify.js';
import type { TargetCheck } from '#publish/verify.types.js';
import { type CommandContext, loadContextConfig } from '../context.js';
import { cliActor, usage } from '../options.js';
import { publishTargets, targetEndpoints } from '../targets.js';

// `lockmaster targets list | check [T]` (docs/06 §4, M3). list : génération servie par canal, dernière
// vérification HTTP et dernier échec, lus en base. check : vérification immédiate d'une cible ou de toutes
// (état, liens, zone privée, InRelease servi par nginx), sortie 1 si un écart est constaté. check ne prend
// pas les verrous de `serve` : pendant une publication, un lien en cours de bascule peut être signalé.

const PROBE = { timeoutMs: 10_000, maxBytes: 16 * 1024 * 1024 };

function withDatabase<T>(ctx: CommandContext, action: (db: Db, config: ReturnType<typeof loadContextConfig>) => T): T {
  const config = loadContextConfig(ctx);
  const db = openDatabase(databasePath(config.server.data_dir), { create: false });
  try {
    return action(db, config);
  } finally {
    db.close();
  }
}

function describeChannel(channel: ChannelOnTarget): string {
  const active = channel.activeGeneration === null ? 'aucune génération' : `génération ${channel.activeGeneration}`;
  const verified =
    channel.verifiedAt === null ? 'jamais vérifiée' : `vérifiée le ${new Date(channel.verifiedAt).toISOString()}`;
  let line = `  ${channel.repo}/${channel.channel}\t${active}\t${verified}`;
  if (channel.failedGeneration !== null)
    line += `\téchec de la génération ${channel.failedGeneration} (${channel.error})`;
  return line;
}

export async function targetsListCommand(ctx: CommandContext): Promise<number> {
  const text = withDatabase(ctx, (db, config) => {
    const overview = targetsOverview(db, targetEndpoints(config.publish.targets));
    if (overview.length === 0) return 'aucune cible de publication configurée\n';
    const lines = overview.flatMap((target) => [
      `${target.name}\t${target.kind}\t${target.publicUrl}${target.verify ? '' : '\t(sans vérification HTTP)'}`,
      ...target.channels.map(describeChannel),
    ]);
    return `${lines.join('\n')}\n`;
  });
  ctx.runtime.stdout.write(text);
  return 0;
}

function describeCheck(check: TargetCheck): string[] {
  if (check.problems.length === 0) {
    return [`${check.target}\tconforme (${check.verifiedChannels} canal(aux) vérifié(s) par HTTP)`];
  }
  return [
    `${check.target}\t${check.problems.length} écart(s)`,
    ...check.problems.map((problem) => `  ${problem.kind}${problem.path === null ? '' : `\t${problem.path}`}`),
  ];
}

export async function targetsCheckCommand(ctx: CommandContext): Promise<number> {
  const config = loadContextConfig(ctx);
  const targets = publishTargets(config.publish.targets);
  const endpoints = targetEndpoints(config.publish.targets);
  const wanted = ctx.operand;
  let selected = targets;
  if (wanted !== undefined) selected = targets.filter((target) => target.name === wanted);
  if (selected.length === 0) throw usage(`cible inconnue ou aucune cible configurée : ${wanted ?? ''}`);
  const db = openDatabase(databasePath(config.server.data_dir), { create: false });
  try {
    const deps = {
      db,
      transaction: <T>(fn: Parameters<typeof tx<T>>[1]) => tx(db, fn),
      recorder: new SqliteAuditLog(db),
      clock: { now: () => new Date() },
      logger: createLogger(config.log, ctx.runtime.stderr),
      stagingDir: join(config.server.data_dir, 'staging'),
      probe: createHttpProbe(PROBE),
      actor: cliActor(),
    };
    const checks: TargetCheck[] = [];
    for (const target of selected) {
      const endpoint = endpoints.find((candidate) => candidate.name === target.name);
      if (endpoint !== undefined) checks.push(await verifyTarget(deps, target, endpoint));
    }
    ctx.runtime.stdout.write(`${checks.flatMap(describeCheck).join('\n')}\n`);
    const hasProblems = checks.some((check) => check.problems.length > 0);
    return hasProblems ? 1 : 0;
  } finally {
    db.close();
  }
}
