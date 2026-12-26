import { randomBytes } from 'node:crypto';
import { userInfo } from 'node:os';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { type Db, databasePath, openDatabase } from '#db/connection.js';
import { listChannels, listRepositories } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { createIdGenerator } from '#domain/id.js';
import { defaultOriginLabel, type RepositoryDefinition } from '#domain/repository.js';
import { createLogger } from '#log';
import { createRepository } from '#repos/create.js';
import { createSignerClient } from '#signer-client/client.js';
import { type CommandContext, loadContextConfig } from '../context.js';

// `lockmaster repo create` et `lockmaster repo list` (docs/06 §4, M3). create fait générer la clé du dépôt
// par le signataire (SEC-05) et affiche une seule fois son certificat de révocation (SEC-06) sur la sortie
// standard. Les dépôts sont publics par défaut jusqu'à M6 (identifiants clients et htpasswd), `--private`
// les rend privés : nginx refuse alors tout accès tant qu'aucun htpasswd n'est publié (fail closed).

const FORMATS = ['deb', 'rpm', 'apk'] as const;
const ALGORITHMS = ['rsa4096', 'ed25519'] as const;

const usage = (message: string) => new LockmasterError('CLI_USAGE', message);

function text(ctx: CommandContext, name: string): string | undefined {
  const value = ctx.options[name];
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || value === '') throw usage(`--${name} attend une valeur`);
  return value;
}

function requiredText(ctx: CommandContext, name: string): string {
  const value = text(ctx, name);
  if (value === undefined) throw usage(`--${name} est obligatoire`);
  return value;
}

const csv = (value: string | undefined, fallback: string[]): string[] =>
  value === undefined ? fallback : value.split(',').map((item) => item.trim());

function oneOf<T extends string>(value: string | undefined, allowed: readonly T[], name: string): T | undefined {
  if (value === undefined) return undefined;
  if (!(allowed as readonly string[]).includes(value)) throw usage(`--${name} : ${allowed.join(', ')}`);
  return value as T;
}

/** Acteur de l'audit : `cli:<utilisateur système>` (docs/06 §4). */
export function cliActor(): string {
  const name = userInfo().username;
  return /^[A-Za-z0-9._-]{1,64}$/.test(name) ? `cli:${name}` : `cli:uid-${process.getuid?.() ?? 'inconnu'}`;
}

function definitionOf(ctx: CommandContext): RepositoryDefinition & { keyAlgorithm?: 'rsa4096' | 'ed25519' } {
  const name = requiredText(ctx, 'name');
  const format = oneOf(requiredText(ctx, 'format'), FORMATS, 'format') ?? 'deb';
  const algorithm = oneOf(text(ctx, 'key-algorithm'), ALGORITHMS, 'key-algorithm');
  return {
    name,
    format,
    distro: requiredText(ctx, 'distro'),
    codename: text(ctx, 'codename') ?? null,
    components: csv(text(ctx, 'components'), ['main']),
    archs: csv(requiredText(ctx, 'arch'), []),
    channels: csv(text(ctx, 'channels'), ['stable']),
    originLabel: text(ctx, 'origin-label') ?? defaultOriginLabel(name),
    allowedNames: csv(text(ctx, 'allowed-names'), []),
    public: ctx.options['private'] !== true,
    ...(algorithm === undefined ? {} : { keyAlgorithm: algorithm }),
  };
}

function openAppDatabase(ctx: CommandContext): { db: Db; config: ReturnType<typeof loadContextConfig> } {
  const config = loadContextConfig(ctx);
  return { db: openDatabase(databasePath(config.server.data_dir), { create: false }), config };
}

export async function repoCreateCommand(ctx: CommandContext): Promise<number> {
  const input = definitionOf(ctx);
  const { db, config } = openAppDatabase(ctx);
  try {
    const clock = { now: () => new Date() };
    const created = await createRepository(
      {
        signer: createSignerClient({ socketPath: config.signer.socket, timeoutMs: config.signer.timeout }),
        recorder: new SqliteAuditLog(db),
        transaction: (fn) => tx(db, fn),
        clock,
        newId: createIdGenerator(clock, { bytes: (length) => randomBytes(length) }),
        actor: cliActor(),
        logger: createLogger(config.log, ctx.runtime.stderr),
      },
      input,
    );
    const lines = [
      `dépôt créé : ${created.name} (${input.format}, canaux ${input.channels.join(', ')}, ${input.public ? 'public' : 'privé'})`,
      `clé du dépôt : ${created.keyId}, empreinte ${created.fingerprint}`,
      'Installer cette clé publique sur les clients hors bande (gestion de configuration), jamais depuis le serveur de dépôt (SEC-03) :',
      created.publicKey.trimEnd(),
    ];
    if (created.revocationCertificate !== undefined) {
      lines.push(
        'Certificat de révocation de la clé du dépôt, affiché une seule fois : le conserver hors ligne (SEC-06).',
        created.revocationCertificate.trimEnd(),
      );
    } else if (input.format !== 'apk') {
      lines.push(
        'ATTENTION : clé adoptée après une création interrompue ; son certificat de révocation, remis une seule fois, est perdu : prévoir une rotation',
      );
    }
    if (input.allowedNames.length === 0) {
      lines.push('AVERTISSEMENT : aucun motif de nom (--allowed-names) : ce dépôt refusera tout upload');
    }
    ctx.runtime.stdout.write(`${lines.join('\n')}\n`);
    return 0;
  } finally {
    db.close();
  }
}

export async function repoListCommand(ctx: CommandContext): Promise<number> {
  const { db } = openAppDatabase(ctx);
  try {
    const lines = listRepositories(db).map((repo) => {
      const channels = listChannels(db, repo.id)
        .map((channel) => `${channel.name}${channel.currentGeneration === null ? '' : `@${channel.currentGeneration}`}`)
        .join(',');
      const key = repo.signingKey === null ? 'sans clé' : repo.signingKey.fingerprint;
      return `${repo.name}\t${repo.format}\t${repo.public ? 'public' : 'privé'}\t${channels}\t${key}`;
    });
    ctx.runtime.stdout.write(lines.length === 0 ? 'aucun dépôt\n' : `${lines.join('\n')}\n`);
    return 0;
  } finally {
    db.close();
  }
}
