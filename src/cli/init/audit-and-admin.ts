import { randomBytes } from 'node:crypto';
import { type AuditKeyResult, ensureAuditKey } from '../../audit/audit-key.js';
import { SqliteAuditLog } from '../../audit/sqlite-audit-log.js';
import {
  BREAK_GLASS_GROUP,
  type BreakGlassResult,
  checkBreakGlassUsername,
  ensureBreakGlassAdmin,
  INIT_ACTOR,
} from '../../auth/bootstrap.js';
import type { Config } from '../../config/schema.js';
import { PasswordHasher } from '../../crypto/password.js';
import { type Db, databasePath, openDatabase } from '../../db/connection.js';
import { breakGlassMembers } from '../../db/repos/groups.js';
import { type Tx, tx } from '../../db/tx.js';
import { LockmasterError } from '../../domain/errors.js';
import { createIdGenerator } from '../../domain/id.js';
import type { Clock } from '../../domain/ports.js';
import { createLogger } from '../../log.js';
import { createSignerClient, type SignerClient } from '../../signer-client/client.js';
import type { Output } from '../context.js';
import { type AdminPasswordSource, type PromptIo, readAdminPassword } from '../prompt.js';

// Fin de `lockmaster init` (M2, ADR-0018, docs/06 §4), une fois la base créée et migrée :
// - le signataire doit répondre (socket activé avant init) : sinon échec, relance possible ;
// - clé d'audit dédiée (SEC-21) générée par le signataire ; son certificat de révocation n'est écrit
//   qu'une fois, sur la sortie standard, jamais dans un journal ni en base (SEC-06) ;
// - admin de secours local du groupe admins-secours (ADR-0010), demandé seulement s'il n'existe pas.
// Nom et mot de passe de l'admin sont obtenus avant tout appel au signataire, et le certificat est écrit
// dès la génération de la clé : un refus de l'admin ne fait jamais perdre le certificat.
// En root, chaque accès à la base se fait sous l'identité du service (src/cli/privileges.ts) ; les
// échanges avec le signataire, asynchrones, se font hors de ce changement d'identité.

export const DEFAULT_ADMIN_USERNAME = 'admin';
const DEFAULT_THREAD_POOL = 4;

export interface AuditAndAdminInput {
  config: Config;
  clock: Clock;
  /** Exécute un accès synchrone à la base sous l'identité du service (identité courante hors root). */
  asService: <T>(fn: () => T) => T;
  password: AdminPasswordSource;
  /** Mot de passe déjà lu et vérifié (fichier, contrôlé avant tout effet). */
  presetPassword?: string;
  username: string;
  io: PromptIo;
  /** Sortie standard : lignes de compte rendu et certificat de révocation. */
  output: Output;
  /** Journaux des services appelés (JSON pino) : sortie d'erreur, jamais la sortie standard. */
  logOutput: Output;
  signer?: SignerClient;
}

export interface SignerWait {
  /** Fenêtre d'attente totale (ms). */
  windowMs: number;
  now: () => number;
  sleep: (ms: number) => Promise<void>;
}

const RETRY_MS = 250;
/** Plafond de l'attente : un signataire qui démarre répond en quelques secondes. */
const MAX_WAIT_MS = 10_000;

/**
 * Le signataire peut démarrer juste avant init (compose up -d signer) : ping relancé toutes les 250 ms
 * dans la fenêtre, puis SIGNER_UNAVAILABLE. Une erreur du socket compte comme une absence de réponse.
 */
export async function waitForSigner(
  signer: Pick<SignerClient, 'ping'>,
  wait: SignerWait,
  socket = 'le socket configuré',
): Promise<void> {
  const deadline = wait.now() + wait.windowMs;
  for (;;) {
    if (await signer.ping().catch(() => false)) return;
    if (wait.now() + RETRY_MS > deadline) break;
    await wait.sleep(RETRY_MS);
  }
  throw new LockmasterError(
    'SIGNER_UNAVAILABLE',
    `signataire injoignable sur ${socket} : activer lockmaster-signer.socket (paquets) ou démarrer le ` +
      'service signer (conteneurs), puis relancer lockmaster init',
  );
}

function reachableSigner(config: Config, signer: SignerClient): Promise<void> {
  return waitForSigner(
    signer,
    {
      windowMs: Math.min(config.signer.timeout, MAX_WAIT_MS),
      now: () => Date.now(),
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    },
    config.signer.socket,
  );
}

function auditKeyLines(result: AuditKeyResult): string[] {
  const id = `${result.key.id} (${result.key.fingerprint})`;
  if (result.outcome === 'existing') return [`clé d'audit existante conservée : ${id}`];
  if (result.outcome === 'adopted') {
    return [
      `clé d'audit adoptée : ${id}`,
      'ATTENTION : son certificat de révocation, remis une seule fois à sa création, est perdu ; ' +
        "prévoir une rotation de la clé d'audit",
    ];
  }
  return [
    `clé d'audit créée : ${id}`,
    "Certificat de révocation de la clé d'audit, affiché une seule fois : le conserver hors ligne (SEC-06).",
    result.revocationCertificate.trimEnd(),
  ];
}

function adminLines(result: BreakGlassResult): string[] {
  if (!result.changed) return [`admin de secours existant : ${result.account.username}`];
  return [
    `admin de secours créé : ${result.account.username} (groupe ${BREAK_GLASS_GROUP}, rôle admin)`,
    'inscription MFA imposée à sa première connexion',
  ];
}

/** Premier admin de secours local actif, ou undefined s'il faut le créer. */
function existingAdmin(input: AuditAndAdminInput, db: Db): string | undefined {
  const holders = input.asService(() => breakGlassMembers(db)).filter((member) => member.authSource === 'local');
  return holders[0]?.username;
}

async function createAdmin(
  input: AuditAndAdminInput,
  db: Db,
  recorder: SqliteAuditLog,
  password: string,
): Promise<string[]> {
  const threadPoolSize = Number(process.env['UV_THREADPOOL_SIZE']) || DEFAULT_THREAD_POOL;
  const passwords = new PasswordHasher({ threadPoolSize, concurrency: 1 });
  const passwordHash = await passwords.hash(password);
  const deps = {
    audit: recorder,
    clock: input.clock,
    newId: createIdGenerator(input.clock, { bytes: (length: number) => randomBytes(length) }),
    passwords,
  };
  const result = input.asService(() =>
    tx(db, (t: Tx) => ensureBreakGlassAdmin(t, deps, { username: input.username, passwordHash, actor: INIT_ACTOR })),
  );
  return adminLines(result);
}

export async function ensureAuditKeyAndAdmin(input: AuditAndAdminInput): Promise<void> {
  const { config, clock } = input;
  checkBreakGlassUsername(input.username);
  const db = input.asService(() => openDatabase(databasePath(config.server.data_dir), { create: false }));
  try {
    const admin = existingAdmin(input, db);
    const password =
      admin === undefined ? (input.presetPassword ?? (await readAdminPassword(input.password, input.io))) : undefined;
    const signer =
      input.signer ?? createSignerClient({ socketPath: config.signer.socket, timeoutMs: config.signer.timeout });
    await reachableSigner(config, signer);
    const recorder = new SqliteAuditLog(db);
    const key = await ensureAuditKey({
      signer,
      recorder,
      transaction: (fn) => input.asService(() => tx(db, fn)),
      clock,
      actor: INIT_ACTOR,
      logger: createLogger(config.log, input.logOutput),
    });
    input.output.write(`${auditKeyLines(key).join('\n')}\n`);
    const lines =
      password === undefined
        ? [`admin de secours existant : ${admin}`]
        : await createAdmin(input, db, recorder, password);
    input.output.write(`${lines.join('\n')}\n`);
  } finally {
    input.asService(() => db.close());
  }
}
