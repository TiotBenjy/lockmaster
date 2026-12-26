import { existsSync, lstatSync, mkdirSync } from 'node:fs';
import { systemClock } from '../../app.js';
import { isInsideReally } from '../../config/real-path.js';
import type { Config } from '../../config/schema.js';
import { readSecretFile, type SecretFileOptions } from '../../config/secret-file.js';
import { generateMasterKeyText, parseMasterKey } from '../../crypto/master-key.js';
import { databasePath, markInitialized, openDatabase } from '../../db/connection.js';
import { migrateDatabase } from '../../db/migrations.js';
import { LockmasterError } from '../../domain/errors.js';
import type { Clock } from '../../domain/ports.js';
import type { SignerClient } from '../../signer-client/client.js';
import { writeNewFile } from '../../system/files.js';
import { type SystemAccounts, systemAccounts } from '../accounts.js';
import { type CommandContext, loadContextConfig } from '../context.js';
import { checkRootOwnedAncestors, unsafeInRoot } from '../init/ancestors.js';
import { DEFAULT_ADMIN_USERNAME, ensureAuditKeyAndAdmin } from '../init/audit-and-admin.js';
import { ensureSignerMasterKey, SIGNER_MASTER_KEY_FILE } from '../init/signer-master-key.js';
import { type Identity, type Privileges, processPrivileges } from '../privileges.js';
import { type HiddenInput, processTerminal, readAdminPassword } from '../prompt.js';

// `lockmaster init` : clé maîtresse de l'application, base initialisée, puis clé d'audit et admin de
// secours (src/cli/init/audit-and-admin.ts, M2). Idempotent :
// ne remplace jamais une clé ni une base existante. Lancé en root (paquets) : clés maîtresses de
// l'application et du signataire en root:root 0400, que systemd transmet à chaque service
// (LoadCredential=, SEC-29, ADR-0018) ; la base est créée sous l'identité du service
// (src/cli/privileges.ts), jamais en root.
// Le signataire s'initialise au démarrage de son service (ADR-0018) : son socket est activé avant init.

const SERVICE_ACCOUNT = 'lockmaster';
const CREDENTIAL_HINT =
  'clé transmise au service par systemd (LoadCredential) ; pour la chiffrer avec systemd-creds : ' +
  '/usr/share/doc/lockmaster/examples/master-key-credential.conf';
const DATABASE_FILES = ['', '-wal', '-shm', '-journal'];

export interface InitDeps {
  accounts: SystemAccounts;
  privileges: Privileges;
  clock?: Clock;
  /** Clé maîtresse du signataire : chemin fixe en production, injecté par les tests (aucune option CLI). */
  signerMasterKeyFile?: string;
  /** Terminal de saisie du mot de passe (tests) ; le terminal du processus par défaut. */
  terminal?: HiddenInput;
  /** Client du signataire (tests) ; celui du socket configuré par défaut. */
  signer?: SignerClient;
}

/** En root : identités en jeu. Hors root : l'init travaille sous le compte courant. */
interface RootMode {
  privileges: Privileges;
  service: Identity;
}

function unsafe(path: string, reason: string): LockmasterError {
  return unsafeInRoot('DATA_DIR_UNSAFE', path, reason);
}

function ensureMasterKey(config: Config, root: RootMode | undefined): string {
  const path = config.security.master_key_file;
  if (existsSync(path)) {
    const options: SecretFileOptions = root
      ? {
          allowedUids: [root.privileges.superuser.uid],
          // root:root 0400, ou root:lockmaster 0440 (versions antérieures à LoadCredential).
          allowedGids: [root.privileges.superuser.gid, root.service.gid],
        }
      : {};
    parseMasterKey(readSecretFile(path, options));
    return `clé maîtresse existante conservée : ${path}`;
  }
  // Revérifiée juste avant la création : jamais sous data_dir, même à travers un lien.
  if (isInsideReally(config.server.data_dir, path)) {
    throw new LockmasterError('CONFIG_INVALID', 'security.master_key_file ne doit pas se trouver sous server.data_dir');
  }
  writeNewFile(path, generateMasterKeyText(), 0o400, root?.privileges.superuser);
  return root ? `clé maîtresse créée : ${path}\n${CREDENTIAL_HINT}` : `clé maîtresse créée : ${path}`;
}

function ensureDataDir(dir: string, root: RootMode | undefined): void {
  // En root, aucun dossier parent ne doit permettre au compte du service d'orienter la création.
  if (root) checkRootOwnedAncestors(dir, root.privileges.superuser, 'DATA_DIR_UNSAFE');
  if (!existsSync(dir) && !isLink(dir)) {
    if (root) {
      // Dernier segment seulement, propriétaire posé sur le dossier ouvert sans suivre de lien.
      mkdirSync(dir, { mode: 0o750 });
      root.privileges.chownDirectory(dir, root.service);
    } else {
      mkdirSync(dir, { recursive: true, mode: 0o750 });
    }
    return;
  }
  const stat = lstatSync(dir);
  if (!stat.isDirectory()) throw new LockmasterError('DATA_DIR_INVALID', `${dir} n'est pas un dossier`);
  if (!root) return;
  if (stat.uid !== root.service.uid)
    throw unsafe(dir, `propriétaire ${stat.uid}, attendu le compte ${SERVICE_ACCOUNT}`);
  if ((stat.mode & 0o022) !== 0) throw unsafe(dir, 'modifiable par le groupe ou par « others »');
}

function isLink(path: string): boolean {
  try {
    return lstatSync(path).isSymbolicLink();
  } catch {
    return false;
  }
}

function ensureDatabase(config: Config, root: RootMode | undefined, clock: Clock): string[] {
  const path = databasePath(config.server.data_dir);
  for (const suffix of DATABASE_FILES) {
    if (isLink(`${path}${suffix}`)) throw unsafe(`${path}${suffix}`, 'lien symbolique inattendu');
  }
  const existed = existsSync(path);
  const create = () => {
    const db = openDatabase(path, { create: true });
    try {
      markInitialized(db);
      return migrateDatabase(db, clock.now().getTime());
    } finally {
      db.close();
    }
  };
  const applied = root ? root.privileges.asService(root.service, create) : create();
  return [
    existed ? `base existante conservée : ${path}` : `base créée : ${path}`,
    ...applied.map((name) => `migration appliquée : ${name}`),
  ];
}

export async function initCommand(
  ctx: CommandContext,
  deps: InitDeps = { accounts: systemAccounts(), privileges: processPrivileges() },
): Promise<number> {
  const config = loadContextConfig(ctx);
  const passwordFile = ctx.options['admin-password-file'];
  const username = ctx.options['admin-username'];
  const source = {
    nonInteractive: ctx.options['non-interactive'] === true,
    ...(typeof passwordFile === 'string' ? { file: passwordFile } : {}),
  };
  const io = { terminal: deps.terminal ?? processTerminal(), output: ctx.runtime.stderr };
  // Un fichier de mot de passe est contrôlé avant tout effet. Chaque étape suivante contrôle puis agit,
  // et ne remplace rien d'existant : après un refus, une relance reprend là où l'init s'est arrêtée.
  const presetPassword = source.file === undefined ? undefined : await readAdminPassword(source, io);
  const root: RootMode | undefined =
    ctx.runtime.uid === 0
      ? {
          privileges: deps.privileges,
          service: deps.accounts.userIds(SERVICE_ACCOUNT),
        }
      : undefined;
  const clock = deps.clock ?? systemClock;
  const lines = [ensureMasterKey(config, root)];
  if (root) {
    lines.push(ensureSignerMasterKey(deps.signerMasterKeyFile ?? SIGNER_MASTER_KEY_FILE, root.privileges.superuser));
  }
  ensureDataDir(config.server.data_dir, root);
  lines.push(...ensureDatabase(config, root, clock));
  ctx.runtime.stdout.write(`${lines.join('\n')}\n`);
  const final = await ensureAuditKeyAndAdmin({
    config,
    clock,
    asService: (fn) => (root ? root.privileges.asService(root.service, fn) : fn()),
    password: source,
    ...(presetPassword === undefined ? {} : { presetPassword }),
    username: typeof username === 'string' ? username : DEFAULT_ADMIN_USERNAME,
    io,
    logOutput: ctx.runtime.stderr,
    ...(deps.signer === undefined ? {} : { signer: deps.signer }),
  });
  ctx.runtime.stdout.write(`${final.join('\n')}\nInitialisation terminée.\n`);
  return 0;
}
