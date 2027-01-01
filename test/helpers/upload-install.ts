import type { PasswordHash } from '#crypto/password.js';
import { databasePath, openDatabase } from '#db/connection.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { addGroupMember, ensureGroupRole, ensureLocalGroup } from '#db/repos/groups.js';
import { findPackageById } from '#db/repos/packages.js';
import type { PackageState } from '#db/repos/packages.types.js';
import type { Role } from '#db/schema.js';
import { createIdGenerator } from '#domain/id.js';
import { FakeRandom } from '#test/fakes/random.js';
import { cli } from './cli.js';

// Installation de test prête à recevoir des paquets : dépôt deb créé par la CLI, comptes au rôle global
// voulu (par un groupe local, ADR-0010 : `ci` uploader, relecteur maintainer) et jetons d'API créés par la CLI.

export interface DebRepository {
  /** Clé publique du dépôt en armure, telle que `repo create` l'affiche. */
  publicKey: string;
}

export async function createDebRepository(config: string, name: string): Promise<DebRepository> {
  const created = await cli([
    ...['repo', 'create', '--config', config, '--name', name, '--format', 'deb'],
    ...['--distro', 'debian-12', '--codename', 'bookworm', '--arch', 'amd64'],
    ...['--channels', 'stable', '--allowed-names', 'acme-*'],
  ]);
  if (created.code !== 0) throw new Error(`repo create : ${created.stderr}`);
  const block = /-----BEGIN PGP PUBLIC KEY BLOCK-----[\s\S]+?-----END PGP PUBLIC KEY BLOCK-----/.exec(created.stdout);
  if (block === null) throw new Error('clé publique absente de la sortie de repo create');
  return { publicKey: block[0] };
}

/** Compte local membre d'un groupe local du même nom, au rôle global donné. */
export function grantRole(dataDir: string, username: string, role: Role): void {
  const db = openDatabase(databasePath(dataDir), { create: false });
  try {
    const now = Date.now();
    const newId = createIdGenerator({ now: () => new Date(now) }, new FakeRandom(`compte-${username}`));
    const accountId = newId();
    createLocalAccount(db, { id: accountId, username, passwordHash: 'scrypt$x' as PasswordHash, now });
    const groupId = ensureLocalGroup(db, { id: newId(), name: username, breakGlass: false, now });
    ensureGroupRole(db, { id: newId(), localGroupId: groupId, role, repoId: null, createdBy: 'system', now });
    addGroupMember(db, { groupId, accountId, addedBy: 'system', now });
  } finally {
    db.close();
  }
}

/** Compte `ci` au rôle uploader global. */
export function grantUploader(dataDir: string): void {
  grantRole(dataDir, 'ci', 'uploader');
}

/** Jeton d'API d'un compte, aux portées données, créé par `lockmaster token create`. */
export async function createToken(config: string, username: string, scopes: readonly string[]): Promise<string> {
  const created = await cli([
    ...['token', 'create', '--config', config, '--user', username, '--name', 'CI'],
    ...['--scopes', scopes.join(','), '--expires', '1d'],
  ]);
  const token = /^lkm_[A-Za-z0-9_-]{43}$/m.exec(created.stdout)?.[0];
  if (created.code !== 0 || token === undefined) throw new Error(`token create : ${created.stderr}`);
  return token;
}

/** Jeton d'API du compte `ci`, limité à l'upload dans un dépôt. */
export async function createUploadToken(config: string, repo: string): Promise<string> {
  return createToken(config, 'ci', [`pkg:upload:${repo}`]);
}

/** État d'un paquet lu dans la base de l'installation : la route GET /api/v1/packages/:id n'existe pas encore. */
export function packageState(dataDir: string, packageId: string): PackageState | undefined {
  const db = openDatabase(databasePath(dataDir), { create: false });
  try {
    return findPackageById(db, packageId)?.state;
  } finally {
    db.close();
  }
}

/** Attend qu'une condition devienne vraie (sondage toutes les 100 ms). */
export async function waitFor(condition: () => boolean, timeoutMs = 20_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error('condition non atteinte');
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}
