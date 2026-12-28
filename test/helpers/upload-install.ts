import type { PasswordHash } from '#crypto/password.js';
import { databasePath, openDatabase } from '#db/connection.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { addGroupMember, ensureGroupRole, ensureLocalGroup } from '#db/repos/groups.js';
import { cli } from './cli.js';

// Installation de test prête à recevoir des paquets : dépôt deb créé par la CLI, compte `ci` au rôle
// uploader global (par un groupe local, ADR-0010) et jeton d'API créé par la CLI (M3).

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

/** Compte `ci` membre d'un groupe local au rôle uploader global. */
export function grantUploader(dataDir: string): void {
  const db = openDatabase(databasePath(dataDir), { create: false });
  try {
    const now = Date.now();
    const accountId = '01JCI0000000000000000000CI';
    createLocalAccount(db, { id: accountId, username: 'ci', passwordHash: 'scrypt$x' as PasswordHash, now });
    const groupId = ensureLocalGroup(db, { id: '01JCI0000000000000000000GR', name: 'ci', breakGlass: false, now });
    const grant = { id: '01JCI0000000000000000000RL', localGroupId: groupId, role: 'uploader' as const };
    ensureGroupRole(db, { ...grant, repoId: null, createdBy: 'system', now });
    addGroupMember(db, { groupId, accountId, addedBy: 'system', now });
  } finally {
    db.close();
  }
}

/** Jeton d'API du compte `ci`, limité à l'upload dans un dépôt, créé par `lockmaster token create`. */
export async function createUploadToken(config: string, repo: string): Promise<string> {
  const created = await cli([
    ...['token', 'create', '--config', config, '--user', 'ci', '--name', 'CI'],
    ...['--scopes', `pkg:upload:${repo}`, '--expires', '1d'],
  ]);
  const token = /^lkm_[A-Za-z0-9_-]{43}$/m.exec(created.stdout)?.[0];
  if (created.code !== 0 || token === undefined) throw new Error(`token create : ${created.stderr}`);
  return token;
}

/** Attend qu'une condition devienne vraie (sondage toutes les 100 ms). */
export async function waitFor(condition: () => boolean, timeoutMs = 20_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error('condition non atteinte');
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}
