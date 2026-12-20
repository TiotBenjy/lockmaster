import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ensureSignerMasterKey, SIGNER_MASTER_KEY_FILE } from '../../../src/cli/init/signer-master-key.js';
import type { Identity } from '../../../src/cli/privileges.js';
import { generateMasterKeyText } from '../../../src/crypto/master-key.js';
import { signerConfigSchema } from '../../../src/signer/config.js';

// Clé maîtresse du signataire créée par `lockmaster init` en root (ADR-0018). Les tests ne tournent
// pas en root : le superutilisateur est simulé par le compte courant, comme dans SEC-07-init-root.

const me: Identity = { uid: process.getuid?.() ?? 1000, gid: process.getgid?.() ?? 1000 };

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
});

/** Dossier « /etc/lockmaster-signer » de test : 0750, comme celui livré par le paquet. */
function etcDir(): string {
  const root = mkdtempSync(join(tmpdir(), 'lockmaster-signer-key-'));
  cleanups.push(() => rmSync(root, { recursive: true, force: true }));
  const dir = join(root, 'lockmaster-signer');
  mkdirSync(dir, { mode: 0o750 });
  return dir;
}

function errorOf(fn: () => unknown): { code: string; message: string } {
  try {
    fn();
    return { code: 'aucune erreur', message: '' };
  } catch (error) {
    const { code, message } = error as { code?: string; message?: string };
    return { code: code ?? String(error), message: message ?? '' };
  }
}

function codeOf(fn: () => unknown): string {
  return errorOf(fn).code;
}

describe('ensureSignerMasterKey', () => {
  it('a pour chemin par défaut celui de la configuration du signataire', () => {
    expect(SIGNER_MASTER_KEY_FILE).toBe('/etc/lockmaster-signer/master.key');
    expect(signerConfigSchema.parse({}).security.master_key_file).toBe(SIGNER_MASTER_KEY_FILE);
  });

  it('crée la clé en 0400 au nom du superutilisateur, puis la conserve', () => {
    const path = join(etcDir(), 'master.key');
    expect(ensureSignerMasterKey(path, me)).toMatch(/créée/);
    const stat = statSync(path);
    expect(stat.mode & 0o777).toBe(0o400);
    expect(stat.uid).toBe(me.uid);
    expect(stat.gid).toBe(me.gid);
    const key = readFileSync(path, 'utf8');
    expect(key).toMatch(/^[A-Za-z0-9+/]{43}=\n$/);

    expect(ensureSignerMasterKey(path, me)).toMatch(/conservée/);
    expect(readFileSync(path, 'utf8')).toBe(key);
  });

  it("indique le drop-in d'exemple pour chiffrer la clé", () => {
    const path = join(etcDir(), 'master.key');
    expect(ensureSignerMasterKey(path, me)).toContain('signer-master-key-credential.conf');
  });

  it("ne recrée pas de clé en clair quand la clé chiffrée (master.key.cred) l'a remplacée", () => {
    const dir = etcDir();
    writeFileSync(join(dir, 'master.key.cred'), 'chiffré', { mode: 0o600 });
    expect(ensureSignerMasterKey(join(dir, 'master.key'), me)).toMatch(/chiffrée/);
    expect(existsSync(join(dir, 'master.key'))).toBe(false);
  });

  it('refuse un lien symbolique, même vers une clé valide, sans rien créer', () => {
    const dir = etcDir();
    const target = join(dir, 'ailleurs.key');
    writeFileSync(target, generateMasterKeyText(), { mode: 0o400 });
    symlinkSync(target, join(dir, 'master.key'));
    expect(codeOf(() => ensureSignerMasterKey(join(dir, 'master.key'), me))).toBe('SECRET_FILE_NOT_REGULAR');

    const dangling = join(dir, 'pendant.key');
    symlinkSync(join(dir, 'absente.key'), dangling);
    expect(codeOf(() => ensureSignerMasterKey(dangling, me))).toBe('SECRET_FILE_NOT_REGULAR');
    expect(existsSync(join(dir, 'absente.key'))).toBe(false);
  });

  it.each([
    [0o440, 'SECRET_FILE_GROUP'],
    [0o404, 'SECRET_FILE_PERMISSIONS'],
    [0o460, 'SECRET_FILE_PERMISSIONS'],
  ])('refuse une clé existante en mode %o (%s)', (mode, code) => {
    const path = join(etcDir(), 'master.key');
    writeFileSync(path, generateMasterKeyText());
    chmodSync(path, mode);
    expect(codeOf(() => ensureSignerMasterKey(path, me))).toBe(code);
  });

  it("refuse des dossiers parents qui n'appartiennent pas au superutilisateur, sans rien créer", () => {
    const path = join(etcDir(), 'master.key');
    expect(codeOf(() => ensureSignerMasterKey(path, { uid: me.uid + 1, gid: me.gid }))).toBe('KEY_PATH_UNSAFE');
    expect(existsSync(path)).toBe(false);
  });

  // Le contenu n'est jamais lu par l'application (le signataire le valide au démarrage) : seule la taille
  // d'une clé de 32 octets en base64, avec ou sans fin de ligne, est contrôlée.
  it.each([44, 45])('conserve sans la lire une clé existante de %i octets', (size) => {
    const path = join(etcDir(), 'master.key');
    writeFileSync(path, '!'.repeat(size), { mode: 0o400 });
    expect(ensureSignerMasterKey(path, me)).toMatch(/conservée/);
  });

  it.each([0, 12, 43, 46])('refuse une clé existante de %i octets', (size) => {
    const path = join(etcDir(), 'master.key');
    writeFileSync(path, 'A'.repeat(size), { mode: 0o400 });
    expect(codeOf(() => ensureSignerMasterKey(path, me))).toBe('MASTER_KEY_INVALID');
  });

  it('refuse un dossier à la place de la clé', () => {
    const path = join(etcDir(), 'master.key');
    mkdirSync(path, { mode: 0o700 });
    expect(codeOf(() => ensureSignerMasterKey(path, me))).toBe('SECRET_FILE_NOT_REGULAR');
  });

  // Ancien format (avant ADR-0018) : clé de lockmaster-signer en 0400, ou root:lockmaster-signer en 0440.
  // Le propriétaire attendu est injectable : hors root, un fichier d'un autre compte ne se fabrique pas.
  it("refuse une clé dont le propriétaire n'est pas root, et dit comment la corriger", () => {
    const path = join(etcDir(), 'master.key');
    writeFileSync(path, generateMasterKeyText(), { mode: 0o400 });
    const error = errorOf(() => ensureSignerMasterKey(path, me, me.uid + 1));
    expect(error.code).toBe('SECRET_FILE_OWNER');
    expect(error.message).toContain(`chown root:root ${path}`);
    expect(error.message).toContain(`chmod 0400 ${path}`);
  });

  it('refuse une clé lisible par le groupe (ancien format 0440), et dit comment la corriger', () => {
    const path = join(etcDir(), 'master.key');
    writeFileSync(path, generateMasterKeyText(), { mode: 0o440 });
    const error = errorOf(() => ensureSignerMasterKey(path, me));
    expect(error.code).toBe('SECRET_FILE_GROUP');
    expect(error.message).toContain(`chown root:root ${path}`);
    expect(error.message).toContain(`chmod 0400 ${path}`);
  });

  it('refuse un dossier parent modifiable par le groupe, sans rien créer', () => {
    const dir = etcDir();
    chmodSync(dir, 0o770);
    expect(codeOf(() => ensureSignerMasterKey(join(dir, 'master.key'), me))).toBe('KEY_PATH_UNSAFE');
    expect(existsSync(join(dir, 'master.key'))).toBe(false);
  });

  it('refuse un dossier parent qui est un lien, sans rien créer à sa cible', () => {
    const dir = etcDir();
    mkdirSync(join(dir, 'reel'), { mode: 0o750 });
    symlinkSync(join(dir, 'reel'), join(dir, 'lien'));
    expect(codeOf(() => ensureSignerMasterKey(join(dir, 'lien', 'master.key'), me))).toBe('KEY_PATH_UNSAFE');
    expect(existsSync(join(dir, 'reel', 'master.key'))).toBe(false);
  });

  it("ne crée pas le dossier parent s'il manque", () => {
    const dir = etcDir();
    expect(codeOf(() => ensureSignerMasterKey(join(dir, 'absent', 'master.key'), me))).toBe('KEY_PATH_UNSAFE');
    expect(existsSync(join(dir, 'absent'))).toBe(false);
  });
});
