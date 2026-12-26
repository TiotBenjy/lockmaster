import { chmodSync, existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { SystemAccounts } from '#cli/accounts.js';
import { type InitDeps, initCommand } from '#cli/commands/init.js';
import type { CommandContext } from '#cli/context.js';
import { runCli } from '#cli/index.js';
import type { Identity, Privileges } from '#cli/privileges.js';
import { generateMasterKeyText } from '#crypto/master-key.js';
import { freePort, installation } from '#test/helpers/cli.js';
import { readyForInit } from '#test/helpers/init.js';
import { statAndRead } from '#test/helpers/read-file.js';

// SEC-29 / ADR-0018 : `lockmaster init` lancé en root (paquets) crée la clé maîtresse du signataire en
// root:root 0400. Le compte lockmaster-signer ne la lit pas hors de son unité : systemd la lui
// transmet (LoadCredential=). Une clé existante lisible par le groupe ou par « others » est refusée.
// Les tests ne tournent pas en root : le superutilisateur est simulé par le compte courant.
// L'application crée la clé mais ne la lit jamais : elle n'en contrôle que les métadonnées.

const me: Identity = { uid: process.getuid?.() ?? 1000, gid: process.getgid?.() ?? 1000 };

const privileges: Privileges = {
  superuser: me,
  asService: (_service, fn) => fn(),
  chownDirectory: () => {},
};
const accounts: SystemAccounts = { userIds: () => me, groupId: () => me.gid };

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

async function setup(uid = 0) {
  const install = installation(await freePort());
  cleanups.push(install.cleanup);
  // init va jusqu'à la clé d'audit et l'admin de secours : signataire de test et mot de passe (ADR-0018).
  const ready = await readyForInit(install);
  cleanups.push(ready.stop);
  const signerKey = join(install.root, 'etc', 'signer-master.key');
  let out = '';
  const ctx: CommandContext = {
    runtime: {
      env: {},
      uid,
      stdout: { write: (t: string) => (out += t) },
      stderr: { write: (t: string) => (out += t) },
    },
    options: { config: install.config, 'non-interactive': true, 'admin-password-file': ready.passwordFile },
  };
  // Chemin injecté par InitDeps (tests) : aucune option de la CLI ne le change.
  const deps: InitDeps = { accounts, privileges, signerMasterKeyFile: signerKey, signer: ready.signer.client };
  return { ...install, ctx, deps, signerKey, output: () => out };
}

async function codeOf(promise: Promise<number>): Promise<string> {
  try {
    return String(await promise);
  } catch (error) {
    return (error as { code?: string }).code ?? String(error);
  }
}

describe('SEC-29 : clé maîtresse du signataire créée par lockmaster init en root', () => {
  it("crée la clé du signataire en 0400, au nom de root, distincte de celle de l'application", async () => {
    const { ctx, deps, signerKey, keyFile, output } = await setup();
    expect(await initCommand(ctx, deps)).toBe(0);
    const { stat, content } = statAndRead(signerKey);
    expect(stat.mode & 0o777).toBe(0o400);
    expect(stat.uid).toBe(me.uid);
    expect(stat.gid).toBe(me.gid);
    expect(content).not.toBe(statAndRead(keyFile).content);
    expect(output()).toContain(`clé maîtresse du signataire créée : ${signerKey}`);
  });

  it('se relance sans erreur et conserve la clé créée la première fois', async () => {
    const { ctx, deps, signerKey, output } = await setup();
    expect(await initCommand(ctx, deps)).toBe(0);
    const key = readFileSync(signerKey, 'utf8');
    expect(await initCommand(ctx, deps)).toBe(0);
    expect(readFileSync(signerKey, 'utf8')).toBe(key);
    expect(output()).toContain(`clé maîtresse du signataire existante conservée : ${signerKey}`);
  });

  // L'application ne charge jamais en mémoire la clé qui déchiffre les clés de signature : elle n'en
  // contrôle que les métadonnées. Preuve : un contenu invalide de la bonne taille passe ce contrôle (le
  // signataire le refusera au démarrage, code 78), ce qui serait impossible si init le lisait.
  it("conserve une clé existante sans la lire (contenu invalide de 45 octets accepté par l'application)", async () => {
    const { ctx, deps, signerKey, output } = await setup();
    const invalid = `${'!'.repeat(44)}\n`;
    writeFileSync(signerKey, invalid, { mode: 0o400 });
    expect(await initCommand(ctx, deps)).toBe(0);
    expect(output()).toContain(`clé maîtresse du signataire existante conservée : ${signerKey}`);
    expect(readFileSync(signerKey, 'utf8')).toBe(invalid);
  });

  it.each([
    [0o440, 'SECRET_FILE_GROUP'],
    [0o444, 'SECRET_FILE_PERMISSIONS'],
    [0o404, 'SECRET_FILE_PERMISSIONS'],
  ])('refuse une clé existante en mode %o (%s), sans la modifier', async (mode, code) => {
    const { ctx, deps, signerKey } = await setup();
    const key = generateMasterKeyText();
    writeFileSync(signerKey, key);
    chmodSync(signerKey, mode);
    expect(await codeOf(initCommand(ctx, deps))).toBe(code);
    const { stat, content } = statAndRead(signerKey);
    expect(stat.mode & 0o777).toBe(mode);
    expect(content).toBe(key);
  });

  it.each([0, 1, 43, 46, 4096])('refuse une clé existante de %i octets, sans la modifier', async (size) => {
    const { ctx, deps, signerKey } = await setup();
    writeFileSync(signerKey, 'A'.repeat(size), { mode: 0o400 });
    expect(await codeOf(initCommand(ctx, deps))).toBe('MASTER_KEY_INVALID');
    expect(statSync(signerKey).size).toBe(size);
  });

  it("hors root, init ne touche pas à la clé du signataire (compte de l'application)", async () => {
    const { ctx, deps, signerKey } = await setup(me.uid === 0 ? 1000 : me.uid);
    expect(await initCommand(ctx, deps)).toBe(0);
    expect(existsSync(signerKey)).toBe(false);
  });

  it("la CLI de production n'a pas d'option pour changer le chemin de la clé du signataire", async () => {
    const { config } = await setup();
    let err = '';
    const code = await runCli(['init', '--config', config, '--signer-master-key', '/tmp/ailleurs.key'], {
      env: {},
      uid: 0,
      stdout: { write: () => {} },
      stderr: { write: (t: string) => (err += t) },
    });
    expect(code).toBe(64);
    expect(err).toContain('signer-master-key');
  });
});
