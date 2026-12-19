import { chmodSync, existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { SystemAccounts } from '../../src/cli/accounts.js';
import { initCommand } from '../../src/cli/commands/init.js';
import type { CommandContext } from '../../src/cli/context.js';
import type { Identity, Privileges } from '../../src/cli/privileges.js';
import { generateMasterKeyText } from '../../src/crypto/master-key.js';
import { freePort, installation } from '../helpers/cli.js';

// SEC-29 / ADR-0018 : `lockmaster init` lancé en root (paquets) crée la clé maîtresse du signataire en
// root:root 0400. Le compte lockmaster-signer ne la lit pas hors de son unité : systemd la lui
// transmet (LoadCredential=). Une clé existante lisible par le groupe ou par « others » est refusée.
// Les tests ne tournent pas en root : le superutilisateur est simulé par le compte courant.

const me: Identity = { uid: process.getuid?.() ?? 1000, gid: process.getgid?.() ?? 1000 };

const privileges: Privileges = {
  superuser: me,
  asService: (_service, fn) => fn(),
  chownDirectory: () => {},
};
const accounts: SystemAccounts = { userIds: () => me, groupId: () => me.gid };

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
});

async function setup(uid = 0) {
  const install = installation(await freePort());
  cleanups.push(install.cleanup);
  const signerKey = join(install.root, 'etc', 'signer-master.key');
  let out = '';
  const ctx: CommandContext = {
    runtime: {
      env: {},
      uid,
      stdout: { write: (t: string) => (out += t) },
      stderr: { write: (t: string) => (out += t) },
    },
    options: { config: install.config, 'non-interactive': true, 'signer-master-key': signerKey },
  };
  return { ...install, ctx, signerKey, output: () => out };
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
    const { ctx, signerKey, keyFile, output } = await setup();
    expect(await initCommand(ctx, { accounts, privileges })).toBe(0);
    const stat = statSync(signerKey);
    expect(stat.mode & 0o777).toBe(0o400);
    expect(stat.uid).toBe(me.uid);
    expect(stat.gid).toBe(me.gid);
    expect(readFileSync(signerKey, 'utf8')).not.toBe(readFileSync(keyFile, 'utf8'));
    expect(output()).toContain(`clé maîtresse du signataire créée : ${signerKey}`);
  });

  it('se relance sans erreur et conserve la clé créée la première fois', async () => {
    const { ctx, signerKey, output } = await setup();
    expect(await initCommand(ctx, { accounts, privileges })).toBe(0);
    const key = readFileSync(signerKey, 'utf8');
    expect(await initCommand(ctx, { accounts, privileges })).toBe(0);
    expect(readFileSync(signerKey, 'utf8')).toBe(key);
    expect(output()).toContain(`clé maîtresse du signataire existante conservée : ${signerKey}`);
  });

  it.each([
    [0o440, 'SECRET_FILE_GROUP'],
    [0o444, 'SECRET_FILE_PERMISSIONS'],
    [0o404, 'SECRET_FILE_PERMISSIONS'],
  ])('refuse une clé existante en mode %o (%s), sans la modifier', async (mode, code) => {
    const { ctx, signerKey } = await setup();
    const key = generateMasterKeyText();
    writeFileSync(signerKey, key);
    chmodSync(signerKey, mode);
    expect(await codeOf(initCommand(ctx, { accounts, privileges }))).toBe(code);
    expect(statSync(signerKey).mode & 0o777).toBe(mode);
    expect(readFileSync(signerKey, 'utf8')).toBe(key);
  });

  it("hors root, init ne touche pas à la clé du signataire (compte de l'application)", async () => {
    const { ctx, signerKey } = await setup(me.uid === 0 ? 1000 : me.uid);
    expect(await initCommand(ctx, { accounts, privileges })).toBe(0);
    expect(existsSync(signerKey)).toBe(false);
  });
});
