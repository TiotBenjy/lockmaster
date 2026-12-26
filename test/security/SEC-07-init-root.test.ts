import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { SystemAccounts } from '../../src/cli/accounts.js';
import { initCommand } from '../../src/cli/commands/init.js';
import type { CommandContext } from '../../src/cli/context.js';
import type { Identity, Privileges } from '../../src/cli/privileges.js';
import type { SignerClient } from '../../src/signer-client/client.js';
import { freePort, installation } from '../helpers/cli.js';
import { readyForInit } from '../helpers/init.js';

// SEC-07 / ADR-0009 : une compromission du compte de l'application (lockmaster) ne doit pas mener à
// root, sinon la séparation du signataire tombe. Scénario : l'attaquant pose des liens dans data_dir,
// qu'il contrôle, puis l'administrateur relance `lockmaster init` en root (paquets).
// Les tests ne tournent pas en root : le « superutilisateur » et le compte de service sont simulés par
// le compte courant, et le changement d'identité est observé.

const me: Identity = { uid: process.getuid?.() ?? 1000, gid: process.getgid?.() ?? 1000 };

interface FakePrivileges extends Privileges {
  events: string[];
}

function fakePrivileges(onEnter: () => void = () => {}, onExit: () => void = () => {}): FakePrivileges {
  const events: string[] = [];
  return {
    superuser: me,
    events,
    asService: (service, fn) => {
      events.push(`enter:${service.uid}`);
      onEnter();
      try {
        return fn();
      } finally {
        events.push('exit');
        onExit();
      }
    },
    chownDirectory: (path, owner) => {
      events.push(`chown:${path}:${owner.uid}`);
    },
  };
}

function accounts(service: Identity = me): SystemAccounts {
  return { userIds: () => service, groupId: () => service.gid };
}

let signerMasterKeyFile = '';
let signer: SignerClient;

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

/** Installation de test ; `dataDirUnderRoot` remplace « data » comme chemin de data_dir. */
async function setup(dataDirUnderRoot?: string) {
  const install = installation(await freePort());
  cleanups.push(install.cleanup);
  if (dataDirUnderRoot) {
    const text = readFileSync(install.config, 'utf8');
    writeFileSync(install.config, text.replace(`${install.root}/data"`, `${install.root}/${dataDirUnderRoot}"`));
    install.dataDir = join(install.root, dataDirUnderRoot);
  }
  // init va jusqu'à la clé d'audit et l'admin de secours : signataire de test et mot de passe (ADR-0018).
  const ready = await readyForInit(install);
  cleanups.push(ready.stop);
  signer = ready.signer.client;
  let out = '';
  const ctx: CommandContext = {
    runtime: {
      env: {},
      uid: 0,
      stdout: { write: (t: string) => (out += t) },
      stderr: { write: (t: string) => (out += t) },
    },
    options: { config: install.config, 'non-interactive': true, 'admin-password-file': ready.passwordFile },
  };
  // Clé du signataire dans l'installation de test, et non dans /etc (SEC-29-signer-master-key) : chemin
  // injecté par InitDeps, aucune option de la CLI ne le change.
  signerMasterKeyFile = join(install.root, 'etc', 'signer-master.key');
  return { ...install, ctx, output: () => out };
}

async function codeOf(promise: Promise<number>): Promise<string> {
  try {
    return String(await promise);
  } catch (error) {
    return (error as { code?: string }).code ?? String(error);
  }
}

describe('SEC-07 : lockmaster init en root ne suit aucun lien de data_dir', () => {
  it("crée la base sous l'identité du service, jamais en root ; la clé en root 0400 (SEC-29)", async () => {
    const { ctx, dataDir, keyFile, output } = await setup();
    const dbPath = join(dataDir, 'lockmaster.db');
    let entries = 0;
    // Hors de l'identité du service, data_dir est fermé (000) : toute ouverture ou création d'un fichier de
    // la base en « root » (base, -wal, -shm) échouerait.
    const privileges = fakePrivileges(
      () => {
        // La base est créée au premier passage sous l'identité du service, pas avant.
        if (entries++ === 0) expect(existsSync(dbPath)).toBe(false);
        chmodSync(dataDir, 0o750);
      },
      () => chmodSync(dataDir, 0o000),
    );
    cleanups.push(() => chmodSync(dataDir, 0o750));
    const code = await initCommand(ctx, { accounts: accounts(), privileges, signerMasterKeyFile, signer });
    chmodSync(dataDir, 0o750);
    expect(code).toBe(0);
    // Puis chaque accès à la base (clé d'audit, admin de secours, fermeture) repasse par l'identité du
    // service : uniquement des paires entrée/sortie après le chown du dossier.
    const [chown, ...rest] = privileges.events;
    expect(chown).toBe(`chown:${dataDir}:${me.uid}`);
    expect(rest.length).toBeGreaterThanOrEqual(4);
    expect(rest).toEqual(rest.map((_, index) => (index % 2 === 0 ? `enter:${me.uid}` : 'exit')));
    expect(existsSync(dbPath)).toBe(true);
    // Illisible pour le compte du service hors de son unité : systemd la lui transmet (LoadCredential).
    expect(statSync(keyFile).mode & 0o777).toBe(0o400);
    expect(statSync(keyFile).gid).toBe(me.gid);
    expect(output()).toMatch(/master-key-credential\.conf/);
  });

  it('se relance sans erreur sur la clé root 0400 créée la première fois', async () => {
    const { ctx } = await setup();
    expect(
      await initCommand(ctx, { accounts: accounts(), privileges: fakePrivileges(), signerMasterKeyFile, signer }),
    ).toBe(0);
    expect(
      await initCommand(ctx, { accounts: accounts(), privileges: fakePrivileges(), signerMasterKeyFile, signer }),
    ).toBe(0);
  });

  it.each(['lockmaster.db', 'lockmaster.db-wal', 'lockmaster.db-shm'])(
    'refuse un lien %s posé dans data_dir, sans rien créer à sa cible',
    async (name) => {
      const { ctx, dataDir, root } = await setup();
      mkdirSync(dataDir, { mode: 0o750 });
      const target = join(root, 'cible-systeme');
      symlinkSync(target, join(dataDir, name));
      const result = await codeOf(
        initCommand(ctx, { accounts: accounts(), privileges: fakePrivileges(), signerMasterKeyFile, signer }),
      );
      expect(result).toBe('DATA_DIR_UNSAFE');
      expect(existsSync(target)).toBe(false);
    },
  );

  it('refuse un data_dir existant modifiable par le groupe ou par « others »', async () => {
    const { ctx, dataDir } = await setup();
    mkdirSync(dataDir);
    chmodSync(dataDir, 0o770);
    expect(
      await codeOf(
        initCommand(ctx, { accounts: accounts(), privileges: fakePrivileges(), signerMasterKeyFile, signer }),
      ),
    ).toBe('DATA_DIR_UNSAFE');
  });

  it("refuse un data_dir existant qui n'appartient pas au compte du service", async () => {
    const { ctx, dataDir } = await setup();
    mkdirSync(dataDir, { mode: 0o750 });
    const otherService = { uid: me.uid + 1, gid: me.gid };
    expect(
      await codeOf(
        initCommand(ctx, {
          accounts: accounts(otherService),
          privileges: fakePrivileges(),
          signerMasterKeyFile,
          signer,
        }),
      ),
    ).toBe('DATA_DIR_UNSAFE');
  });

  it('refuse un data_dir dont un dossier parent est un lien, sans rien créer à sa cible', async () => {
    const { ctx, root } = await setup('lien/data');
    mkdirSync(join(root, 'ailleurs'));
    symlinkSync(join(root, 'ailleurs'), join(root, 'lien'));
    expect(
      await codeOf(
        initCommand(ctx, { accounts: accounts(), privileges: fakePrivileges(), signerMasterKeyFile, signer }),
      ),
    ).toBe('DATA_DIR_UNSAFE');
    expect(existsSync(join(root, 'ailleurs', 'data'))).toBe(false);
  });

  it('refuse un data_dir dont un dossier parent est modifiable par le groupe', async () => {
    const { ctx, root } = await setup('ouvert/data');
    mkdirSync(join(root, 'ouvert'));
    chmodSync(join(root, 'ouvert'), 0o770);
    expect(
      await codeOf(
        initCommand(ctx, { accounts: accounts(), privileges: fakePrivileges(), signerMasterKeyFile, signer }),
      ),
    ).toBe('DATA_DIR_UNSAFE');
    expect(existsSync(join(root, 'ouvert', 'data'))).toBe(false);
  });

  it('ne crée pas de dossiers intermédiaires en root : le parent de data_dir doit exister', async () => {
    const { ctx, root } = await setup('absent/data');
    expect(
      await codeOf(
        initCommand(ctx, { accounts: accounts(), privileges: fakePrivileges(), signerMasterKeyFile, signer }),
      ),
    ).toBe('DATA_DIR_UNSAFE');
    expect(existsSync(join(root, 'absent'))).toBe(false);
  });
});
