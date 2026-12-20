import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { generateMasterKeyText } from '../../../src/crypto/master-key.js';
import { runSignerCli } from '../../../src/signer/cli.js';
import { loadSignerConfig } from '../../../src/signer/config.js';
import { startSigner } from '../../../src/signer/server.js';
import { createSignerClient } from '../../../src/signer-client/client.js';
import { LogCapture } from '../../helpers/deps.js';
import { signerInstallation } from '../../helpers/signer.js';

// Initialisation du signataire selon ADR-0018. Paquets : `signer serve` s'initialise lui-même au
// démarrage de son unité (base créée ou migrée), avec la clé transmise par LoadCredential= dans le dossier
// des credentials (LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE = %d/master.key). Ni serve ni init ne
// créent de base si la clé maîtresse est absente ou illisible ; serve ne crée jamais de clé. `signer init`
// reste une commande (dev, conteneurs) ; lancé à la main sur une installation par paquets, il ne lit pas
// la clé root:root 0400 de /etc et ne peut pas la créer : il le dit clairement.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

function install() {
  const created = signerInstallation();
  cleanups.push(() => {
    chmodSync(join(created.root, 'etc'), 0o750);
    created.cleanup();
  });
  return created;
}

/** Dossier des credentials simulé : clé 0400 lisible par le service, aucune clé dans « /etc ». */
function credential(root: string, content = generateMasterKeyText()): string {
  const credentials = join(root, 'credentials');
  mkdirSync(credentials, { mode: 0o700 });
  const path = join(credentials, 'master.key');
  writeFileSync(path, content, { mode: 0o400 });
  chmodSync(credentials, 0o500);
  cleanups.push(() => chmodSync(credentials, 0o700));
  return path;
}

async function run(args: string[], env: Record<string, string> = {}) {
  let stdout = '';
  let stderr = '';
  const code = await runSignerCli(args, {
    env,
    uid: process.getuid?.() ?? 1000,
    pid: process.pid,
    stdout: { write: (text: string) => (stdout += text) },
    stderr: { write: (text: string) => (stderr += text) },
  });
  return { code, stdout, stderr };
}

/** Clé de root simulée : illisible pour le compte qui lance la commande (tests hors root). */
function unreadableKey(keyFile: string): string {
  const key = generateMasterKeyText();
  writeFileSync(keyFile, key, { mode: 0o400 });
  chmodSync(keyFile, 0o000);
  cleanups.push(() => chmodSync(keyFile, 0o400));
  return key;
}

describe('lockmaster signer serve : initialisation au démarrage (ADR-0018)', () => {
  it('sur une installation vierge, avec la clé transmise par systemd : crée la base et sert le socket', async () => {
    const { root, config, keyFile, dataDir, socket } = install();
    const key = credential(root);
    const loaded = loadSignerConfig({
      path: config,
      env: { LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE: key },
    });
    const signer = await startSigner(loaded, { logDestination: new LogCapture() });
    cleanups.push(() => signer.stop());
    expect(existsSync(join(dataDir, 'signer.db'))).toBe(true);
    expect(existsSync(keyFile)).toBe(false);
    expect(await createSignerClient({ socketPath: socket, timeoutMs: 2000 }).ping()).toBe(true);
    await signer.stop();
    // Redémarrage de l'unité : base existante conservée (idempotent).
    const again = await startSigner(loaded, { logDestination: new LogCapture() });
    cleanups.push(() => again.stop());
    expect(await createSignerClient({ socketPath: socket, timeoutMs: 2000 }).ping()).toBe(true);
  });

  it('sans clé : 78 qui renvoie à « sudo lockmaster init », ni base ni clé créées', async () => {
    const { config, keyFile, dataDir } = install();
    const result = await run(['serve', '--config', config]);
    expect(result.code).toBe(78);
    expect(result.stderr).toContain(keyFile);
    expect(result.stderr).toContain('sudo lockmaster init');
    expect(existsSync(keyFile)).toBe(false);
    expect(existsSync(join(dataDir, 'signer.db'))).toBe(false);
  });

  it('clé illisible : 78, aucune base créée', async () => {
    const { config, keyFile, dataDir } = install();
    unreadableKey(keyFile);
    const result = await run(['serve', '--config', config]);
    expect(result.code).toBe(78);
    expect(result.stderr).toContain('illisible');
    expect(existsSync(join(dataDir, 'signer.db'))).toBe(false);
  });

  it('clé au contenu invalide : 78, aucune base créée', async () => {
    const { root, config, dataDir } = install();
    const key = credential(root, `${'!'.repeat(44)}\n`);
    const result = await run(['serve', '--config', config], { LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE: key });
    expect(result.code).toBe(78);
    expect(result.stderr).toContain('clé maîtresse invalide');
    expect(existsSync(join(dataDir, 'signer.db'))).toBe(false);
  });
});

describe('lockmaster signer init (dev, conteneurs ; ADR-0018)', () => {
  it('lit la clé transmise (secret monté ou credential), la conserve et crée la base, de façon idempotente', async () => {
    const { root, config, keyFile, dataDir } = install();
    const key = credential(root);
    const content = readFileSync(key, 'utf8');
    const env = { LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE: key };

    const result = await run(['init', '--config', config], env);
    expect(result.stderr).toBe('');
    expect(result.code).toBe(0);
    expect(result.stdout).toContain(`clé maîtresse du signataire existante conservée : ${key}`);
    expect(readFileSync(key, 'utf8')).toBe(content);
    expect(existsSync(keyFile)).toBe(false);
    expect(existsSync(join(dataDir, 'signer.db'))).toBe(true);
    expect((await run(['init', '--config', config], env)).code).toBe(0);
  });

  it('à la main, sans clé ni droit de la créer : erreur 78 qui renvoie à « sudo lockmaster init »', async () => {
    const { root, config, keyFile, dataDir } = install();
    chmodSync(join(root, 'etc'), 0o550);
    const result = await run(['init', '--config', config]);
    expect(result.code).toBe(78);
    expect(result.stderr).toContain(keyFile);
    expect(result.stderr).toContain('sudo lockmaster init');
    expect(existsSync(keyFile)).toBe(false);
    expect(existsSync(join(dataDir, 'signer.db'))).toBe(false);
  });

  it("à la main, clé présente mais illisible (root:root 0400) : erreur 78 qui renvoie à l'unité systemd", async () => {
    const { config, keyFile, dataDir } = install();
    const key = unreadableKey(keyFile);
    const result = await run(['init', '--config', config]);
    expect(result.code).toBe(78);
    expect(result.stderr).toContain('illisible');
    expect(result.stderr).toContain('lockmaster-signer.service');
    chmodSync(keyFile, 0o400);
    expect(readFileSync(keyFile, 'utf8')).toBe(key);
    expect(existsSync(join(dataDir, 'signer.db'))).toBe(false);
  });
});
