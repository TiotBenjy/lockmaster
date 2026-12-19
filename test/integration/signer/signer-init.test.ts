import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { generateMasterKeyText } from '../../../src/crypto/master-key.js';
import { runSignerCli } from '../../../src/signer/cli.js';
import { signerInstallation } from '../../helpers/signer.js';

// `lockmaster signer init` selon ADR-0018. Paquets : l'unité lance `signer init` en ExecStartPre, la clé
// arrivant par LoadCredential= dans le dossier des credentials (LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE
// = %d/master.key) ; lancé à la main, il ne lit pas la clé root:root 0400 de /etc et ne peut pas la créer
// dans /etc/lockmaster-signer (0750 root:lockmaster-signer) : il le dit clairement au lieu d'échouer en
// silence ou de créer une autre clé.

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0).reverse()) cleanup();
});

function install() {
  const created = signerInstallation();
  cleanups.push(() => {
    chmodSync(join(created.root, 'etc'), 0o750);
    created.cleanup();
  });
  return created;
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

describe('lockmaster signer init (ADR-0018)', () => {
  it('ExecStartPre : lit la clé transmise par systemd, la conserve et crée la base', async () => {
    const { root, config, keyFile, dataDir } = install();
    // Dossier des credentials : fichier 0400 lisible par le service ; aucune clé dans « /etc ».
    const credentials = join(root, 'credentials');
    mkdirSync(credentials, { mode: 0o700 });
    const credential = join(credentials, 'master.key');
    const key = generateMasterKeyText();
    writeFileSync(credential, key, { mode: 0o400 });
    chmodSync(credentials, 0o500);
    cleanups.push(() => chmodSync(credentials, 0o700));
    const env = { LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE: credential };

    const result = await run(['init', '--config', config], env);
    expect(result.stderr).toBe('');
    expect(result.code).toBe(0);
    expect(result.stdout).toContain(`clé maîtresse du signataire existante conservée : ${credential}`);
    expect(readFileSync(credential, 'utf8')).toBe(key);
    expect(existsSync(keyFile)).toBe(false);
    expect(existsSync(join(dataDir, 'signer.db'))).toBe(true);
    // Relancé à chaque démarrage de l'unité : idempotent.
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
    const key = generateMasterKeyText();
    writeFileSync(keyFile, key, { mode: 0o400 });
    // Simule une clé de root : illisible pour le compte qui lance la commande (tests hors root).
    chmodSync(keyFile, 0o000);
    const result = await run(['init', '--config', config]);
    chmodSync(keyFile, 0o400);
    expect(result.code).toBe(78);
    expect(result.stderr).toContain('illisible');
    expect(result.stderr).toContain('lockmaster-signer.service');
    expect(readFileSync(keyFile, 'utf8')).toBe(key);
    expect(existsSync(join(dataDir, 'signer.db'))).toBe(false);
  });
});
