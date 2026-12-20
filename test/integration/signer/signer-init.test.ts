import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { afterEach, describe, expect, it } from 'vitest';
import { generateMasterKeyText, parseMasterKey } from '../../../src/crypto/master-key.js';
import { runSignerCli } from '../../../src/signer/cli.js';
import { loadSignerConfig } from '../../../src/signer/config.js';
import { SqliteKeyStore } from '../../../src/signer/keystore-sqlite.js';
import { SIGNER_MIGRATIONS } from '../../../src/signer/migrations.js';
import { startSigner } from '../../../src/signer/server.js';
import { createSignerClient } from '../../../src/signer-client/client.js';
import { applyMigrations } from '../../../src/system/sqlite-migrations.js';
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

const SIGNER_APPLICATION_ID = 0x4c4b5331;

/** signer.db au schéma 0001 seulement (avant le témoin de clé maîtresse), avec une clé scellée par `sealKey`. */
function legacyDatabase(dataDir: string, sealKey: Buffer): string {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  chmodSync(dataDir, 0o700);
  const path = join(dataDir, 'signer.db');
  const db = new Database(path);
  db.pragma(`application_id = ${SIGNER_APPLICATION_ID}`);
  applyMigrations(db, SIGNER_MIGRATIONS.slice(0, 1), 0);
  new SqliteKeyStore(db, sealKey).insert({
    id: 'k1',
    kind: 'openpgp',
    purpose: 'audit',
    fingerprint: 'f'.repeat(40),
    publicKey: '-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----\n',
    privateKey: '-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n',
    identity: null,
    state: 'retired',
    createdAt: 0,
    expiresAt: null,
  });
  db.close();
  return path;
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

  // Erreurs d'installation que le redémarrage ne corrige pas : 78, comme une configuration invalide
  // (RestartPreventExitStatus=78), et rien n'est créé ni modifié.
  it('dossier de données accessible au groupe : 78, aucune base créée', async () => {
    const { root, config, dataDir } = install();
    const key = credential(root);
    mkdirSync(dataDir, { recursive: true });
    chmodSync(dataDir, 0o750);
    const result = await run(['serve', '--config', config], { LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE: key });
    expect(result.stderr).toContain('0700 attendu');
    expect(result.code).toBe(78);
    expect(existsSync(join(dataDir, 'signer.db'))).toBe(false);
  });

  it("dossier de données qui n'est pas un dossier : 78", async () => {
    const { root, config, dataDir } = install();
    const key = credential(root);
    rmSync(dataDir, { recursive: true, force: true });
    writeFileSync(dataDir, 'pas un dossier');
    const result = await run(['serve', '--config', config], { LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE: key });
    expect(result.code).toBe(78);
    expect(readFileSync(dataDir, 'utf8')).toBe('pas un dossier');
  });

  it("base existante d'une autre application : 78, base laissée intacte", async () => {
    const { root, config, dataDir } = install();
    const key = credential(root);
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    const path = join(dataDir, 'signer.db');
    const foreign = new Database(path);
    foreign.exec('CREATE TABLE autre (id INTEGER)');
    foreign.close();
    const before = readFileSync(path);
    const result = await run(['serve', '--config', config], { LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE: key });
    expect(result.stderr).toContain("n'est pas une base du signataire");
    expect(result.code).toBe(78);
    // Octets identiques : ni marquage, ni passage en WAL, ni migration.
    expect(readFileSync(path).equals(before)).toBe(true);
    expect(existsSync(`${path}-wal`)).toBe(false);
  });

  // Témoin de clé maîtresse (scellé dans signer.db) : une autre clé maîtresse que celle de la création
  // est refusée avant toute écriture, au lieu de servir une base dont aucune clé ne se déchiffre.
  it('base créée sous une autre clé maîtresse : 78, base inchangée', async () => {
    const { root, config, dataDir } = install();
    const first = credential(root);
    const env = (key: string) => ({ LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE: key });
    expect((await run(['init', '--config', config], env(first))).code).toBe(0);
    const path = join(dataDir, 'signer.db');
    const before = readFileSync(path);
    const other = join(root, 'autre.key');
    writeFileSync(other, generateMasterKeyText(), { mode: 0o400 });

    for (const command of ['serve', 'init']) {
      const result = await run([command, '--config', config], env(other));
      expect(result.stderr).toContain('ne correspond pas');
      expect(result.code).toBe(78);
    }
    // Garanti : fichier de base identique, aucune page en attente dans le journal WAL. La connexion en
    // lecture seule peut laisser un -wal vide et un -shm (fichiers de SQLite, sans contenu de la base).
    expect(readFileSync(path).equals(before)).toBe(true);
    if (existsSync(`${path}-wal`)) expect(statSync(`${path}-wal`).size).toBe(0);
    const reopened = new Database(path, { readonly: true });
    expect(reopened.pragma('application_id', { simple: true })).toBe(SIGNER_APPLICATION_ID);
    reopened.close();
    expect((await run(['init', '--config', config], env(first))).code).toBe(0);
  });

  it('base antérieure au témoin dont aucune clé ne se déchiffre : 78, base inchangée', async () => {
    const { root, config, dataDir } = install();
    const path = legacyDatabase(dataDir, parseMasterKey(Buffer.from(generateMasterKeyText())));
    const before = readFileSync(path);
    const key = credential(root);
    const result = await run(['serve', '--config', config], { LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE: key });
    expect(result.stderr).toContain('ne correspond pas');
    expect(result.code).toBe(78);
    expect(readFileSync(path).equals(before)).toBe(true);
  });

  it('base antérieure au témoin dont une clé se déchiffre : témoin posé, base servie', async () => {
    const { root, config, dataDir, socket } = install();
    const content = generateMasterKeyText();
    const path = legacyDatabase(dataDir, parseMasterKey(Buffer.from(content)));
    const key = credential(root, content);
    const loaded = loadSignerConfig({ path: config, env: { LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE: key } });
    const signer = await startSigner(loaded, { logDestination: new LogCapture() });
    cleanups.push(() => signer.stop());
    expect(await createSignerClient({ socketPath: socket, timeoutMs: 2000 }).ping()).toBe(true);
    await signer.stop();
    const db = new Database(path, { readonly: true });
    expect(db.prepare('SELECT count(*) AS n FROM master_key_check').get()).toEqual({ n: 1 });
    db.close();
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

  // Une base existe déjà : la clé qui la chiffre a disparu. En créer une nouvelle rendrait toutes les clés
  // de signature indéchiffrables ; init refuse et ne crée aucun fichier de clé.
  it('base existante et clé absente : NOT_INITIALIZED (78), aucune clé générée', async () => {
    const { root, config, keyFile, dataDir } = install();
    const key = credential(root);
    expect((await run(['init', '--config', config], { LOCKMASTER_SIGNER__SECURITY__MASTER_KEY_FILE: key })).code).toBe(
      0,
    );
    expect(existsSync(join(dataDir, 'signer.db'))).toBe(true);
    const result = await run(['init', '--config', config]);
    expect(result.code).toBe(78);
    expect(result.stderr).toContain('la base du signataire existe déjà');
    expect(result.stderr).toContain(keyFile);
    expect(existsSync(keyFile)).toBe(false);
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
