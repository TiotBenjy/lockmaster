// Contrôle de l'infrastructure e2e apt (support/apt-client.ts + support/repo-server.ts) sur un dépôt APT
// écrit à la main : `apt update` et `apt install` réels, Debian 12 et 13, par nginx, avec `Signed-By`.
// Le test vérifie aussi que `Signed-By` est réellement appliqué (mauvaise clé : échec).

import { createHash } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { readKey } from 'openpgp';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { clearsign, generateOpenPgpKey } from '#crypto/openpgp.js';
import { buildDeb } from '#test/fixtures/builders/deb.js';
import { startAptClient } from '../support/apt-client.js';
import type { AptClient, AptClientDistribution } from '../support/apt-client.types.js';
import { startRepoServer } from '../support/repo-server.js';
import type { RepoServer } from '../support/repo-server.types.js';

const SETUP_TIMEOUT = 540_000;
const REPO = 'pub';
const SUITE = 'stable';
const PACKAGE = 'lockmaster-hello';
const PACKAGE_VERSION = '1.0-1';
const KEY_VALIDITY_DAYS = 7;
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;

const sha256 = (bytes: Uint8Array | string): string => createHash('sha256').update(bytes).digest('hex');

function writeTreeFile(path: string, content: Uint8Array | string): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o755 });
  writeFileSync(path, content, { mode: 0o644 });
}

interface SignedRepository {
  readonly publicKeyBinary: Uint8Array;
}

/** Dépôt APT minimal d'ADR-0003 : pool, génération 000001 signée, lien dists/<suite>, marqueur public. */
async function writeAptRepository(root: string): Promise<SignedRepository> {
  const now = new Date();
  const key = await generateOpenPgpKey({
    name: 'Lockmaster e2e',
    type: 'ed25519',
    date: new Date(now.getTime() - HOUR_MS),
    validityDays: KEY_VALIDITY_DAYS,
  });

  const debFile = buildDeb({
    control: {
      Package: PACKAGE,
      Version: PACKAGE_VERSION,
      Architecture: 'all',
      Maintainer: 'Equipe Test <test@example.org>',
      'Installed-Size': '1',
      Description: 'paquet de test e2e',
    },
  });
  const poolPath = `pool/main/l/${PACKAGE}/${PACKAGE}_${PACKAGE_VERSION}_all.deb`;
  const packageStanza = [
    `Package: ${PACKAGE}`,
    `Version: ${PACKAGE_VERSION}`,
    'Architecture: all',
    'Maintainer: Equipe Test <test@example.org>',
    'Installed-Size: 1',
    `Filename: ${poolPath}`,
    `Size: ${debFile.length}`,
    `SHA256: ${sha256(debFile)}`,
    'Description: paquet de test e2e',
  ];
  const packages = `${packageStanza.join('\n')}\n\n`;

  const indexes = new Map<string, string>([
    ['main/binary-all/Packages', packages],
    ['main/binary-amd64/Packages', ''],
    ['main/binary-arm64/Packages', ''],
  ]);
  const hashLines = [...indexes].map(([path, text]) => ` ${sha256(text)} ${String(text.length).padStart(8)} ${path}`);
  const release = `${[
    'Origin: lockmaster-e2e',
    'Label: lockmaster-e2e',
    `Suite: ${SUITE}`,
    `Codename: ${SUITE}`,
    `Date: ${now.toUTCString()}`,
    `Valid-Until: ${new Date(now.getTime() + KEY_VALIDITY_DAYS * DAY_MS).toUTCString()}`,
    'Architectures: all amd64 arm64',
    'Components: main',
    'SHA256:',
    ...hashLines,
  ].join('\n')}\n`;

  const repository = join(root, 'public/apt', REPO);
  const generation = join(repository, '_gen', SUITE, '000001');
  writeTreeFile(join(repository, poolPath), debFile);
  for (const [path, text] of indexes) writeTreeFile(join(generation, path), text);
  writeTreeFile(join(generation, 'Release'), release);
  writeTreeFile(join(generation, 'InRelease'), await clearsign(key.privateKey, release, now));
  mkdirSync(join(repository, 'dists'), { recursive: true });
  symlinkSync(`../_gen/${SUITE}/000001`, join(repository, 'dists', SUITE));
  writeTreeFile(join(root, 'private/public-repos', REPO), '');

  return { publicKeyBinary: await toKeyring(key.publicKey) };
}

/** Trousseau binaire (.gpg) d'une clé publique en armure : la forme que lit `Signed-By`. */
async function toKeyring(armoredPublicKey: string): Promise<Uint8Array> {
  const key = await readKey({ armoredKey: armoredPublicKey });
  return key.write();
}

async function otherPublicKey(): Promise<Uint8Array> {
  const key = await generateOpenPgpKey({ name: 'Autre cle', type: 'ed25519', date: new Date(), validityDays: 7 });
  return toKeyring(key.publicKey);
}

describe.each<AptClientDistribution>(['DEBIAN_12', 'DEBIAN_13'])('client apt %s via nginx', (distribution) => {
  let root: string;
  let server: RepoServer;
  let repository: SignedRepository;
  const clients: AptClient[] = [];

  async function newClient(keyring: Uint8Array): Promise<AptClient> {
    const client = await startAptClient({
      distribution,
      network: server.network,
      repositoryUrl: `${server.url}/apt/${REPO}`,
      suite: SUITE,
      keyring,
      caPath: server.caPath,
    });
    clients.push(client);
    return client;
  }

  beforeAll(async () => {
    root = mkdtempSync(join(tmpdir(), 'lockmaster-e2e-apt-'));
    chmodSync(root, 0o755);
    repository = await writeAptRepository(root);
    server = await startRepoServer({ root });
  }, SETUP_TIMEOUT);

  afterAll(async () => {
    await Promise.all(clients.map((client) => client.stop()));
    await server?.stop();
    if (root !== undefined) rmSync(root, { recursive: true, force: true });
  }, SETUP_TIMEOUT);

  it(
    'apt update puis apt install avec Signed-By',
    async () => {
      const client = await newClient(repository.publicKeyBinary);
      const update = await client.update();
      expect(update.exitCode, update.output).toBe(0);
      const install = await client.install(PACKAGE);
      expect(install.exitCode, install.output).toBe(0);
      expect(await client.installedVersion(PACKAGE)).toBe(PACKAGE_VERSION);
    },
    SETUP_TIMEOUT,
  );

  it(
    "refuse l'index quand Signed-By désigne une autre clé",
    async () => {
      const client = await newClient(await otherPublicKey());
      const update = await client.update();
      expect(update.exitCode).not.toBe(0);
      expect(update.output).toMatch(/signature|NO_PUBKEY|not signed|is not signed/i);
      expect(await client.installedVersion(PACKAGE)).toBeUndefined();
    },
    SETUP_TIMEOUT,
  );

  it(
    'boucle apt update en arrière-plan : tours comptés, aucun échec',
    async () => {
      const client = await newClient(repository.publicKeyBinary);
      await client.startUpdateLoop();
      await new Promise((resolve) => setTimeout(resolve, 3000));
      const report = await client.stopUpdateLoop();
      expect(report.runs).toBeGreaterThan(0);
      expect(report.failures, report.failureOutputs.join('\n')).toBe(0);
    },
    SETUP_TIMEOUT,
  );
});
