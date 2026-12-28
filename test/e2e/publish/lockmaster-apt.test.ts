// Parcours de bout en bout de M3 (docs/09) : `serve` reçoit un paquet par l'API (jeton créé par la CLI,
// drapeau de test de M3 qui approuve sans scan), publie le canal sur la cible locale, et nginx sert
// l'arborescence aux vrais clients apt de Debian 12 et 13, avec `Signed-By` (clé du dépôt affichée par
// `repo create`, installée hors bande, SEC-03). Republication pendant un `apt-get update` en boucle sans
// erreur, puis dépôt toujours servi quand l'application est arrêtée (ADR-0008).

import { chmodSync, existsSync, mkdirSync, readFileSync, readlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { readKey } from 'openpgp';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type RunningServer, startServer } from '#cli/commands/serve.js';
import { loadConfig } from '#config/load.js';
import { buildDeb } from '#test/fixtures/builders/deb.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { type InitReady, readyForInit } from '#test/helpers/init.js';
import { createDebRepository, createUploadToken, grantUploader, waitFor } from '#test/helpers/upload-install.js';
import { startAptClient } from '../support/apt-client.js';
import type { AptClient, AptClientDistribution } from '../support/apt-client.types.js';
import { startRepoServer } from '../support/repo-server.js';
import type { RepoServer } from '../support/repo-server.types.js';

const SETUP_TIMEOUT = 540_000;
const REPO = 'interne';
const PACKAGE = 'acme-outil';
const DISTRIBUTIONS: readonly AptClientDistribution[] = ['DEBIAN_12', 'DEBIAN_13'];

let install: ReturnType<typeof installation>;
let ready: InitReady;
let server: RepoServer;
let running: RunningServer | undefined;
let token: string;
let keyring: Uint8Array;
const clients = new Map<AptClientDistribution, AptClient>();

const targetRoot = () => join(install.root, 'repo');
const suiteLink = () => join(targetRoot(), 'public', 'apt', REPO, 'dists', 'stable');
const config = () => loadConfig({ path: install.config, env: {} });

function deb(version: string): Uint8Array {
  return buildDeb({
    control: {
      Package: PACKAGE,
      Source: PACKAGE,
      Version: version,
      Architecture: 'all',
      Maintainer: 'Equipe Test <test@example.org>',
      'Installed-Size': '1',
      Description: 'paquet de test du parcours M3',
    },
  });
}

async function upload(version: string): Promise<void> {
  const response = await fetch(`http://127.0.0.1:${config().http.listen.port}/api/v1/repos/${REPO}/packages`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/octet-stream' },
    body: Buffer.from(deb(version)),
  });
  expect(response.status, await response.text()).toBe(202);
}

/** Numéro de la génération servie (cible du lien `dists/stable`), 0 si rien n'est publié. */
function servedGeneration(): number {
  if (!existsSync(suiteLink())) return 0;
  return Number(readlinkSync(suiteLink()).split('/').at(-1));
}

/**
 * Dernières requêtes sur InRelease dans le journal de nginx, pour le diagnostic : plusieurs générations
 * publiées dans la même seconde ont donné des 304 à apt tant que nginx gardait etag et if_modified_since.
 */
async function inReleaseRequests(): Promise<string> {
  const lines = (await server.logs()).split('\n');
  return lines
    .filter((line) => line.includes('InRelease'))
    .slice(-12)
    .join('\n');
}

async function uploadAndWaitPublished(version: string): Promise<void> {
  const before = servedGeneration();
  await upload(version);
  await waitFor(() => servedGeneration() > before, 60_000);
}

/** La cible pointe vers nginx (URL du réseau des conteneurs, injoignable depuis l'hôte : pas de sonde). */
function pointTargetAtNginx(): void {
  const text = readFileSync(install.config, 'utf8');
  writeFileSync(
    install.config,
    text.replace('public_url = "http://127.0.0.1:1"', `public_url = "${server.url}"\nverify = false`),
  );
}

beforeAll(async () => {
  install = installation(await freePort());
  ready = await readyForInit(install);
  mkdirSync(targetRoot(), { mode: 0o755 });
  chmodSync(install.root, 0o755);
  expect((await cli(ready.initArgs)).code).toBe(0);
  const repository = await createDebRepository(install.config, REPO);
  keyring = (await readKey({ armoredKey: repository.publicKey })).write();
  grantUploader(install.dataDir);
  token = await createUploadToken(install.config, REPO);
  server = await startRepoServer({ root: targetRoot() });
  pointTargetAtNginx();
  running = await startServer(config(), { approveWithoutScanForTests: true });
  await uploadAndWaitPublished('1.0-1');
  for (const distribution of DISTRIBUTIONS) {
    const client = await startAptClient({
      distribution,
      network: server.network,
      repositoryUrl: `${server.url}/apt/${REPO}`,
      suite: 'stable',
      keyring,
      caPath: server.caPath,
    });
    clients.set(distribution, client);
  }
}, SETUP_TIMEOUT);

afterAll(async () => {
  await running?.stop();
  await Promise.all([...clients.values()].map((client) => client.stop()));
  await server?.stop();
  await ready?.stop();
  install?.cleanup();
}, SETUP_TIMEOUT);

function clientOf(distribution: AptClientDistribution): AptClient {
  const client = clients.get(distribution);
  if (client === undefined) throw new Error(`client ${distribution} absent`);
  return client;
}

describe('dépôt publié par Lockmaster et servi par nginx', () => {
  it.each(DISTRIBUTIONS)(
    '%s : apt-get update puis install du paquet envoyé, avec Signed-By',
    async (distribution) => {
      const client = clientOf(distribution);
      const update = await client.update();
      expect(update.exitCode, update.output).toBe(0);
      const install = await client.install(PACKAGE);
      expect(install.exitCode, install.output).toBe(0);
      expect(await client.installedVersion(PACKAGE)).toBe('1.0-1');
    },
    SETUP_TIMEOUT,
  );

  it(
    'republie trois fois pendant un apt-get update en boucle sur chaque client, sans aucun échec',
    async () => {
      for (const client of clients.values()) await client.startUpdateLoop();
      for (const version of ['1.1-1', '1.2-1', '1.3-1']) await uploadAndWaitPublished(version);
      await new Promise((resolve) => setTimeout(resolve, 2000));
      for (const [distribution, client] of clients) {
        const report = await client.stopUpdateLoop();
        expect(report.runs, distribution).toBeGreaterThan(0);
        expect(report.failures, `${distribution}\n${report.failureOutputs.join('\n')}`).toBe(0);
      }
      for (const client of clients.values()) {
        expect((await client.update()).exitCode).toBe(0);
        const upgrade = await client.install(PACKAGE);
        expect(upgrade.exitCode, upgrade.output).toBe(0);
        expect(await client.installedVersion(PACKAGE), await inReleaseRequests()).toBe('1.3-1');
      }
    },
    SETUP_TIMEOUT,
  );

  it(
    "reste servi quand l'application est arrêtée",
    async () => {
      await running?.stop();
      running = undefined;
      for (const [distribution, client] of clients) {
        const update = await client.update();
        expect(update.exitCode, `${distribution}\n${update.output}`).toBe(0);
        const policy = await client.sh(`apt-cache policy ${PACKAGE}`);
        expect(policy, distribution).toMatch(/Candidate: 1\.3-1/);
      }
    },
    SETUP_TIMEOUT,
  );
});
