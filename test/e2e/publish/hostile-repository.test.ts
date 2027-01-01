// SEC-03 (docs/11) : un serveur de dépôt qui sert une autre clé, et des métadonnées signées par elle, ne fait rien
// installer sur un client configuré selon la page. L'attaquant tient tout le serveur : même nom de dépôt, même nom
// de fichier de clé, paquets et index valides, signés par sa propre clé. Le client n'a que la clé déposée hors bande.

import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { findRepository, type RepositoryRecord } from '#db/repos/repositories.js';
import { buildClientSetup } from '#domain/client-setup.js';
import type { ClientSetup } from '#domain/client-setup.types.js';
import { publishChannel } from '#publish/service.js';
import { LocalTarget } from '#publish/targets/local.js';
import { productionGenerators } from '#signer/operations.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { createRpmPublishFixture } from '#test/helpers/publish-rpm.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';
import type { AptClientDistribution } from '../support/apt-client.types.js';
import { startConfiguredClient } from '../support/configured-client.js';
import type { ConfiguredClient, DnfClientDistribution } from '../support/configured-client.types.js';
import { startRepoServer } from '../support/repo-server.js';
import type { RepoServer } from '../support/repo-server.types.js';
import { buildInstallableRpms } from '../support/rpm-build.js';

const SETUP_TIMEOUT = 540_000;
const PACKAGE = 'acme-outil';
const RPM_REPO = 'outils-rpm';

type Format = 'deb' | 'rpm';

/** Refus de la signature de l'index, et rien d'autre : gpgv (Debian 12) et sqv (Debian 13), puis librepo pour dnf. */
const SIGNATURE_REFUSED: Record<Format, RegExp> = {
  deb: /(?:NO_PUBKEY|Missing key) [0-9A-F]{16,40}/,
  rpm: /repomd\.xml GPG signature verification error/,
};

const CLIENTS: readonly [AptClientDistribution | DnfClientDistribution, Format][] = [
  ['DEBIAN_12', 'deb'],
  ['DEBIAN_13', 'deb'],
  ['ROCKY_9', 'rpm'],
  ['ROCKY_10', 'rpm'],
];

let root: string;
let server: RepoServer;
const signers: TestSigner[] = [];
const fixtures: { close(): void }[] = [];
const started: ConfiguredClient[] = [];
/** Dépôts de mêmes noms : ceux de l'organisation, et ceux que l'attaquant publie. */
const genuine = new Map<Format, RepositoryRecord>();
const hostile = new Map<Format, RepositoryRecord>();

async function startSigner(): Promise<TestSigner> {
  const signer = await startTestSigner({ now: () => new Date() }, productionGenerators);
  signers.push(signer);
  return signer;
}

function repositoryOf({ db }: PublishFixture, name: string): RepositoryRecord {
  const found = findRepository(db, name);
  if (found === undefined) throw new Error(`dépôt absent : ${name}`);
  return found;
}

/** Dépôts de l'organisation : seule leur clé compte, le client ne les joint jamais. */
async function createGenuine(debRepo: string): Promise<void> {
  const signer = await startSigner();
  const deb = await createPublishFixture(signer);
  const rpm = await createRpmPublishFixture(signer, { name: RPM_REPO });
  fixtures.push(deb, rpm);
  await deb.createDebRepository(debRepo);
  genuine.set('deb', repositoryOf(deb, debRepo));
  genuine.set('rpm', rpm.repo());
}

/** Rend le nom du dépôt deb publié. */
async function publishHostile(): Promise<string> {
  const signer = await startSigner();
  const fx = await createRpmPublishFixture(signer, { name: RPM_REPO });
  fixtures.push(fx);
  const [rpm] = await buildInstallableRpms([{ name: PACKAGE, version: '9.0', release: '1' }]);
  await fx.addPackage(rpm ?? new Uint8Array());
  // Le paquet deb va dans le dépôt deb du fixture, publié par la même base.
  await fx.base.addPackage(PACKAGE, '9.0-1', { architecture: 'all', depends: 'base-files' });
  const target = new LocalTarget({ name: 'local', root });
  await publishChannel(fx.base.deps([target]), fx.base.repoName, 'stable');
  const rpmDeps = fx.base.deps([target], { publishers: new Map([['rpm', fx.publisher]]) });
  await publishChannel(rpmDeps, RPM_REPO, 'stable');
  hostile.set('deb', repositoryOf(fx.base, fx.base.repoName));
  hostile.set('rpm', fx.repo());
  return fx.base.repoName;
}

/** Configuration de la page pour un dépôt dont `owner` est la version connue du client. */
function setupOf(owner: ReadonlyMap<Format, RepositoryRecord>, format: Format): ClientSetup {
  const repository = owner.get(format);
  if (!repository?.signingKey) throw new Error(`dépôt ${format} absent`);
  return buildClientSetup({
    repository: { ...repository, channels: ['stable', 'testing'] },
    channel: 'stable',
    key: repository.signingKey,
    publicUrl: server.url,
  });
}

async function startClient(distribution: (typeof CLIENTS)[number][0], setup: ClientSetup): Promise<ConfiguredClient> {
  const { network, caPath } = server;
  const client = await startConfiguredClient({ distribution, network, setup, caPath });
  started.push(client);
  return client;
}

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), 'lockmaster-e2e-hostile-'));
  chmodSync(root, 0o755);
  await createGenuine(await publishHostile());
  server = await startRepoServer({ root });
}, SETUP_TIMEOUT);

afterAll(async () => {
  await Promise.all(started.map((client) => client.stop()));
  await server?.stop();
  for (const fixture of fixtures) fixture.close();
  await Promise.all(signers.map((signer) => signer.stop()));
  if (root !== undefined) rmSync(root, { recursive: true, force: true });
}, SETUP_TIMEOUT);

describe.each(CLIENTS)('SEC-03 : serveur de dépôt hostile, client %s', (distribution, format) => {
  it("n'installe rien avec la clé du dépôt", { timeout: SETUP_TIMEOUT }, async () => {
    const setup = setupOf(genuine, format);
    // La clé de l'attaquant est servie sous le nom attendu ; le client ne va pas la chercher.
    const served = join(root, 'public/keys', basename(setup.key.path));
    expect(existsSync(served)).toBe(true);
    expect(readFileSync(served, 'utf8')).not.toBe(setup.files[0]?.content);

    const client = await startClient(distribution, setup);
    const refresh = await client.command('refresh');
    expect(refresh.output).toMatch(SIGNATURE_REFUSED[format]);
    const install = await client.command('install', PACKAGE);
    expect(install.exitCode, install.output).not.toBe(0);
    expect(await client.installedVersion(PACKAGE)).toBeUndefined();
  });

  it('témoin : le même serveur installe le paquet à qui a la clé de l attaquant', {
    timeout: SETUP_TIMEOUT,
  }, async () => {
    const client = await startClient(distribution, setupOf(hostile, format));
    const refresh = await client.command('refresh');
    expect(refresh.exitCode, refresh.output).toBe(0);
    const install = await client.command('install', PACKAGE);
    expect(install.exitCode, install.output).toBe(0);
    expect(await client.installedVersion(PACKAGE)).toBe('9.0-1');
  });
});
