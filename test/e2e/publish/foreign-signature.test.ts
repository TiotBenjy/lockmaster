// gpgcheck=1 isolé (docs/03 §3.4, SEC-03) : l'index est signé par la clé du dépôt, mais l'un de ses paquets porte la
// signature d'une autre clé. Le publieur refuse un tel paquet ; ce contrôle est retiré ici, pour n'éprouver que celui
// du client.

import { chmodSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildClientSetup } from '#domain/client-setup.js';
import { RpmPublisher } from '#publish/rpm/rpm-publisher.js';
import { rpmPublisherSources } from '#publish/rpm/sources.js';
import { publishChannel } from '#publish/service.js';
import { LocalTarget } from '#publish/targets/local.js';
import { productionGenerators } from '#signer/operations.js';
import { createRpmPublishFixture, type RpmPublishFixture } from '#test/helpers/publish-rpm.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';
import { startConfiguredClient } from '../support/configured-client.js';
import type { ConfiguredClient } from '../support/configured-client.types.js';
import { startRepoServer } from '../support/repo-server.js';
import type { RepoServer } from '../support/repo-server.types.js';
import { buildInstallableRpms } from '../support/rpm-build.js';

const SETUP_TIMEOUT = 540_000;

let root: string;
let signer: TestSigner;
let fx: RpmPublishFixture;
let other: RpmPublishFixture;
let server: RepoServer;
const clients = new Map<string, ConfiguredClient>();

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), 'lockmaster-e2e-foreign-'));
  chmodSync(root, 0o755);
  signer = await startTestSigner({ now: () => new Date() }, productionGenerators);
  fx = await createRpmPublishFixture(signer);
  other = await createRpmPublishFixture(signer);
  const [own, foreign] = await buildInstallableRpms([
    { name: 'acme-temoin', version: '1.0', release: '1' },
    { name: 'acme-etranger', version: '1.0', release: '1' },
  ]);
  await fx.addPackage(own ?? new Uint8Array());
  await fx.addPackage(foreign ?? new Uint8Array(), { resignedBy: other });
  const publisher = new RpmPublisher({ ...rpmPublisherSources(fx.base), isResignedByRepository: async () => true });
  const target = new LocalTarget({ name: 'local', root });
  const deps = fx.base.deps([target], { publishers: new Map([['rpm', publisher]]) });
  await publishChannel(deps, fx.repoName, 'stable');
  server = await startRepoServer({ root });
  const { url: publicUrl, network, caPath } = server;
  const repository = { ...fx.repo(), channels: ['stable', 'testing'] };
  const setup = buildClientSetup({ repository, channel: 'stable', key: fx.key(), publicUrl });
  for (const distribution of ['ROCKY_9', 'ROCKY_10'] as const) {
    clients.set(distribution, await startConfiguredClient({ distribution, network, setup, caPath }));
  }
}, SETUP_TIMEOUT);

afterAll(async () => {
  await Promise.all([...clients.values()].map((client) => client.stop()));
  await server?.stop();
  fx?.close();
  other?.close();
  await signer?.stop();
  if (root !== undefined) rmSync(root, { recursive: true, force: true });
}, SETUP_TIMEOUT);

describe('paquet signé par une autre clé, dans un index signé par la bonne', () => {
  it.each(['ROCKY_9', 'ROCKY_10'])("n'est pas installé : %s", async (distribution) => {
    const client = clients.get(distribution);
    if (client === undefined) throw new Error(`client ${distribution} absent`);
    // Témoin : l'index est accepté, et le paquet signé par la clé du dépôt s'installe.
    const control = await client.command('install', 'acme-temoin');
    expect(control.exitCode, control.output).toBe(0);
    const install = await client.command('install', 'acme-etranger');
    expect(install.exitCode, install.output).not.toBe(0);
    expect(install.output).toMatch(/not correct for this package.*acme-etranger-1\.0-1.*GPG check FAILED/s);
    expect(await client.installedVersion('acme-etranger')).toBeUndefined();
    // Témoin : seul gpgcheck=1 l'arrête, le paquet est par ailleurs installable.
    const unchecked = await client.run('dnf -y --setopt=*.gpgcheck=0 install acme-etranger');
    expect(unchecked.exitCode, unchecked.output).toBe(0);
  });
});
