// Renouvellement de Valid-Until (docs/03 §2.4) face aux vrais clients : un canal publié il y a huit jours, avec
// une validité de sept, est refusé par `apt-get update` ; le contrôle fait au redémarrage le republie, sans
// nouveau paquet, et le même client l'accepte. L'horloge des conteneurs est celle de l'hôte : c'est donc la
// première publication qui est faite dans le passé (application et signataire), et le renouvellement aujourd'hui.

import { chmodSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { publicKeyBinary } from '#crypto/openpgp.js';
import { findRepository } from '#db/repos/repositories.js';
import { createIdGenerator } from '#domain/id.js';
import { JobRunner } from '#jobs/runner.js';
import { PUBLISH_JOB_KIND, publishJobHandler } from '#publish/job.js';
import { checkRenewals } from '#publish/renewal.js';
import { publishChannel } from '#publish/service.js';
import { LocalTarget } from '#publish/targets/local.js';
import { FakeRandom } from '#test/fakes/random.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';
import { startAptClient } from '../support/apt-client.js';
import type { AptClient, AptClientDistribution } from '../support/apt-client.types.js';
import { startRepoServer } from '../support/repo-server.js';
import type { RepoServer } from '../support/repo-server.types.js';

const SETUP_TIMEOUT = 540_000;
const DAY_MS = 86_400_000;
const PACKAGE = 'acme-outil';
const DISTRIBUTIONS: readonly AptClientDistribution[] = ['DEBIAN_12', 'DEBIAN_13'];

let offset = -8 * DAY_MS;
const clock = { now: () => new Date(Date.now() + offset) };
let root: string;
let signer: TestSigner;
let fx: PublishFixture;
let server: RepoServer;
const clients = new Map<AptClientDistribution, AptClient>();

const deps = () => fx.deps([], { clock, targets: [new LocalTarget({ name: 'local', root })] });

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), 'lockmaster-e2e-renewal-'));
  chmodSync(root, 0o755);
  signer = await startTestSigner(clock);
  fx = await createPublishFixture(signer);
  await fx.addPackage(PACKAGE, '1.0-1');
  await publishChannel(deps(), fx.repoName, 'stable');
  offset = 0;

  const publicKey = findRepository(fx.db, fx.repoName)?.signingKey?.publicKey ?? '';
  const keyring = await publicKeyBinary(publicKey);
  server = await startRepoServer({ root });
  for (const distribution of DISTRIBUTIONS) {
    const client = await startAptClient({
      distribution,
      network: server.network,
      repositoryUrl: `${server.url}/apt/${fx.repoName}`,
      suite: 'stable',
      keyring,
      caPath: server.caPath,
    });
    clients.set(distribution, client);
  }
}, SETUP_TIMEOUT);

afterAll(async () => {
  await Promise.all([...clients.values()].map((client) => client.stop()));
  await server?.stop();
  fx?.close();
  await signer?.stop();
  if (root !== undefined) rmSync(root, { recursive: true, force: true });
}, SETUP_TIMEOUT);

describe('canal expiré puis renouvelé', () => {
  it(
    'apt-get update refuse l index expiré, puis accepte celui du renouvellement',
    async () => {
      for (const [distribution, client] of clients) {
        const refused = await client.update();
        expect(refused.exitCode, distribution).not.toBe(0);
        expect(refused.output, distribution).toMatch(/expired/i);
      }

      const newId = createIdGenerator(clock, new FakeRandom('renewal-e2e'));
      expect(await checkRenewals(deps(), newId, new AbortController().signal)).toBe(1);
      const handlers = { [PUBLISH_JOB_KIND]: publishJobHandler(deps(), newId) };
      await new JobRunner({ db: fx.db, clock, logger: deps().logger, handlers }).drain();

      for (const [distribution, client] of clients) {
        const update = await client.update();
        expect(update.exitCode, `${distribution}\n${update.output}`).toBe(0);
        expect(await client.sh(`apt-cache policy ${PACKAGE}`), distribution).toMatch(/Candidate: 1\.0-1/);
      }
    },
    SETUP_TIMEOUT,
  );
});
