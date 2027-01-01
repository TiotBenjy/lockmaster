import { gunzipSync } from 'node:zlib';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { createLogger } from '#log';
import { retirePackage } from '#publish/retire.js';
import { publishChannel } from '#publish/service.js';
import type { PublishDeps } from '#publish/types.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { FakeRandom } from '#test/fakes/random.js';
import { LogCapture, testConfig } from '#test/helpers/deps.js';
import { createRpmPublishFixture, type RpmPublishFixture, rpmGenerators } from '#test/helpers/publish-rpm.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Un RPM devenu illisible en base bloque son canal (docs/03 §3.3). Le sortir du canal doit suffire à le débloquer,
// même si des générations conservées le listent encore.

const VERSION = '1.0-1.el9';
const outil = { name: 'acme-outil', version: '1.0', release: '1.el9', arch: 'x86_64' };
const ids = createIdGenerator({ now: () => new Date() }, new FakeRandom('illisible'));
const ABANDONED = 'publish.index.previous_abandoned';

let signer: TestSigner;
let fx: RpmPublishFixture;
let logs: LogCapture;
let target: MemoryTarget;
let deps: PublishDeps;
let packageId: string;

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() }, rpmGenerators);
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createRpmPublishFixture(signer, { archs: ['x86_64'] });
  logs = new LogCapture();
  target = new MemoryTarget('local');
  deps = { ...fx.base.deps([target]), logger: createLogger(testConfig().log, logs) };
  await fx.addPackage(outil);
  await fx.addPackage({ ...outil, name: 'acme-autre' });
  packageId = fx.findPublished('acme-outil', VERSION).id;
  await publish();
  fx.base.db.prepare(`UPDATE package_version SET metadata = '{}' WHERE id = ?`).run(packageId);
});
afterEach(() => fx.close());

const publish = () => publishChannel(deps, fx.repoName, 'stable');
const abandonedLines = () => logs.lines.filter((line) => line['event'] === ABANDONED);

/** Texte de tous les index de la nouvelle génération, anciens compris. */
async function publishAndReadIndexes(): Promise<string> {
  const { number, targets } = await publish();
  expect(targets).toMatchObject([{ status: 'active' }]);
  const directory = fx.publisher.generationDirectory(fx.repoName, 'stable', number);
  const names = [...target.public.keys()].filter((path) => path.startsWith(directory) && path.endsWith('.gz'));
  expect(names).toHaveLength(3);
  const files = await Promise.all(names.map((path) => target.readPublic(path)));
  return files.map((data) => gunzipSync(data ?? '').toString('utf8')).join('');
}

describe('paquet RPM illisible en base', () => {
  it('bloque le canal qui le contient, et ne le bloque plus une fois sorti', async () => {
    await expect(publish()).rejects.toMatchObject({ code: 'PUBLISH_METADATA_INVALID' });
    expect(abandonedLines()).toEqual([]);

    fx.removePackage('acme-outil', VERSION);
    expect(await publish()).toMatchObject({ number: 2, targets: [{ status: 'active' }] });
    const line = { event: ABANDONED, repo: fx.repoName, channel: 'stable', arch: 'x86_64', packageId };
    expect(abandonedLines()).toEqual([expect.objectContaining(line)]);
  });

  it("retiré, n'est cité par aucun index de la génération suivante et n'est même plus relu", async () => {
    const actions = { recorder: new SqliteAuditLog(fx.base.db), newId: ids };
    const retirement = { packageId, cause: 'malware' as const, actor: 'system', now: Date.now() };
    tx(fx.base.db, (t) => retirePackage(t, actions, retirement));
    const content = await publishAndReadIndexes();
    expect(content).toContain('acme-autre');
    expect(content).not.toContain('acme-outil');
    expect(abandonedLines()).toEqual([]);
  });
});
