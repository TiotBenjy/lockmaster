import { createHash } from 'node:crypto';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { artifactPublications } from '#db/repos/retirement.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { retirePackage } from '#publish/retire.js';
import { removeRetiredFiles } from '#publish/retire-job.js';
import { publishChannel } from '#publish/service.js';
import type { PublishDeps } from '#publish/types.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { FakeRandom } from '#test/fakes/random.js';
import { createRpmPublishFixture, type RpmPublishFixture, rpmGenerators } from '#test/helpers/publish-rpm.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Retrait d'un RPM dont le fichier a été remplacé après sa publication (rotation de clé) : ses fichiers
// successifs ont chacun leur chemin, et tous sont encore servis (docs/03 §3.2, docs/04 §5).

const VERSION = '1.0-1.el9';
const outil = { name: 'acme-outil', version: '1.0', release: '1.el9', arch: 'x86_64' };
const newId = createIdGenerator({ now: () => new Date() }, new FakeRandom('retrait-rpm'));

let signer: TestSigner;
let fx: RpmPublishFixture;
let target: MemoryTarget;
let deps: PublishDeps;

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() }, rpmGenerators);
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createRpmPublishFixture(signer);
  target = new MemoryTarget('local');
  deps = fx.base.deps([target], { publishers: new Map([['rpm', fx.publisher]]) });
});
afterEach(() => fx.close());

const publish = () => publishChannel(deps, fx.repoName, 'stable');

function pathOf(name: string, bytes: Uint8Array): string {
  const directory = createHash('sha256').update(bytes).digest('hex').slice(0, 16);
  return `rpm/${fx.repoName}/stable/x86_64/Packages/${directory}/${name}-${VERSION}.x86_64.rpm`;
}

/** Publie le paquet, remplace deux fois son fichier, et ne publie que le premier remplacement. */
async function publishThenReplaceTwice(): Promise<{ id: string; served: string[] }> {
  const first = await fx.addPackage(outil);
  const { id } = fx.findPublished('acme-outil', VERSION);
  await publish();
  const second = await fx.replaceFile('acme-outil', VERSION);
  await publish();
  await fx.replaceFile('acme-outil', VERSION);
  return { id, served: [pathOf('acme-outil', first), pathOf('acme-outil', second)] };
}

describe("retrait d'un RPM re-signé après sa publication", () => {
  it('supprime des cibles tous les fichiers sous lesquels il a été publié, et purge leurs générations', async () => {
    const other = pathOf('acme-autre', await fx.addPackage({ ...outil, name: 'acme-autre' }));
    const { id, served } = await publishThenReplaceTwice();
    for (const path of [...served, other]) expect(await target.readPublic(path), path).not.toBeNull();

    const outcome = tx(fx.base.db, (t) =>
      retirePackage(
        t,
        { recorder: new SqliteAuditLog(fx.base.db), newId },
        { packageId: id, cause: 'malware', actor: 'system', now: Date.now() },
      ),
    );
    expect(outcome).toMatchObject({ status: 'retired', purged: 2 });
    expect(await removeRetiredFiles(deps, newId, id)).toEqual({ paths: [...served].sort(), targets: ['local'] });

    for (const path of served) expect(await target.readPublic(path), path).toBeNull();
    expect(await target.readPublic(other)).not.toBeNull();
    const left = fx.base.db.prepare('SELECT path FROM target_file').all();
    expect(left).toEqual([{ path: other }]);
  });

  it("ne compte pas les paquets d'un autre dépôt", async () => {
    await publishThenReplaceTwice();
    const { sha256 } = fx.findPublished('acme-outil', VERSION);
    expect(artifactPublications(fx.base.db, fx.repo().id, sha256)).toHaveLength(2);
    expect(artifactPublications(fx.base.db, 'autre-depot', sha256)).toEqual([]);
  });
});
