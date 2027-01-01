import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { removeChannelEntry } from '#db/repos/packages.js';
import { generationEntries } from '#db/repos/publication.js';
import { findRepository } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import { generationPaths } from '#publish/build.js';
import { publisherFor } from '#publish/publishers.js';
import { finishOnTarget } from '#publish/push.js';
import { publishChannel } from '#publish/service.js';
import type { BuiltGeneration } from '#publish/types.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Ramassage après une bascule (ADR-0003, précision du 2027-01-01) : la génération que les liens désignent
// n'est jamais ramassée, même quand des générations de numéro supérieur sont encore sur la cible (retour
// à une génération plus ancienne, rollback de M8). Sans cette règle, avec deux générations gardées, la
// génération servie serait la troisième plus récente et serait effacée avec ses fichiers.

let signer: TestSigner;
let fx: PublishFixture;

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
});
afterEach(() => fx.close());

/** Génération `number` du canal stable telle que le publieur la décrit, sans la reconstruire. */
function servedGeneration(number: number): BuiltGeneration {
  const repo = findRepository(fx.db, fx.repoName);
  const key = repo?.signingKey;
  if (repo === undefined || key === null || key === undefined) throw new Error('dépôt ou clé absent');
  const publisher = publisherFor(undefined, repo.format);
  const channel = fx.channel();
  return {
    repoName: repo.name,
    channelId: channel.id,
    suite: channel.name,
    number,
    publisher,
    key,
    ...generationPaths(publisher, { repo, channel: channel.name, number }),
    files: new Map(),
    entries: generationEntries(fx.db, channel.id, number),
  };
}

describe('ramassage de la génération servie', () => {
  it('garde la génération servie et ses fichiers quand des générations plus récentes sont sur la cible', async () => {
    const target = new MemoryTarget('local');
    const keepAll = fx.deps([target], { generationsKept: 10 });
    const oldId = await fx.addPackage('acme-ancien', '1.0-1');
    await publishChannel(keepAll, fx.repoName, 'stable');
    tx(fx.db, (t) => removeChannelEntry(t, fx.channel().id, oldId));
    await fx.addPackage('acme-outil', '1.0-1');
    await publishChannel(keepAll, fx.repoName, 'stable');
    await publishChannel(keepAll, fx.repoName, 'stable');

    // Situation construite : les liens reviennent à la génération 1, les 2 et 3 restent sur la cible.
    const served = servedGeneration(1);
    for (const link of served.links) await target.switchLink(link.path, link.target);
    tx(fx.db, (t) => {
      t.prepare("UPDATE target_generation SET state = 'superseded' WHERE target = 'local'").run();
      t.prepare("UPDATE target_generation SET state = 'active' WHERE target = 'local' AND number = 1").run();
    });

    await finishOnTarget(fx.deps([target], { generationsKept: 2 }), target, served);

    const oldFile = `apt/${fx.repoName}/pool/main/a/acme-ancien/acme-ancien_1.0-1_amd64.deb`;
    expect(target.public.has(`${served.directory}/InRelease`)).toBe(true);
    expect(target.public.has(oldFile)).toBe(true);
    for (const link of served.links) expect(await target.readLink(link.path)).toBe(link.target);
    const state = fx.db.prepare("SELECT state FROM target_generation WHERE target = 'local' AND number = 1").get();
    expect(state).toEqual({ state: 'active' });
  });
});
