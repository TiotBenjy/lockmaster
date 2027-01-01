import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { JobRecord } from '#db/repos/jobs.types.js';
import { findPackageById } from '#db/repos/packages.js';
import type { RepositoryRecord } from '#db/repos/repositories.js';
import type { ParsedPackage } from '#domain/package.js';
import { MAX_SIGNED_CONTENT_BYTES } from '#domain/signer-protocol.js';
import { pipelineJobHandler } from '#pipeline/run.js';
import type { PackageAnalyzer } from '#pipeline/sandbox/types.js';
import { PLAIN_CONTENT } from '#test/fixtures/policy.js';
import { addParsedPackage, insertFormatRepository, rpmPackage } from '#test/helpers/format-repository.js';
import { pipelineDeps } from '#test/helpers/pipeline.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Paquet que le signataire refuserait, arrivé jusqu'au pipeline sans être passé par la réception : il finit en
// `error` au premier passage, jamais bloqué en `scanning` ni proposé à une revue qui ne pourrait pas l'approuver.

let signer: TestSigner;
let fx: PublishFixture;
let repo: RepositoryRecord;

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
  repo = insertFormatRepository(fx.db, 'rpm');
});
afterEach(() => fx.close());

/** Passe le paquet dans le pipeline comme un job ; rend son état et sa dernière analyse. */
async function analyze(parsed: ParsedPackage) {
  const id = addParsedPackage(fx.db, repo, parsed);
  const analyzer: PackageAnalyzer = {
    parse: async () => parsed,
    inspect: async () => ({ streams: ['payload'], inventory: PLAIN_CONTENT }),
  };
  // Le contenu envoyé à l'antivirus est indifférent ici : n'importe quel fichier lisible convient.
  const blobs = { filePath: () => import.meta.filename };
  const handler = pipelineJobHandler(pipelineDeps(fx, { analyzer, blobs }));
  const job: JobRecord = {
    id: 'job-1',
    kind: 'pipeline.run',
    payload: { packageId: id },
    state: 'running',
    attempts: 1,
    runAfter: 0,
    error: null,
    dedupeKey: null,
  };
  await handler(job, new AbortController().signal);
  const run = fx.db
    .prepare('SELECT scanner, status, summary FROM scan_run WHERE package_id = ? ORDER BY rowid DESC LIMIT 1')
    .get(id) as { scanner: string; status: string; summary: string };
  return { state: findPackageById(fx.db, id)?.state, ...run };
}

const refused = (code: string) => ({
  state: 'error',
  scanner: 'policy',
  status: 'error',
  summary: JSON.stringify({ code }),
});

describe('paquet que le signataire refuserait', () => {
  it('finit en error, sans rejouer le job, quand la politique l aurait approuvé', async () => {
    addParsedPackage(fx.db, repo, await rpmPackage({ version: '0.9' }), 'approved');
    const parsed = await rpmPackage({}, { obsoletes: ['openssh-server'] });
    expect(await analyze(parsed)).toEqual(refused('PKG_CLAIM_NOT_ALLOWED'));
  });

  it('finit en error plutôt qu en revue pour un nom nouveau', async () => {
    const parsed = await rpmPackage();
    if (parsed.index?.format !== 'rpm') throw new Error('index rpm attendu');
    const headerRange = { start: 0, end: MAX_SIGNED_CONTENT_BYTES + 1 };
    const tooLarge = { ...parsed, index: { ...parsed.index, headerRange } };
    expect(await analyze(tooLarge)).toEqual(refused('PKG_NOT_SIGNABLE'));
  });
});
