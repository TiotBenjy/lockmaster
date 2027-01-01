import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type RunningServer, startServer } from '#cli/commands/serve.js';
import { loadConfig } from '#config/load.js';
import { databasePath, openDatabase } from '#db/connection.js';
import { findPackageById, insertPackage } from '#db/repos/packages.js';
import { publishablePackages } from '#db/repos/publication.js';
import { findRepository, listChannels } from '#db/repos/repositories.js';
import { findResignature } from '#db/repos/resignature.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseRpm } from '#formats/rpm/format.js';
import { admitToEntryChannel } from '#pipeline/admission.js';
import { productionGenerators } from '#signer/operations.js';
import { FsBlobs } from '#storage/fs-blobs.js';
import { FakeMalwareScanner } from '#test/fakes/malware-scanner.js';
import { FakeRandom } from '#test/fakes/random.js';
import { FakeVulnScanner } from '#test/fakes/vuln-scanner.js';
import { buildRpm, type RpmSpec } from '#test/fixtures/builders/rpm.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { type InitReady, readyForInit } from '#test/helpers/init.js';
import { advancePackage } from '#test/helpers/publish.js';
import { waitFor } from '#test/helpers/upload-install.js';

// `serve` traite les re-signatures en attente (docs/04 §2.5) : vrais workers d'analyse, vrai signataire par son
// socket, blobs sur disque. Le paquet approuvé est écrit en base : l'upload des RPM n'est pas encore ouvert.

const MIB = 1024 * 1024;
const REPO = 'interne-rpm';
let install: ReturnType<typeof installation>;
let ready: InitReady;
let running: RunningServer | undefined;

beforeAll(async () => {
  install = installation(await freePort(), `\n[scanners.clamav]\nmax_stream_bytes = ${2 * MIB}\n`);
  ready = await readyForInit(install, productionGenerators);
  mkdirSync(join(install.root, 'repo'));
  expect((await cli(ready.initArgs)).code).toBe(0);
  const created = await cli([
    ...['repo', 'create', '--config', install.config, '--name', REPO, '--format', 'rpm'],
    ...['--distro', 'rocky-9', '--arch', 'x86_64', '--channels', 'stable', '--allowed-names', 'acme-*'],
  ]);
  expect(created.stderr).toBe('');
  expect(created.code).toBe(0);
}, 120_000);

afterAll(async () => {
  await running?.stop();
  await ready.stop();
  install.cleanup();
});

function withDb<T>(read: (db: ReturnType<typeof openDatabase>) => T): T {
  const db = openDatabase(databasePath(install.dataDir), { create: false });
  try {
    return read(db);
  } finally {
    db.close();
  }
}

/** Paquet approuvé, en attente de sa re-signature ; rend son identifiant et l'empreinte du contenu reçu. */
async function approvedRpm(spec: RpmSpec): Promise<{ id: string; original: string }> {
  const bytes = buildRpm(spec);
  const random = new FakeRandom(`serve-resign-${spec.name}`);
  const blobs = new FsBlobs({ blobsDir: join(install.dataDir, 'blobs'), tmpDir: join(install.dataDir, 'tmp'), random });
  async function* content() {
    yield bytes;
  }
  await blobs.write(content(), { maxBytes: MIB });
  const parsed = await parseRpm(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
  const now = Date.now();
  const newId = createIdGenerator({ now: () => new Date(now) }, random);
  const id = newId();
  withDb((db) => {
    const repo = findRepository(db, REPO);
    if (repo === undefined) throw new Error('dépôt absent');
    tx(db, (t) => {
      insertPackage(t, { id, repoId: repo.id, parsed, state: 'received', uploadedBy: null, now });
      advancePackage(t, id, 'approved', now);
      admitToEntryChannel(t, newId, { packageId: id, repoId: repo.id, repoName: REPO, by: null, now });
    });
  });
  return { id, original: parsed.digests.sha256 };
}

/** OBSOLETENAME, OBSOLETEFLAGS, OBSOLETEVERSION : le RPM de test remplace par défaut un paquet d'un autre nom. */
const WITHOUT_OBSOLETES = { omit: [1090, 1114, 1115] };

describe('serve : re-signature des RPM approuvés', () => {
  it('re-signe par le signataire et fait entrer l artefact dans le canal, sauf sur son refus', async () => {
    const { id, original } = await approvedRpm({ name: 'acme-app', ...WITHOUT_OBSOLETES });
    // Obsoletes hors des motifs de la clé : le signataire le refuse même approuvé (ADR-0009).
    const replacing = await approvedRpm({ name: 'acme-remplacant' });
    const scanners = { malware: new FakeMalwareScanner(2 * MIB), vulns: new FakeVulnScanner() };
    running = await startServer(loadConfig({ path: install.config, env: {} }), { scanners });

    await waitFor(() => withDb((db) => findResignature(db, id)?.completedAt !== null));
    await waitFor(() => withDb((db) => findPackageById(db, replacing.id)?.state === 'error'));

    withDb((db) => {
      const pkg = findPackageById(db, id);
      expect(pkg?.state).toBe('approved');
      expect(pkg?.artifact).not.toBe(original);
      const channel = listChannels(db, pkg?.repoId ?? '')[0];
      const published = publishablePackages(db, channel?.id ?? '').map((row) => row.sha256);
      expect(published).toEqual([pkg?.artifact]);
      expect(findResignature(db, replacing.id)?.lastError).toBe('SIGNER_CHECK_NAME');
    });
  }, 60_000);
});
