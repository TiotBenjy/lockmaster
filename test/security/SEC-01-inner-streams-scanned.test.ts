import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { listJobs } from '#db/repos/jobs.js';
import { findPackageById } from '#db/repos/packages.js';
import { LockmasterError } from '#domain/errors.js';
import { ingestPackage } from '#pipeline/ingest.js';
import { runPipeline } from '#pipeline/run.js';
import type { MalwareScanner } from '#scan/types.js';
import { compress, EXTENSIONS, type FixtureCompression } from '#test/fixtures/builders/compress.js';
import { buildDeb, controlText, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { buildTar, type TarSpec } from '#test/fixtures/builders/tar.js';
import { buildXz, lzma2Uncompressed } from '#test/fixtures/builders/xz.js';
import { ingestDeps, uploader } from '#test/helpers/ingest.js';
import { TEST_MARKER } from '#test/helpers/malware-samples.js';
import { pipelineDeps } from '#test/helpers/pipeline.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// SEC-01 : ClamAV n'ouvre ni l'archive ar d'un .deb ni ses tar compressés. Le pipeline envoie donc à
// l'antivirus le fichier brut PUIS chaque flux interne décompressé (control.tar, data.tar), chacun dans sa
// propre session. Un motif caché dans un script mainteneur ou dans un fichier du paquet, quelle que soit la
// compression, mène au rejet `malware`, jamais levable, et rien n'est publié. Un flux que l'antivirus ne
// peut pas analyser en entier (limite, délai) mène à `error`, jamais à « propre ».

// dpkg n'admet pas bzip2 pour control.tar (deb(5)) : l'analyseur le refuse comme format invalide.
const CONTROL_COMPRESSIONS = ['gzip', 'xz', 'zstd'] as const;
const DATA_COMPRESSIONS = ['gzip', 'xz', 'zstd', 'bzip2'] as const;
let signer: TestSigner;
let fx: PublishFixture;
const UPLOADER = uploader('01KDH0000000000000000000DP', `token:${'01KDH0000000000000000000T1'}`);

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
  createLocalAccount(fx.db, { id: UPLOADER.userId, username: 'ci', passwordHash: 'scrypt$x' as PasswordHash, now: 0 });
  await fx.addPackage('acme-app', '0.9');
});
afterEach(() => fx.close());

const CONTROL = { ...DEFAULT_CONTROL, Package: 'acme-app', Source: 'acme-app', Version: '1.0' };

async function receive(bytes: Uint8Array): Promise<string> {
  async function* body(): AsyncIterable<Uint8Array> {
    yield bytes;
  }
  const result = await ingestPackage(ingestDeps(fx), { repoName: fx.repoName, body: body(), uploader: UPLOADER });
  return result.packageId;
}

/** Le motif ne doit pas apparaître en clair dans le fichier reçu : seul le flux décompressé le révèle. */
function assertHidden(bytes: Uint8Array): void {
  expect(Buffer.from(bytes).includes(TEST_MARKER)).toBe(false);
}

async function expectMalware(bytes: Uint8Array): Promise<void> {
  assertHidden(bytes);
  const id = await receive(bytes);
  const deps = pipelineDeps(fx);
  expect(await runPipeline(deps, id)).toEqual({ status: 'rejected', cause: 'malware' });
  expect(findPackageById(fx.db, id)).toMatchObject({ state: 'rejected', rejection: 'malware' });
  expect(listJobs(fx.db, 'publish')).toEqual([]);
}

/**
 * L'encodeur xz des fixtures n'écrit que des morceaux LZMA2 non compressés : le motif y resterait lisible.
 * Le flux est coupé en deux morceaux au milieu du motif, dont l'en-tête de morceau sépare les deux moitiés.
 */
function xzSplittingMarker(content: Uint8Array): Uint8Array {
  const middle = Buffer.from(content).indexOf(TEST_MARKER) + Math.floor(TEST_MARKER.length / 2);
  const lzma2 = Buffer.concat([
    lzma2Uncompressed(content.subarray(0, middle), false),
    lzma2Uncompressed(content.subarray(middle)),
  ]);
  return buildXz({ blocks: [{ lzma2, content }] });
}

function compressHiding(tar: Uint8Array, compression: FixtureCompression): Uint8Array {
  if (compression === 'xz') return xzSplittingMarker(tar);
  return compress(tar, compression);
}

/** Paquet dont le membre `member` (control ou data) contient le motif, compressé en `compression`. */
function trappedDeb(member: 'control' | 'data', compression: FixtureCompression): Uint8Array {
  const controlEntries: TarSpec[] = [
    { path: './', type: '5', mode: 0o755 },
    { path: './control', data: controlText(CONTROL) },
  ];
  if (member === 'control') {
    controlEntries.push({ path: './postinst', data: `#!/bin/sh\n# ${TEST_MARKER}\nexit 0\n`, mode: 0o755 });
  }
  const dataFiles: TarSpec[] = [{ path: './usr/share/acme/piege', data: `contenu ${TEST_MARKER} piégé` }];
  return buildDeb({
    control: CONTROL,
    members: (parts) => {
      const tar = member === 'control' ? buildTar(controlEntries) : buildTar(dataFiles);
      const trapped = { name: `${member}.tar${EXTENSIONS[compression]}`, data: compressHiding(tar, compression) };
      if (member === 'control') return [parts.binary, trapped, parts.data];
      return [parts.binary, parts.control, trapped];
    },
  });
}

it.each(CONTROL_COMPRESSIONS)('détecte le motif caché dans un script mainteneur (control.tar en %s)', async (c) => {
  await expectMalware(trappedDeb('control', c));
});

it.each(DATA_COMPRESSIONS)('détecte le motif caché dans un fichier du paquet (data.tar en %s)', async (c) => {
  await expectMalware(trappedDeb('data', c));
});

describe('antivirus qui ne peut pas tout lire', () => {
  it.each(['CLAMAV_LIMITS_EXCEEDED', 'CLAMAV_STREAM_TOO_LARGE', 'CLAMAV_TIMEOUT'])(
    'met le paquet en error quand un flux interne rend %s',
    async (code) => {
      const id = await receive(buildDeb({ control: CONTROL }));
      const deps = pipelineDeps(fx);
      let sessions = 0;
      const partial: MalwareScanner = {
        scan: async (data, signal) => {
          sessions++;
          if (sessions === 1) return deps.malware.scan(data, signal);
          throw new LockmasterError(code, 'flux non analysé en entier');
        },
        health: async () => {},
        signatureVersion: () => deps.malware.signatureVersion(),
      };
      await expect(runPipeline({ ...deps, malware: partial }, id)).rejects.toMatchObject({ code });
      expect(findPackageById(fx.db, id)?.state).toBe('error');
      expect(listJobs(fx.db, 'publish')).toEqual([]);
    },
  );
});

describe('flux interne tronqué', () => {
  // Les décodeurs xz et bzip2 rendent des données avant de vérifier la fin du flux (CRC, index) : un verdict
  // « propre » sur un flux dont la décompression échoue ne compte pas (docs/09 M4, reporté de M1).
  it.each(['xz', 'bzip2'] as const)('data.tar.%s tronqué : error, jamais d analyse antivirus « propre »', async (c) => {
    const tar = buildTar([{ path: './usr/share/acme/fichier', data: 'contenu ordinaire\n'.repeat(500) }]);
    const compressed = compress(tar, c);
    const truncated = compressed.subarray(0, compressed.length - 12);
    const bytes = buildDeb({
      control: CONTROL,
      members: (parts) => [parts.binary, parts.control, { name: `data.tar${EXTENSIONS[c]}`, data: truncated }],
    });
    const id = await receive(bytes);
    await expect(runPipeline(pipelineDeps(fx), id)).rejects.toBeInstanceOf(Error);
    expect(findPackageById(fx.db, id)?.state).toBe('error');
    const clamav = fx.db.prepare("SELECT status FROM scan_run WHERE package_id = ? AND scanner = 'clamav'").all(id);
    expect(clamav).not.toContainEqual({ status: 'pass' });
    expect(listJobs(fx.db, 'publish')).toEqual([]);
  });
});
