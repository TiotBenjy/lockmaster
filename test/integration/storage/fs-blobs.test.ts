import { createHash } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { type FileHandle, open } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { FsBlobs } from '#storage/fs-blobs.js';
import { describeBlobStoreContract } from '#test/contracts/blob-store.contract.js';
import { FakeRandom } from '#test/fakes/random.js';
import { makeTree } from '#test/helpers/run-script.js';

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
});

type SyncDirectory = (dir: string) => Promise<void>;

function storage(syncDirectory?: SyncDirectory, files: Record<string, string> = { 'data/keep': '' }) {
  const { root, cleanup } = makeTree(files);
  cleanups.push(cleanup);
  const blobsDir = join(root, 'data/blobs');
  const tmpDir = join(root, 'data/tmp');
  const random = new FakeRandom('blobs');
  const blobs = new FsBlobs(
    syncDirectory === undefined ? { blobsDir, tmpDir, random } : { blobsDir, tmpDir, random, syncDirectory },
  );
  return { root, blobsDir, tmpDir, blobs };
}

// Synchronisation de dossier observée : chaque appel note le dossier et la présence du blob à sa place.
function recordingStorage(files?: Record<string, string>) {
  const events: string[] = [];
  let finalFile = '';
  const setup = storage(async (dir) => {
    events.push(`dir ${dir} blob=${existsSync(finalFile)}`);
  }, files);
  finalFile = finalPath(setup.blobsDir);
  return { ...setup, events, finalFile };
}

// Chemin complet synchronisé pour CONTENT, du dossier du blob au parent de la racine des blobs.
function blobChain(blobsDir: string): string[] {
  const cd = dirname(finalPath(blobsDir));
  return [cd, dirname(cd), join(blobsDir, 'sha256'), blobsDir, dirname(blobsDir)];
}

async function* once(data: Uint8Array): AsyncIterable<Uint8Array> {
  yield data;
}

const CONTENT = new TextEncoder().encode('contenu de paquet\n'.repeat(1000));
const SHA = createHash('sha256').update(CONTENT).digest('hex');
const finalPath = (blobsDir: string) => join(blobsDir, 'sha256', SHA.slice(0, 2), SHA.slice(2, 4), SHA);

describeBlobStoreContract(() => {
  const { blobs } = storage();
  return { store: blobs, writer: blobs, remover: blobs, files: blobs };
});

describe('FsBlobs : stockage sur disque', () => {
  it('range le blob sous sha256/ab/cd/<sha256>, en lecture seule (0440), dossiers en 0750', async () => {
    const { blobsDir, blobs } = storage();
    await blobs.write(once(CONTENT), { maxBytes: 1 << 20 });
    const path = finalPath(blobsDir);
    expect(readFileSync(path)).toEqual(Buffer.from(CONTENT));
    expect(statSync(path).mode & 0o777).toBe(0o440);
    expect(statSync(dirname(path)).mode & 0o777).toBe(0o750);
    expect(statSync(join(blobsDir, 'sha256')).mode & 0o777).toBe(0o750);
  });

  it('ne laisse aucun fichier temporaire, après un succès comme après un échec', async () => {
    const { tmpDir, blobs } = storage();
    await blobs.write(once(CONTENT), { maxBytes: 1 << 20 });
    await blobs.write(once(CONTENT), { maxBytes: 1 << 20 });
    await expect(blobs.write(once(CONTENT), { maxBytes: 10 })).rejects.toMatchObject({ code: 'BLOB_TOO_LARGE' });
    const expectedSha256 = 'f'.repeat(64);
    await expect(blobs.write(once(CONTENT), { maxBytes: 1 << 20, expectedSha256 })).rejects.toMatchObject({
      code: 'BLOB_HASH_MISMATCH',
    });
    expect(readdirSync(tmpDir)).toEqual([]);
  });

  it("ne laisse aucun fichier temporaire après un échec de la source ou une annulation en cours d'écriture", async () => {
    const { tmpDir, blobs } = storage();
    async function* failing(): AsyncIterable<Uint8Array> {
      yield CONTENT.subarray(0, 100);
      throw new Error('source interrompue');
    }
    await expect(blobs.write(failing(), { maxBytes: 1 << 20 })).rejects.toThrow('source interrompue');
    const controller = new AbortController();
    async function* aborting(): AsyncIterable<Uint8Array> {
      yield CONTENT.subarray(0, 100);
      controller.abort();
      yield CONTENT.subarray(100, 200);
    }
    await expect(blobs.write(aborting(), { maxBytes: 1 << 20, signal: controller.signal })).rejects.toMatchObject({
      code: 'BLOB_ABORTED',
    });
    expect(readdirSync(tmpDir)).toEqual([]);
  });

  it('détecte à la lecture un blob altéré à taille égale (BLOB_CORRUPT en fin de flux)', async () => {
    const { blobsDir, blobs } = storage();
    await blobs.write(once(CONTENT), { maxBytes: 1 << 20 });
    const path = finalPath(blobsDir);
    const altered = Buffer.from(CONTENT);
    altered[500] = (altered[500] ?? 0) ^ 1;
    chmodSync(path, 0o640);
    writeFileSync(path, altered);
    // La déduplication ne relit pas le contenu (taille égale) ; la lecture, elle, le vérifie.
    expect((await blobs.write(once(CONTENT), { maxBytes: 1 << 20 })).created).toBe(false);
    const read = async () => {
      for await (const _chunk of blobs.read(SHA)) {
        // lecture complète
      }
    };
    await expect(read()).rejects.toMatchObject({ code: 'BLOB_CORRUPT' });
  });

  it('ne remplace jamais un fichier existant ; une taille différente est signalée comme conflit', async () => {
    const { blobsDir, blobs } = storage();
    const path = finalPath(blobsDir);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, 'contenu altéré');
    chmodSync(path, 0o440);
    await expect(blobs.write(once(CONTENT), { maxBytes: 1 << 20 })).rejects.toMatchObject({ code: 'BLOB_CONFLICT' });
    expect(readFileSync(path, 'utf8')).toBe('contenu altéré');
  });

  it("ne suit pas un lien symbolique posé à l'emplacement du blob", async () => {
    const { root, blobsDir, blobs } = storage();
    const path = finalPath(blobsDir);
    mkdirSync(dirname(path), { recursive: true });
    symlinkSync(join(root, 'ailleurs'), path);
    await expect(blobs.write(once(CONTENT), { maxBytes: 1 << 20 })).rejects.toMatchObject({ code: 'BLOB_CONFLICT' });
    expect(existsSync(join(root, 'ailleurs'))).toBe(false);
    await expect(blobs.has(SHA)).resolves.toBe(false);
  });

  it("synchronise le fichier, puis le lie, puis son dossier et chaque parent jusqu'au parent de la racine préexistante", async () => {
    const { blobsDir, events, finalFile, blobs } = recordingStorage();
    mkdirSync(blobsDir);
    const probe = await open(join(blobsDir, '..', 'keep'), 'r');
    const fileHandle = Object.getPrototypeOf(probe) as FileHandle;
    await probe.close();
    const originalSync = fileHandle.sync;
    const spy = vi.spyOn(fileHandle, 'sync').mockImplementation(function (this: FileHandle) {
      events.push(`file blob=${existsSync(finalFile)}`);
      return originalSync.call(this);
    });
    try {
      await blobs.write(once(CONTENT), { maxBytes: 1 << 20 });
    } finally {
      spy.mockRestore();
    }
    expect(events).toEqual(['file blob=false', ...blobChain(blobsDir).map((dir) => `dir ${dir} blob=true`)]);
  });

  it("synchronise aussi le parent de la racine des blobs quand elle vient d'être créée", async () => {
    const { blobsDir, events, blobs } = recordingStorage();
    await blobs.write(once(CONTENT), { maxBytes: 1 << 20 });
    expect(events.at(-1)).toBe(`dir ${dirname(blobsDir)} blob=true`);
  });

  it('remonte au-delà quand mkdir(tmpDir) a créé un ancêtre commun de la racine des blobs', async () => {
    const { root, blobsDir, events, blobs } = recordingStorage({ keep: '' });
    await blobs.write(once(CONTENT), { maxBytes: 1 << 20 });
    expect(events).toEqual([...blobChain(blobsDir), root].map((dir) => `dir ${dir} blob=true`));
  });

  // Un autre écrivain peut avoir créé et lié sans avoir encore synchronisé : le doublon ne rend la main
  // qu'après avoir synchronisé lui-même tout le chemin.
  it('doublon (EEXIST) : synchronise le dossier du blob et ses parents avant de rendre la main', async () => {
    const { blobsDir, events, blobs } = recordingStorage();
    await blobs.write(once(CONTENT), { maxBytes: 1 << 20 });
    events.splice(0);
    expect((await blobs.write(once(CONTENT), { maxBytes: 1 << 20 })).created).toBe(false);
    expect(events).toEqual(blobChain(blobsDir).map((dir) => `dir ${dir} blob=true`));
  });

  // Racine absente, deux écrivains : un seul crée la racine, mais aucun ne rend la main avant d'avoir
  // lui-même synchronisé son entrée dans le dossier parent.
  it('deux écritures concurrentes, racine absente : chacune synchronise le parent de la racine', async () => {
    const { root, cleanup } = makeTree({ 'data/keep': '' });
    cleanups.push(cleanup);
    const blobsDir = join(root, 'data/blobs');
    const tmpDir = join(root, 'data/tmp');
    const writer = (seed: string, synced: string[]) =>
      new FsBlobs({
        blobsDir,
        tmpDir,
        random: new FakeRandom(seed),
        syncDirectory: async (dir) => void synced.push(dir),
      });
    const syncedA: string[] = [];
    const syncedB: string[] = [];
    const other = new TextEncoder().encode('autre paquet\n'.repeat(1000));
    await Promise.all([
      writer('a', syncedA).write(once(CONTENT), { maxBytes: 1 << 20 }),
      writer('b', syncedB).write(once(other), { maxBytes: 1 << 20 }),
    ]);
    expect(syncedA).toContain(dirname(blobsDir));
    expect(syncedB).toContain(dirname(blobsDir));
  });

  it("ne lit pas à travers un lien symbolique posé à l'emplacement du blob", async () => {
    const { root, blobsDir, blobs } = storage();
    const path = finalPath(blobsDir);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(join(root, 'cible'), CONTENT);
    symlinkSync(join(root, 'cible'), path);
    const read = async () => {
      for await (const _chunk of blobs.read(SHA)) {
        // lecture complète
      }
    };
    await expect(read()).rejects.toMatchObject({ code: 'BLOB_NOT_FOUND' });
  });
});

describe('FsBlobs : échec de synchronisation de dossier (fail-closed)', () => {
  const where = {
    'dossier du blob': (blobsDir: string) => dirname(finalPath(blobsDir)),
    'racine des blobs': (blobsDir: string) => blobsDir,
  };

  it.each([
    ['dossier du blob', 'première écriture'],
    ['racine des blobs', 'première écriture'],
    ['dossier du blob', 'doublon'],
    ['racine des blobs', 'doublon'],
  ] as const)('synchronisation du %s en échec, %s : write rejette et tmp/ reste vide', async (target, kind) => {
    const failure = new Error('fsync de dossier en échec');
    let failOn: string | undefined;
    const { blobsDir, tmpDir, blobs } = storage(async (dir) => {
      if (dir === failOn) throw failure;
    });
    if (kind === 'doublon') await blobs.write(once(CONTENT), { maxBytes: 1 << 20 });
    failOn = where[target](blobsDir);
    await expect(blobs.write(once(CONTENT), { maxBytes: 1 << 20 })).rejects.toBe(failure);
    expect(readdirSync(tmpDir)).toEqual([]);
  });
});
