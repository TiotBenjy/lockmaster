import { describe, expect, it } from 'vitest';
import { apkFormat } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { debFormat } from '#formats/deb/format.js';
import type { PackageFormat } from '#formats/package-format.js';
import { buildApk } from '#test/fixtures/builders/apk.js';
import { buildDeb } from '#test/fixtures/builders/deb.js';
import type { TarSpec } from '#test/fixtures/builders/tar.js';

// L'inventaire d'un apk dit si apk écrira une ligne `F:` pour lui (docs/03 §4.3) : le chemin brut en décide, et
// l'inventaire ne garde que des chemins normalisés.

async function directoryLine(format: PackageFormat, bytes: Uint8Array): Promise<boolean | undefined> {
  let written: boolean | undefined;
  for await (const stream of format.innerStreams(new BufferSource(bytes), { limits: DEFAULT_LIMITS })) {
    for await (const _chunk of stream.data) {
      // Lecture complète du flux, comme l'antivirus.
    }
    if (stream.inventory !== undefined) written = stream.inventory().writesDirectoryLine;
  }
  return written;
}

const directory = (path: string): TarSpec => ({ path, type: '5', mode: 0o755 });

describe('ligne F: relevée dans un paquet apk', () => {
  it('est vraie dès un dossier explicite', async () => {
    const dataFiles = [directory('usr/'), { path: 'usr/x', data: 'x' }];
    expect(await directoryLine(apkFormat, buildApk({ dataFiles }))).toBe(true);
  });

  it.each(['.cache/', './usr/', 'usr/./x/'])('est fausse pour le seul dossier %s, qu apk ignore', async (path) => {
    expect(await directoryLine(apkFormat, buildApk({ dataFiles: [directory(path)] }))).toBe(false);
  });

  it('est fausse pour un paquet vide', async () => {
    expect(await directoryLine(apkFormat, buildApk({ dataFiles: [] }))).toBe(false);
  });

  it('n est pas relevée pour un autre format', async () => {
    expect(await directoryLine(debFormat, buildDeb())).toBeUndefined();
  });
});
