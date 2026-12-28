import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { FileByteSource } from '#storage/file-source.js';
import { describeByteSourceContract } from '#test/contracts/byte-source.contract.js';

// Source de lecture sur fichier (blob stocké) : même contrat que la source en mémoire ; un fichier plus
// court que la taille annoncée et un lien symbolique sont refusés.

const directory = mkdtempSync(join(tmpdir(), 'lockmaster-file-source-'));
afterAll(() => rmSync(directory, { recursive: true, force: true }));
let fileCounter = 0;

function fileWith(content: Uint8Array): string {
  fileCounter++;
  const path = join(directory, `contenu-${fileCounter}`);
  writeFileSync(path, content);
  return path;
}

describeByteSourceContract((content) => new FileByteSource(fileWith(content), content.length));

describe('FileByteSource', () => {
  it('lève FORMAT_TRUNCATED si le fichier est plus court que la taille annoncée', async () => {
    const source = new FileByteSource(fileWith(new Uint8Array(10)), 20);
    await expect(source.read(5, 10)).rejects.toMatchObject({ code: 'FORMAT_TRUNCATED' });
  });

  it('ne suit pas un lien symbolique (BLOB_NOT_FOUND, comme un blob absent)', async () => {
    const target = fileWith(new Uint8Array(8));
    const link = join(directory, 'lien');
    symlinkSync(target, link);
    await expect(new FileByteSource(link, 8).read(0, 8)).rejects.toMatchObject({ code: 'BLOB_NOT_FOUND' });
  });
});
