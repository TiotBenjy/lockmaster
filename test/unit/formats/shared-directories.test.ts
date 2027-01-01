// Dossiers système partagés livrés sans lecture ni traversée pour tous (docs/03 §2.1, `sensitive-content`,
// SEC-02) : rpm applique le mode de `/`, apk celui de `/etc` ou de `/usr`, et plus aucun compte autre que
// root ne peut lire l'hôte. Ce paquet n'a ni script, ni fichier sensible, ni droit d'écriture en trop.

import { describe, expect, it } from 'vitest';
import type { ContentInventory } from '#domain/content-inventory.js';
import { integrityMatches } from '#domain/policy-integrity.js';
import { apkFormat } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { debFormat } from '#formats/deb/format.js';
import type { PackageFormat } from '#formats/package-format.js';
import { rpmFormat } from '#formats/rpm/format.js';
import { buildApk } from '#test/fixtures/builders/apk.js';
import { buildDeb } from '#test/fixtures/builders/deb.js';
import { buildRpm } from '#test/fixtures/builders/rpm.js';
import { facts } from '#test/fixtures/policy.js';

const DIRECTORY = 0o040000;
/** Paquet qui ne livre qu'un dossier, `path` relatif à la racine (`` pour `/`). */
const FORMATS: [string, PackageFormat, (path: string, mode: number) => Uint8Array][] = [
  ['deb', debFormat, (path, mode) => buildDeb({ dataFiles: [{ path: `./${path}`, type: '5', mode }] })],
  ['apk', apkFormat, (path, mode) => buildApk({ dataFiles: [{ path: `./${path}`, type: '5', mode }] })],
  ['rpm', rpmFormat, (path, mode) => buildRpm({ files: [{ name: `./${path}`, data: '', mode: DIRECTORY | mode }] })],
];

async function inventoryOf(format: PackageFormat, bytes: Uint8Array): Promise<ContentInventory> {
  let inventory: ContentInventory | undefined;
  for await (const stream of format.innerStreams(new BufferSource(bytes), { limits: DEFAULT_LIMITS })) {
    for await (const _chunk of stream.data) {
      // Lecture complète du flux, comme l'antivirus.
    }
    if (stream.inventory !== undefined) inventory = stream.inventory();
  }
  if (inventory === undefined) throw new Error('inventaire absent');
  return inventory;
}

const rulesFor = (content: ContentInventory): string[] =>
  integrityMatches(facts({ content }), { allowMaintainerScripts: false }).map((match) => match.ruleId);

describe.each(FORMATS)('dossier partagé sans accès pour tous (%s)', (_name, format, build) => {
  it.each(['', 'usr', 'etc', 'var', 'usr/bin', 'usr/lib', 'usr/sbin', 'usr/share', 'usr/lib64', 'lib', 'bin'])(
    '/%s en 0700 part en revue',
    async (path) => {
      const content = await inventoryOf(format, build(path, 0o700));
      expect(content.sensitivePaths).toEqual([`/${path}`]);
      expect(rulesFor(content)).toEqual(['sensitive-content']);
    },
  );

  it.each(['0000', '0455', '0155', '0515', '0545', '0551', '0554', '0711', '0750'])(
    'un seul bit de 0555 manquant suffit (/etc en %s)',
    async (mode) => {
      expect((await inventoryOf(format, build('etc', Number.parseInt(mode, 8)))).sensitivePaths).toEqual(['/etc']);
    },
  );

  it.each<[string, string]>([
    ['', '0555'],
    ['', '0755'],
    ['usr', '0755'],
    ['usr/bin', '0555'],
    // Dossiers privés légitimes, et dossiers hors de la liste.
    ['etc/monapp', '0750'],
    ['var/lib/monapp', '0700'],
    ['usr/lib/monapp', '0711'],
    ['usr/share/monapp', '0700'],
    ['lib/monapp', '0750'],
    ['bin', '0755'],
    ['lib', '0555'],
    ['srv', '0700'],
    ['opt', '0700'],
    ['run', '0700'],
    ['sbin', '0700'],
    ['lib64', '0700'],
    ['root', '0700'],
  ])('/%s en %s ne part pas en revue', async (path, mode) => {
    expect(rulesFor(await inventoryOf(format, build(path, Number.parseInt(mode, 8))))).toEqual([]);
  });
});
