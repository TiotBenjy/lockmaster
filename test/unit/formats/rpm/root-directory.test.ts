// Dossier `/` possédé par un paquet RPM (docs/03 §3.1) : `filesystem` le déclare par le dossier `/` et un
// nom de base vide. Seule forme admise du nom vide ; `/` reste inventorié et publié comme tout dossier.

import { describe, expect, it } from 'vitest';
import type { ContentInventory } from '#domain/content-inventory.js';
import { integrityMatches } from '#domain/policy-integrity.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { rpmFormat } from '#formats/rpm/format.js';
import { rpmFilelistsXml, rpmPrimaryXml } from '#formats/rpm/repodata.js';
import type { RpmRepodataEntry } from '#formats/rpm/repodata.types.js';
import { buildRpm, type RpmSpec, TYPE } from '#test/fixtures/builders/rpm.js';
import { facts } from '#test/fixtures/policy.js';

const options = { limits: DEFAULT_LIMITS };
const ROOT = { name: './', data: '', mode: 0o040555 };
const BIN = { name: './usr/bin', data: '', mode: 0o040755 };

const parse = (spec: RpmSpec) => rpmFormat.parse(new BufferSource(buildRpm(spec)), options);

async function repodataEntry(spec: RpmSpec): Promise<RpmRepodataEntry> {
  const { index, files, control, digests, size } = await parse(spec);
  if (index === undefined || files === undefined) throw new Error("données d'index absentes");
  return { index, files, control, digests, size, href: 'Packages/h/hello-2.10-3.el9.x86_64.rpm' };
}

async function inventoryOf(spec: RpmSpec): Promise<ContentInventory> {
  for await (const stream of rpmFormat.innerStreams(new BufferSource(buildRpm(spec)), options)) {
    if (stream.inventory !== undefined) return stream.inventory();
  }
  throw new Error('inventaire absent');
}

const fileLines = (chunks: Iterable<string>): string[] =>
  [...chunks]
    .join('')
    .split('\n')
    .filter((line) => /^<file[ >]/.test(line));

describe('dossier / dans un paquet RPM', () => {
  it('est lu, et relevé comme dossier', async () => {
    const parsed = await parse({ files: [ROOT, BIN] });
    expect(parsed.files).toEqual(['/', '/usr/bin']);
    expect(parsed.index?.directories).toEqual([0, 1]);
  });

  it("figure dans filelists.xml et pas dans primary.xml, où il n'est pas un fichier primaire", async () => {
    const entry = await repodataEntry({ files: [ROOT, BIN, { name: './etc/acme', data: 'x', mode: 0o100644 }] });
    expect(fileLines(rpmFilelistsXml([entry]))).toEqual([
      '<file type="dir">/</file>',
      '<file type="dir">/usr/bin</file>',
      '<file>/etc/acme</file>',
    ]);
    expect(fileLines(rpmPrimaryXml([entry]))).toEqual(['<file>/etc/acme</file>']);
  });

  it.each<[string, RpmSpec]>([
    ['nom vide dans un autre dossier', { files: [{ name: './usr/bin/', data: '', mode: 0o040755 }] }],
    ['fichier ordinaire', { files: [{ ...ROOT, mode: 0o100644 }] }],
    [
      'lien symbolique',
      { files: [{ ...ROOT, mode: 0o120777 }], tags: [{ tag: 1036, type: TYPE.STRING_ARRAY, value: ['/etc'] }] },
    ],
    ['périphérique', { files: [{ ...ROOT, mode: 0o060600 }] }],
    ['doublon', { files: [ROOT, BIN, ROOT] }],
    [
      'doublon par deux entrées de DIRNAMES',
      {
        files: [ROOT, ROOT],
        tags: [
          { tag: 1116, type: TYPE.INT32, value: [0, 1] },
          { tag: 1118, type: TYPE.STRING_ARRAY, value: ['/', '/'] },
        ],
      },
    ],
    ['modes absents', { files: [ROOT], omit: [1030] }],
    // Le premier mode dirait « dossier », mais l'association fichier -> mode n'est plus sûre.
    ['modes en nombre inégal', { files: [ROOT, BIN], tags: [{ tag: 1030, type: TYPE.INT16, value: [0o040555] }] }],
  ])('refuse : %s (FORMAT_INVALID, nom de fichier ou modes)', async (_label, spec) => {
    await expect(parse(spec)).rejects.toMatchObject({
      code: 'FORMAT_INVALID',
      message: expect.stringMatching(/nom de fichier invalide|dossier \/|FILEMODES/),
    });
  });
});

describe("dossier / dans l'inventaire de sécurité (SEC-02)", () => {
  const rulesFor = (content: ContentInventory): string[] =>
    integrityMatches(facts({ content }), { allowMaintainerScripts: false }).map((match) => match.ruleId);

  it('compte / sans rien relever pour le mode et le propriétaire de filesystem', async () => {
    const content = await inventoryOf({ files: [ROOT] });
    expect(content).toMatchObject({ entries: 1, worldWritable: [], sensitiveWritable: [], nonRootOwned: [] });
    expect(rulesFor(content)).toEqual([]);
  });

  it.each<[string, RpmSpec, Partial<ContentInventory>]>([
    [
      'modifiable par tous',
      { files: [{ ...ROOT, mode: 0o040777 }] },
      { worldWritable: ['/'], sensitiveWritable: ['/'] },
    ],
    // Le bit collant protège les entrées présentes, pas la création de nouvelles : toujours relevé.
    ['modifiable par tous avec bit collant', { files: [{ ...ROOT, mode: 0o041777 }] }, { sensitiveWritable: ['/'] }],
    ['modifiable par le groupe', { files: [{ ...ROOT, mode: 0o040775 }] }, { sensitiveWritable: ['/'] }],
    [
      'propriétaire non root',
      { files: [ROOT], tags: [{ tag: 1039, type: TYPE.STRING_ARRAY, value: ['nobody'] }] },
      { nonRootOwned: ['/'] },
    ],
  ])('envoie le paquet en revue : / %s', async (_label, spec, expected) => {
    const content = await inventoryOf(spec);
    expect(content).toMatchObject(expected);
    expect(rulesFor(content)).toEqual(['sensitive-content']);
  });
});
