import { beforeAll, describe, expect, it } from 'vitest';
import {
  compareRpmIdentity,
  repodataClosing,
  repodataOpening,
  repodataPackage,
  rpmFilelistsXml,
  rpmOtherXml,
  rpmPrimaryXml,
} from '#formats/rpm/repodata.js';
import type { RpmRepodataEntry } from '#formats/rpm/repodata.types.js';
import type { RepomdDataType } from '#formats/rpm/repomd.types.js';
import { parseTestRpm } from '#test/helpers/publishable-rpm.js';

// Écriture paquet par paquet : mêmes octets que le document écrit d'un trait, et des morceaux vides pendant les
// parcours qui n'écrivent rien, pour que l'appelant rende la main.

const WHOLE = { primary: rpmPrimaryXml, filelists: rpmFilelistsXml, other: rpmOtherXml };
const FILES = 20_000;
let entries: RpmRepodataEntry[];

async function entryOf(name: string, version: string, path: string): Promise<RpmRepodataEntry> {
  const files = Array.from({ length: FILES }, (_, index) => ({ name: `.${path}${index}` }));
  const { index, files: installed = [], control, digests, size } = await parseTestRpm({ name, version, files });
  if (index?.format !== 'rpm') throw new Error("données d'index absentes");
  return { index, files: installed, control, digests, size, href: `Packages/a/${name}-${version}.rpm` };
}

beforeAll(async () => {
  entries = [
    await entryOf('acme-b', '1.0', '/usr/share/b/'),
    await entryOf('acme-a', '1.10', '/usr/bin/a'),
    await entryOf('acme-a', '1.9', '/usr/share/a/'),
  ];
});

function identityOf({ control, digests }: RpmRepodataEntry) {
  const version = `${control['Version']}-${control['Release']}`;
  return { name: control['Name'] ?? '', version, arch: control['Arch'] ?? '', sha256: digests.sha256 };
}

describe('repodata écrit paquet par paquet', () => {
  it.each<RepomdDataType>(['primary', 'filelists', 'other'])('%s : mêmes octets que le document entier', (type) => {
    const sorted = [...entries].sort((a, b) => compareRpmIdentity(identityOf(a), identityOf(b)));
    expect(sorted.map(({ control }) => `${control['Name']} ${control['Version']}`)).toEqual([
      'acme-a 1.9',
      'acme-a 1.10',
      'acme-b 1.0',
    ]);
    const packages = sorted.map((entry) => [...repodataPackage(type, entry)].join(''));
    const text = repodataOpening(type, entries.length) + packages.join('') + repodataClosing(type);
    expect(text === [...WHOLE[type](entries)].join('')).toBe(true);
  });

  it("rend des morceaux vides quand primary.xml n'a aucun fichier à lister", () => {
    const [entry] = entries;
    if (entry === undefined) throw new Error('paquet absent');
    const chunks = [...repodataPackage('primary', entry)];
    expect(chunks.filter((chunk) => chunk === '').length).toBeGreaterThanOrEqual(2);
  });
});
