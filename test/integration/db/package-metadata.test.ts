import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { readPackageMetadata } from '#db/repos/package-metadata.js';
import { insertPackage } from '#db/repos/packages.js';
import { tx } from '#db/tx.js';
import type { ParsedPackage } from '#domain/package.js';
import { parseApk } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseDeb } from '#formats/deb/format.js';
import { parseRpm } from '#formats/rpm/format.js';
import { buildApk, DEFAULT_PKGINFO } from '#test/fixtures/builders/apk.js';
import { buildDeb } from '#test/fixtures/builders/deb.js';
import { buildRpm, type RpmTag, TYPE } from '#test/fixtures/builders/rpm.js';

// Colonne package_version.metadata : champs de contrôle seuls (deb) ou avec les données d'index (rpm).

const options = { limits: DEFAULT_LIMITS };
const LONG_DEB_CONTROL =
  'Package: hello\nVersion: 1\nArchitecture: amd64\nMaintainer: Test <test@example.org>\n' +
  `Description: ${'a'.repeat(65_000)}\n`;
const LONG_RPM_TEXTS: RpmTag[] = [1004, 1005].map((tag) => ({ tag, type: TYPE.I18N, value: ['a'.repeat(65_536)] }));

/** .PKGINFO à la description longue, ou aux clés répétées réunies en une seule valeur. */
function longApk(descriptionBytes: number, dependencies: number): (readonly [string, string])[] {
  const others = DEFAULT_PKGINFO.filter(([key]) => key !== 'pkgdesc');
  const depends = Array.from({ length: dependencies }, (_, index) => ['depend', `so:lib${index}.so`] as const);
  return [...others, ['pkgdesc', 'a'.repeat(descriptionBytes)], ...depends];
}

let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, 0);
  // Ces tests portent sur une colonne : le dépôt propriétaire n'est pas créé.
  db.pragma('foreign_keys = OFF');
});
afterEach(() => db.close());

function stored(parsed: ParsedPackage): { metadata: string; files: string | null } {
  tx(db, (t) => insertPackage(t, { id: 'P1', repoId: 'R1', parsed, state: 'received', uploadedBy: null, now: 1 }));
  return db.prepare('SELECT metadata, files FROM package_version').get() as { metadata: string; files: string | null };
}

describe('package_version.metadata', () => {
  it("rpm : rend les champs de contrôle et les données d'index enregistrés", async () => {
    const parsed = await parseRpm(new BufferSource(buildRpm({ epoch: 1 })), options);
    const row = stored(parsed);
    expect(readPackageMetadata(row)).toEqual({ control: parsed.control, index: parsed.index, files: parsed.files });
    expect(JSON.parse(row.files ?? '')).toEqual(parsed.files);
  });

  it('rpm : la liste des fichiers reste dans la seule colonne files', async () => {
    const files = Array.from({ length: 2000 }, (_, number) => ({ name: `./srv/fichier-${number}` }));
    const row = stored(await parseRpm(new BufferSource(buildRpm({ files })), options));
    expect(row.metadata).not.toContain('fichier-');
    expect(row.metadata.length).toBeLessThan(5000);
  });

  it('deb : garde la forme existante, les champs de contrôle seuls', async () => {
    const parsed = await parseDeb(new BufferSource(buildDeb()), options);
    const row = stored(parsed);
    expect(JSON.parse(row.metadata)).toEqual(parsed.control);
    expect(readPackageMetadata(row)).toEqual({ control: parsed.control });
  });

  it.each<[string, () => Promise<ParsedPackage>]>([
    ['deb : champ de 64 Kio', () => parseDeb(new BufferSource(buildDeb({ control: LONG_DEB_CONTROL })), options)],
    ['rpm : textes de 64 Kio', () => parseRpm(new BufferSource(buildRpm({ tags: LONG_RPM_TEXTS })), options)],
    ['apk : pkgdesc de 70 Ko', () => parseApk(new BufferSource(buildApk({ pkginfo: longApk(70_000, 0) })), options)],
    ['apk : 20 000 dépendances', () => parseApk(new BufferSource(buildApk({ pkginfo: longApk(1, 20_000) })), options)],
    [
      'apk : .PKGINFO proche de 1 Mio',
      () => parseApk(new BufferSource(buildApk({ pkginfo: longApk(1_047_000, 0) })), options),
    ],
  ])('tout paquet accepté se relit (%s)', async (_label, parse) => {
    const parsed = await parse();
    expect(readPackageMetadata(stored(parsed)).control).toEqual(parsed.control);
  });

  it.each([
    ['JSON illisible', '{'],
    ['tableau', '[]'],
    ['champ de contrôle de plus de 1 Mio', JSON.stringify({ pkgdesc: 'a'.repeat(1_048_577) })],
    ['champ de contrôle non textuel', '{"Name":1}'],
    ["données d'index incomplètes", '{"control":{"Name":"a"},"index":{"format":"rpm"}}'],
    ["format d'index inconnu", '{"control":{},"index":{"format":"autre"}}'],
    ['index absent à côté de control', '{"control":{"Name":"a"}}'],
  ])('refuse : %s', (_label, metadata) => {
    expect(() => readPackageMetadata({ metadata, files: '[]' })).toThrow(
      expect.objectContaining({ code: 'PACKAGE_METADATA_INVALID' }),
    );
  });
});
