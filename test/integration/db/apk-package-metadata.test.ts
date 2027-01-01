import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { readPackageMetadata, serializePackageMetadata } from '#db/repos/package-metadata.js';
import { insertPackage } from '#db/repos/packages.js';
import { tx } from '#db/tx.js';
import { parseApk } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { buildApk, DEFAULT_PKGINFO } from '#test/fixtures/builders/apk.js';

// L'identifiant `C:` d'un apk ne figure pas dans .PKGINFO : il est gardé en base avec les champs de contrôle,
// et le publieur n'a pas d'autre source pour écrire l'APKINDEX.

const CHECKSUM = `Q1${'A'.repeat(27)}=`;
const parse = (pkginfo: readonly (readonly [string, string])[] = DEFAULT_PKGINFO) =>
  parseApk(new BufferSource(buildApk({ pkginfo })), { limits: DEFAULT_LIMITS });
const read = (metadata: object) => readPackageMetadata({ metadata: JSON.stringify(metadata), files: null });

let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, 0);
  // Ces tests portent sur une colonne : le dépôt propriétaire n'est pas créé.
  db.pragma('foreign_keys = OFF');
});
afterEach(() => db.close());

describe('package_version.metadata d un apk', () => {
  it("garde l'identifiant C: avec les champs de contrôle", async () => {
    const parsed = await parse();
    tx(db, (t) => insertPackage(t, { id: 'P1', repoId: 'R1', parsed, state: 'received', uploadedBy: null, now: 1 }));
    const row = db.prepare('SELECT metadata, files FROM package_version').get() as { metadata: string; files: null };
    expect(JSON.parse(row.metadata)).toEqual({
      control: parsed.control,
      index: { format: 'apk', indexChecksum: parsed.indexChecksum },
    });
    expect(readPackageMetadata(row)).toEqual({ control: parsed.control, indexChecksum: parsed.indexChecksum });
  });

  it('relit des clés répétées réunies en une valeur de plus de 64 Kio', async () => {
    const triggers = Array.from({ length: 500 }, (_, index) => ['triggers', `/${'a'.repeat(200)}${index}`] as const);
    const parsed = await parse([...DEFAULT_PKGINFO, ...triggers]);
    expect(parsed.control['triggers']?.length).toBeGreaterThan(65_536);
    const metadata = serializePackageMetadata(parsed);
    expect(readPackageMetadata({ metadata, files: null }).control).toEqual(parsed.control);
  });

  it('relit un apk enregistré sans identifiant C:, qui reste alors absent', () => {
    expect(read({ pkgname: 'a' })).toEqual({ control: { pkgname: 'a' } });
  });

  it.each<[string, object]>([
    ['identifiant C: absent', { format: 'apk' }],
    ['identifiant C: mal formé', { format: 'apk', indexChecksum: 'Q1x' }],
    ['ligne ajoutée', { format: 'apk', indexChecksum: `${CHECKSUM}\nP:autre` }],
    ['champ inconnu', { format: 'apk', indexChecksum: CHECKSUM, autre: 1 }],
  ])('refuse : %s', (_label, index) => {
    expect(() => read({ control: { pkgname: 'a' }, index })).toThrow(
      expect.objectContaining({ code: 'PACKAGE_METADATA_INVALID' }),
    );
  });
});
