import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { readPackageMetadata } from '#db/repos/package-metadata.js';
import { insertPackage } from '#db/repos/packages.js';
import { tx } from '#db/tx.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseRpm } from '#formats/rpm/format.js';
import { rpmFilelistsXml, rpmOtherXml, rpmPrimaryXml } from '#formats/rpm/repodata.js';
import type { RpmRepodataEntry } from '#formats/rpm/repodata.types.js';
import { buildRpm } from '#test/fixtures/builders/rpm.js';
import { rpmAtLimits } from '#test/fixtures/rpm-at-limits.js';

// Un paquet accepté par le parseur doit toujours pouvoir être enregistré puis décrit dans l'index du dépôt :
// sinon, une fois approuvé, il bloquerait la publication de tout son canal.

/** 64 Kio, plus au pire un changelog : auteur et texte de 64 Kio, dont chaque `&` s'écrit sur cinq. */
const MAX_CHUNK = 1024 * 1024;

describe('paquet rpm à toutes les limites', () => {
  let db: Db;
  let entry: RpmRepodataEntry;

  beforeAll(async () => {
    db = openDatabase(':memory:', { create: true });
    migrateDatabase(db, 0);
    db.pragma('foreign_keys = OFF');
    const parsed = await parseRpm(new BufferSource(buildRpm(rpmAtLimits())), { limits: DEFAULT_LIMITS });
    tx(db, (t) => insertPackage(t, { id: 'P', repoId: 'R', parsed, state: 'received', uploadedBy: null, now: 1 }));
    const row = db.prepare('SELECT metadata, files FROM package_version').get() as { metadata: string; files: string };
    const { control, index, files } = readPackageMetadata(row);
    if (files === undefined) throw new Error('liste des fichiers absente');
    const href = `Packages/l/${parsed.name}-${parsed.version}.${parsed.arch}.rpm`;
    entry = { control, index, files, digests: parsed.digests, size: parsed.size, href };
  }, 120_000);

  afterAll(() => db.close());

  it('approche à moins de 1 % les bornes sur le texte XML', () => {
    const escapedBytes = (text: string): number => Buffer.byteLength(text.replaceAll('&', '&amp;'));
    let paths = 0;
    for (const path of entry.files) paths += escapedBytes(path);
    let relations = 0;
    for (const { name, version = '', release } of Object.values(entry.index?.relations ?? {}).flat()) {
      relations += escapedBytes(name) + version.length;
      if (release !== undefined) relations += release.length + 1;
    }
    expect(paths / (24 * 1024 * 1024)).toBeGreaterThan(0.99);
    expect(relations / (8 * 1024 * 1024)).toBeGreaterThan(0.99);
  });

  it.each([
    ['primary', rpmPrimaryXml, '<file', 500_000],
    ['filelists', rpmFilelistsXml, '<file ', 250_000],
    ['other', rpmOtherXml, '<changelog', 10],
  ] as const)(
    '%s.xml est écrit en entier, par morceaux bornés',
    (_name, generate, element, expected) => {
      let largest = 0;
      let elements = 0;
      let last = '';
      for (const chunk of generate([entry])) {
        largest = Math.max(largest, chunk.length);
        elements += chunk.split(element).length - 1;
        last = chunk;
      }
      expect(elements).toBe(expected);
      expect(last).toMatch(/^<\/\w+>\n$/);
      expect(largest).toBeLessThanOrEqual(MAX_CHUNK);
    },
    120_000,
  );
});
