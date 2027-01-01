import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { addChannelEntry } from '#db/repos/packages.js';
import { listChannels } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import { assertEntriesStillPublishable } from '#publish/retire-guards.js';
import { addParsedPackage, insertFormatRepository, rpmPackage } from '#test/helpers/format-repository.js';

// La garde tourne dans la transaction qui enregistre la génération : elle tient à la fois la base et le fil
// principal. Les métadonnées d'un grand canal pèsent des centaines de Mo et ne lui servent à rien.

let db: Db;

beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, Date.now());
});
afterEach(() => {
  vi.restoreAllMocks();
  db.close();
});

describe('assertEntriesStillPublishable', () => {
  it('compare les fichiers sans lire les métadonnées des paquets', async () => {
    const repo = insertFormatRepository(db, 'rpm');
    const channelId = listChannels(db, repo.id)[0]?.id ?? '';
    const parsed = await rpmPackage();
    const packageId = addParsedPackage(db, repo, parsed, 'approved');
    tx(db, (t) => addChannelEntry(t, channelId, packageId, null, Date.now()));

    const prepare = vi.spyOn(db, 'prepare');
    const published = { artifact: parsed.digests.sha256 };
    expect(() => tx(db, (t) => assertEntriesStillPublishable(t, channelId, [published]))).not.toThrow();
    const unknown = { artifact: 'f'.repeat(64) };
    expect(() => tx(db, (t) => assertEntriesStillPublishable(t, channelId, [published, unknown]))).toThrow(
      expect.objectContaining({ code: 'PUBLISH_CONTENT_CHANGED' }),
    );

    const queries = prepare.mock.calls.map(([sql]) => sql).filter((sql) => sql.includes('package_version'));
    expect(queries.length).toBeGreaterThan(0);
    for (const sql of queries) expect(sql).not.toContain('metadata');
  });
});
