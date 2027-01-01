import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { listJobs } from '#db/repos/jobs.js';
import type { RepositoryRecord } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import type { ParsedPackage } from '#domain/package.js';
import { admitToEntryChannel } from '#pipeline/admission.js';
import { addParsedPackage, apkPackage, insertFormatRepository, rpmPackage } from '#test/helpers/format-repository.js';

// Dernier contrôle avant le canal : un paquet que le signataire refuserait n'y entre jamais, quelle que soit la
// voie (pipeline, approbation humaine, import), sinon il bloquerait les publications suivantes du canal.

let db: Db;

beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, Date.now());
});
afterEach(() => {
  db.close();
});

function admit(repo: RepositoryRecord, parsed: ParsedPackage): string {
  const packageId = addParsedPackage(db, repo, parsed, 'approved');
  const input = { packageId, repoId: repo.id, repoName: repo.name, by: null, now: Date.now() };
  return tx(db, (t) => admitToEntryChannel(t, () => `job-${packageId}`, input));
}

const entries = () => db.prepare('SELECT package_id FROM channel_entry').all();

describe('entrée dans le canal', () => {
  it('refuse un paquet qui revendique un nom hors des motifs, sans rien écrire', async () => {
    const rpm = insertFormatRepository(db, 'rpm');
    const apk = insertFormatRepository(db, 'apk');
    const refused = expect.objectContaining({ code: 'PKG_CLAIM_NOT_ALLOWED' });
    const obsoletes = await rpmPackage({}, { obsoletes: ['openssh-server'] });
    const provides = await apkPackage([['provides', 'openssl=99']]);
    expect(() => admit(rpm, obsoletes)).toThrow(refused);
    expect(() => admit(apk, provides)).toThrow(refused);
    expect(entries()).toEqual([]);
    expect(listJobs(db, 'publish')).toEqual([]);
  });

  it('admet un paquet signable et met en file sa publication', async () => {
    const rpm = insertFormatRepository(db, 'rpm');
    const apk = insertFormatRepository(db, 'apk');
    expect(admit(rpm, await rpmPackage({}, { obsoletes: ['acme-old'] }))).toBe('stable');
    expect(admit(apk, await apkPackage([['provides', 'acme-tools=1.0']]))).toBe('stable');
    expect(entries()).toHaveLength(2);
    expect(listJobs(db, 'publish')).toHaveLength(2);
  });
});
