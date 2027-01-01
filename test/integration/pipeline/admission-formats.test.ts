import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import type { PasswordHash } from '#crypto/password.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { listJobs } from '#db/repos/jobs.js';
import { findPackageById } from '#db/repos/packages.js';
import type { RepositoryRecord } from '#db/repos/repositories.js';
import { putSetting } from '#db/repos/settings.js';
import { tx } from '#db/tx.js';
import type { ParsedPackage } from '#domain/package.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseDeb } from '#formats/deb/format.js';
import { admitToEntryChannel } from '#pipeline/admission.js';
import { decidePackage } from '#pipeline/review.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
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
    expect(entries()).toHaveLength(1);
    expect(listJobs(db, 'publish')).toHaveLength(1);
    expect(listJobs(db, 'package.resign')).toHaveLength(1);
  });

  it('admet un deb sans relire ses métadonnées, que le signataire ne voit pas', async () => {
    const repo = insertFormatRepository(db, 'deb');
    const source = new BufferSource(buildDeb({ control: { ...DEFAULT_CONTROL, Package: 'acme-app' } }));
    const packageId = addParsedPackage(db, repo, await parseDeb(source, { limits: DEFAULT_LIMITS }), 'approved');
    db.prepare(`UPDATE package_version SET metadata = '[]' WHERE id = ?`).run(packageId);
    const input = { packageId, repoId: repo.id, repoName: repo.name, by: null, now: Date.now() };
    expect(tx(db, (t) => admitToEntryChannel(t, () => 'job-deb', input))).toBe('stable');
  });

  it('une approbation humaine refusée laisse le paquet en revue, sans décision', async () => {
    const repo = insertFormatRepository(db, 'rpm');
    const now = Date.now();
    const accountId = '01KDH0000000000000000000RV';
    createLocalAccount(db, { id: accountId, username: 'revue', passwordHash: 'scrypt$x' as PasswordHash, now });
    // Le paquet n'a pas de déposant connu : sans ce réglage, les 4 yeux refuseraient avant l'admission.
    putSetting(db, { key: 'review.allow_self_approval', value: '1', actor: null, now });
    const parsed = await rpmPackage({}, { obsoletes: ['openssh-server'] });
    const packageId = addParsedPackage(db, repo, parsed, 'pending_review');
    let counter = 0;
    const deps = { db, recorder: new SqliteAuditLog(db), newId: () => `id-${counter++}` };
    const author = { accountId, actor: accountId, ip: null };
    const reason = 'remplacement voulu par une équipe qui ne possède pas ce nom';
    // Décision postérieure à l'entrée en revue, comme l'exige la base.
    const decidedAt = Date.now() + 1000;
    const decide = () => decidePackage(deps, { packageId, verdict: 'allow', reason, author, now: decidedAt });
    expect(decide).toThrow(expect.objectContaining({ code: 'PKG_CLAIM_NOT_ALLOWED' }));
    expect(findPackageById(db, packageId)?.state).toBe('pending_review');
    expect(db.prepare('SELECT id FROM decision').all()).toEqual([]);
    expect(entries()).toEqual([]);
  });
});
