import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { findPackageDescription } from '#db/repos/packages.js';
import type { RepositoryRecord } from '#db/repos/repositories.js';
import { MAX_SIGNED_CONTENT_BYTES } from '#domain/signer-protocol.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseRpm } from '#formats/rpm/format.js';
import { FORMAT_RULES } from '#pipeline/format-rules/registry.js';
import { assertAccepted, assertNoPathCollision } from '#pipeline/reception-rules.js';
import { buildRpm } from '#test/fixtures/builders/rpm.js';
import { addParsedPackage, apkPackage, insertFormatRepository, rpmPackage } from '#test/helpers/format-repository.js';
import { OBSOLETES_TAGS } from '#test/helpers/resign.js';

// Règles de réception propres aux formats rpm et apk (docs/04 §2.2), appelées directement : l'upload de ces
// formats reste refusé.

let db: Db;
let rpm: RepositoryRecord;
let apk: RepositoryRecord;

beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, Date.now());
  rpm = insertFormatRepository(db, 'rpm');
  apk = insertFormatRepository(db, 'apk');
});
afterEach(() => {
  db.close();
});

const refusal = (code: string) => expect.objectContaining({ code });

describe('architecture', () => {
  it('accepte noarch, et refuse une architecture non publiée ou le « all » de Debian', async () => {
    const rpmNoarch = await rpmPackage({ arch: 'noarch' });
    expect(() => assertAccepted(rpm, rpmNoarch)).not.toThrow();
    for (const arch of ['aarch64', 'all']) {
      const parsed = await rpmPackage({ arch });
      expect(() => assertAccepted(rpm, parsed)).toThrow(refusal('PKG_ARCH_NOT_ALLOWED'));
    }
    const noarch = await apkPackage([], { arch: 'noarch' });
    expect(() => assertAccepted(apk, noarch)).not.toThrow();
    const all = await apkPackage([], { arch: 'all' });
    expect(() => assertAccepted(apk, all)).toThrow(refusal('PKG_ARCH_NOT_ALLOWED'));
  });
});

describe('chemin publié', () => {
  it('refuse deux RPM qui ne diffèrent que par leur epoch, zéro explicite compris', async () => {
    addParsedPackage(db, rpm, await rpmPackage({ version: '1.0' }));
    for (const epoch of [0, 1]) {
      const parsed = await rpmPackage({ version: '1.0', epoch });
      expect(() => assertNoPathCollision(db, rpm, parsed)).toThrow(refusal('PKG_PATH_COLLISION'));
    }
  });

  it('accepte une autre release ou une autre architecture', async () => {
    addParsedPackage(db, rpm, await rpmPackage({ version: '1.0', release: '1' }));
    for (const spec of [{ release: '2' }, { release: '1', epoch: 1, arch: 'noarch' }]) {
      const parsed = await rpmPackage({ version: '1.0', ...spec });
      expect(() => assertNoPathCollision(db, rpm, parsed)).not.toThrow();
    }
  });

  it('accepte deux versions apk de même rang, aux noms de fichiers différents', async () => {
    addParsedPackage(db, apk, await apkPackage([], { pkgver: '1.0-r0' }));
    const parsed = await apkPackage([], { pkgver: '1.0-r00' });
    expect(() => assertNoPathCollision(db, apk, parsed)).not.toThrow();
  });

  it('accepte une même version apk en noarch et en x86_64, publiées dans deux dossiers', async () => {
    addParsedPackage(db, apk, await apkPackage([], { pkgver: '1.0-r0', arch: 'noarch' }), 'approved');
    const parsed = await apkPackage([], { pkgver: '1.0-r0', arch: 'x86_64' });
    expect(() => assertNoPathCollision(db, apk, parsed)).not.toThrow();
    const fileOf = (arch: string) =>
      FORMAT_RULES.apk.publishedFile(apk, { name: 'acme-app', version: '1.0-r0', arch, source: 'acme-app' });
    // apk cherche le fichier dans le dossier que nomme le champ A: de l'index (docs/03 §4.2).
    expect(fileOf('noarch')).toBe('noarch/acme-app-1.0-r0.apk');
    expect(fileOf('x86_64')).toBe('x86_64/acme-app-1.0-r0.apk');
  });

  it('refuse un nom de fichier apk trop long pour une cible', async () => {
    // La lecture du paquet refuse déjà un tel nom : la règle se vérifie sur un paquet déjà lu.
    const parsed = { ...(await apkPackage()), name: `acme-${'a'.repeat(250)}` };
    expect(() => assertNoPathCollision(db, apk, parsed)).toThrow(refusal('PUBLISHED_PATH_INVALID'));
  });
});

describe('noms que le signataire contrôle', () => {
  it('refuse un Obsoletes hors des motifs, qui bloquerait la signature du paquet', async () => {
    const parsed = await rpmPackage({}, { obsoletes: ['acme-old', 'openssh-server'] });
    expect(() => assertAccepted(rpm, parsed)).toThrow(refusal('PKG_CLAIM_NOT_ALLOWED'));
    const owned = await rpmPackage({}, { obsoletes: ['acme-old'], provides: ['webserver'] });
    expect(() => assertAccepted(rpm, owned)).not.toThrow();
  });

  it('refuse un Obsoletes qui n est pas un nom de paquet, même conforme à un motif', async () => {
    const parsed = await rpmPackage({}, { obsoletes: ['acme-old(x86-64)'] });
    const everything = insertFormatRepository(db, 'rpm', ['*']);
    expect(() => assertAccepted(everything, parsed)).toThrow(refusal('PKG_NOT_SIGNABLE'));
  });

  it('refuse un provides versionné apk hors des motifs', async () => {
    const parsed = await apkPackage([['provides', 'openssl=99']]);
    expect(() => assertAccepted(apk, parsed)).toThrow(refusal('PKG_CLAIM_NOT_ALLOWED'));
  });

  it('accepte un replaces apk hors des motifs, absent de l index : il relève de la revue', async () => {
    const parsed = await apkPackage([['replaces', 'openssl']]);
    expect(() => assertAccepted(apk, parsed)).not.toThrow();
  });

  it('accepte, comme le signataire, un provides sans version ou à étiquette', async () => {
    const parsed = await apkPackage([
      ['provides', 'webserver so:libacme.so.1=1.0 acme-tools=1.0'],
      ['replaces', 'acme-old'],
    ]);
    expect(() => assertAccepted(apk, parsed)).not.toThrow();
  });

  it('refuse un nom trop long pour le journal du signataire', async () => {
    const name = `acme-${'a'.repeat(124)}`;
    // La lecture d'un apk refuse déjà un tel nom : la règle se vérifie sur un paquet déjà lu.
    const apkLong = { ...(await apkPackage()), name };
    expect(() => assertAccepted(apk, apkLong)).toThrow(refusal('PKG_CLAIM_NOT_ALLOWED'));
    const parsed = await rpmPackage({ name });
    expect(() => assertAccepted(rpm, parsed)).toThrow(refusal('PKG_CLAIM_NOT_ALLOWED'));
  });
});

describe('données nécessaires à l index du dépôt', () => {
  it('refuse un apk sans identifiant C: ou dont l identifiant est mal formé', async () => {
    const { indexChecksum, ...withoutChecksum } = await apkPackage();
    expect(() => assertAccepted(apk, { ...withoutChecksum, indexChecksum: indexChecksum ?? '' })).not.toThrow();
    expect(() => assertAccepted(apk, withoutChecksum)).toThrow(refusal('PKG_NOT_INDEXABLE'));
    const malformed = { ...withoutChecksum, indexChecksum: 'Q1abc=' };
    expect(() => assertAccepted(apk, malformed)).toThrow(refusal('PKG_NOT_INDEXABLE'));
  });

  it('refuse un rpm sans données d index, re-signé ou non', async () => {
    const { index: _index, ...withoutIndex } = await rpmPackage();
    for (const signMode of ['resign', 'preserve'] as const) {
      expect(() => assertAccepted({ ...rpm, signMode }, withoutIndex)).toThrow(refusal('PKG_NOT_INDEXABLE'));
    }
  });
});

describe('RPM dont la signature ne couvrirait pas le payload', () => {
  it('est refusé en mode resign, et la lacune est gardée avec ses données d index', async () => {
    const PAYLOADDIGEST_TAGS = [5092, 5093, 5097];
    const omit = [...PAYLOADDIGEST_TAGS, ...OBSOLETES_TAGS];
    const bytes = buildRpm({ name: 'acme-app', omit });
    const parsed = await parseRpm(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
    expect(() => assertAccepted(rpm, parsed)).toThrow(refusal('PKG_NOT_SIGNABLE'));
    const id = addParsedPackage(db, rpm, parsed);
    expect(findPackageDescription(db, id)?.index).toMatchObject({ payloadDigestMissing: true });
  });
});

describe('en-tête RPM trop grand pour le signataire', () => {
  async function withHeaderOf(bytes: number) {
    const parsed = await rpmPackage();
    if (parsed.index?.format !== 'rpm') throw new Error('index rpm attendu');
    return { ...parsed, index: { ...parsed.index, headerRange: { start: 1000, end: 1000 + bytes } } };
  }

  it('est refusé au premier octet de trop, en mode resign', async () => {
    const largest = await withHeaderOf(MAX_SIGNED_CONTENT_BYTES);
    expect(() => assertAccepted(rpm, largest)).not.toThrow();
    const tooLarge = await withHeaderOf(MAX_SIGNED_CONTENT_BYTES + 1);
    expect(() => assertAccepted(rpm, tooLarge)).toThrow(refusal('PKG_NOT_SIGNABLE'));
  });

  it('est refusé aussi en mode preserve, comme tout RPM dont la signature amont n est pas vérifiée', async () => {
    const preserve = { ...rpm, signMode: 'preserve' as const };
    const tooLarge = await withHeaderOf(MAX_SIGNED_CONTENT_BYTES + 1);
    expect(() => assertAccepted(preserve, tooLarge)).toThrow(refusal('PKG_NOT_SIGNABLE'));
  });
});
