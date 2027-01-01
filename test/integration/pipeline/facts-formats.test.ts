import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import type { RepositoryRecord } from '#db/repos/repositories.js';
import type { ParsedPackage } from '#domain/package.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseDeb } from '#formats/deb/format.js';
import { packageFacts } from '#pipeline/facts.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { PLAIN_CONTENT } from '#test/fixtures/policy.js';
import {
  addParsedPackage,
  apkPackage,
  insertFormatRepository,
  type RpmRelations,
  rpmPackage,
} from '#test/helpers/format-repository.js';
import { indexUpstream } from '#test/helpers/upstream.js';

// Faits de la politique d'un paquet rpm ou apk (docs/04 §3, SEC-02) : versions, epoch et noms visés lus selon
// le format. Un second dépôt possède `openssl`, `bash` et tout nom en `lib*`.

let db: Db;

beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, Date.now());
  insertFormatRepository(db, 'deb', ['openssl', 'bash', 'lib*']);
});
afterEach(() => {
  db.close();
});

function factsOf(repo: RepositoryRecord, parsed: ParsedPackage) {
  const id = addParsedPackage(db, repo, parsed);
  return packageFacts(db, { id, repo, parsed, inventory: PLAIN_CONTENT, distroEndOfLife: false });
}

describe('faits d un paquet rpm', () => {
  let repo: RepositoryRecord;
  beforeEach(() => {
    repo = insertFormatRepository(db, 'rpm');
  });

  const shadows = async (relations: RpmRelations) => factsOf(repo, await rpmPackage({}, relations)).shadows;

  it('signale un changement d epoch, lu dans la version EVR', async () => {
    addParsedPackage(db, repo, await rpmPackage({ version: '1.0' }), 'approved');
    expect(factsOf(repo, await rpmPackage({ version: '1.1' })).epochChanged).toBe(false);
    expect(factsOf(repo, await rpmPackage({ version: '1.2', epoch: 0 })).epochChanged).toBe(false);
    expect(factsOf(repo, await rpmPackage({ version: '1.3', epoch: 1 })).epochChanged).toBe(true);
  });

  it('compare l epoch aux versions approuvées de toutes les architectures', async () => {
    addParsedPackage(db, repo, await rpmPackage({ version: '1.0' }), 'approved');
    expect(factsOf(repo, await rpmPackage({ version: '1.1', arch: 'noarch' })).epochChanged).toBe(false);
    expect(factsOf(repo, await rpmPackage({ version: '1.2', arch: 'noarch', epoch: 1 })).epochChanged).toBe(true);
  });

  it('compare à la version approuvée la plus haute selon rpmvercmp', async () => {
    // « 1.0^git1 » est après 1.0 pour rpm ; les règles Debian refusent ce caractère.
    addParsedPackage(db, repo, await rpmPackage({ version: '1.0^git1', epoch: 2 }), 'approved');
    addParsedPackage(db, repo, await rpmPackage({ version: '9.0' }), 'approved');
    expect(factsOf(repo, await rpmPackage({ version: '1.1', epoch: 2 })).epochChanged).toBe(false);
  });

  it('compare aux versions amont selon rpmvercmp', async () => {
    // Release absente des règles Debian : « 1.0~rc1 » puis « 1.0 » puis « 1.0^git1 ».
    indexUpstream(db, repo, 'acme-app', '1.0-1.el9');
    expect(factsOf(repo, await rpmPackage({ version: '1.0~rc1', release: '9' })).exceedsUpstreamVersion).toBe(false);
    expect(factsOf(repo, await rpmPackage({ version: '1.0^git1', release: '1' })).exceedsUpstreamVersion).toBe(true);
  });

  for (const kind of ['provides', 'conflicts', 'obsoletes', 'supplements', 'enhances'] as const) {
    it(`signale un nom d un autre dépôt visé par ${kind}`, async () => {
      addParsedPackage(db, repo, await rpmPackage({ name: 'acme-tools' }), 'approved');
      expect(await shadows({ [kind]: ['openssl', 'acme-tools'] })).toEqual(['openssl']);
    });
  }

  it('lit les noms d une dépendance riche', async () => {
    expect(await shadows({ supplements: ['(openssl >= 3 and (acme-app or bash))'] })).toEqual(['openssl', 'bash']);
  });

  it('reconnaît un nom suivi de son architecture, comme l écrit %{?_isa}', async () => {
    expect(await shadows({ provides: ['openssl(x86-64)'], obsoletes: ['bash(aarch-64)'] })).toEqual([
      'openssl',
      'bash',
    ]);
  });

  it('ne signale pas les capacités que rpmbuild écrit de lui-même', async () => {
    const provides = ['acme-app', 'acme-app(x86-64)', 'libacme.so.1()(64bit)', 'libacme.so.1', 'config(acme-app)'];
    expect(await shadows({ provides: [...provides, 'acme-plugin.so', 'perl(Acme)'] })).toEqual([]);
  });

  it('signale un chemin fourni, qui peut satisfaire la dépendance d un autre paquet', async () => {
    const tooLong = `/${'a'.repeat(300)}`;
    expect(await shadows({ provides: ['/bin/sh', '/usr/bin/acme', tooLong] })).toEqual([
      '/bin/sh',
      '/usr/bin/acme',
      tooLong,
    ]);
  });

  it('signale un conflit avec une capacité : le paquet qui la fournit serait évincé', async () => {
    const capabilities = [
      'config(openssl)',
      'libcrypto.so.3()(64bit)',
      'libcrypto.so.3',
      'ld-linux.so.2',
      '/usr/bin/openssl',
      'perl(Acme)',
    ];
    expect(await shadows({ conflicts: [...capabilities, 'acme-old', 'acme-old(x86-64)'] })).toEqual(capabilities);
  });

  it('signale un Supplements sur un nom que le dépôt ne possède pas, sans index amont', async () => {
    addParsedPackage(db, repo, await rpmPackage({ name: 'acme-tools' }), 'approved');
    expect(await shadows({ supplements: ['glibc', 'acme-tools', '(acme-app and busybox(x86-64))'] })).toEqual([
      'glibc',
      'busybox',
    ]);
  });

  it('signale un Supplements conforme aux motifs, mais qui ne nomme aucun paquet approuvé du dépôt', async () => {
    const wide = insertFormatRepository(db, 'rpm', ['acme-*', 'gcc*']);
    addParsedPackage(db, wide, await rpmPackage({ name: 'gcc-acme' }), 'approved');
    addParsedPackage(db, wide, await rpmPackage({ name: 'gcc-recu' }), 'pending_review');
    const parsed = await rpmPackage({}, { supplements: ['gcc', 'gcc-acme', 'gcc-recu'] });
    expect(factsOf(wide, parsed).shadows).toEqual(['gcc', 'gcc-recu']);
  });

  it('signale une installation automatique liée à une capacité que rien ne rattache à un paquet', async () => {
    expect(await shadows({ supplements: ['libcrypto.so.3()(64bit)', '/bin/sh'] })).toEqual([
      'libcrypto.so.3()(64bit)',
      '/bin/sh',
    ]);
  });

  it('lit en temps borné des noms faits pour ralentir une expression régulière', async () => {
    // Avant correction : environ trois secondes par nom, dans le fil principal.
    const name = `lib${'.so'.repeat(21_000)}!`;
    const parsed = await rpmPackage({}, { provides: [name, `${name}!`, `${name}!!`, `${name}!!!`] });
    const started = performance.now();
    expect(factsOf(repo, parsed).shadows).toEqual([]);
    expect(performance.now() - started).toBeLessThan(1000);
  });

  for (const kind of ['conflicts', 'obsoletes', 'supplements'] as const) {
    it(`signale un nom trop long pour un paquet, visé par ${kind}`, async () => {
      const longest = `acme-${'a'.repeat(250)}`;
      // Un Supplements est signalé de toute façon : ce nom n'est celui d'aucun paquet approuvé.
      const expected = kind === 'supplements' ? [longest, `${longest}a`] : [`${longest}a`];
      expect(await shadows({ [kind]: [longest, `${longest}a`] })).toEqual(expected);
    });
  }

  it('refuse un paquet qui vise trop de noms pour être comparé et relu', async () => {
    const names = Array.from({ length: 10_001 }, (_, index) => `acme-${index}`);
    expect(await shadows({ provides: names.slice(1) })).toEqual([]);
    const tooMany = await rpmPackage({ version: '2.0' }, { provides: names });
    expect(() => factsOf(repo, tooMany)).toThrow(expect.objectContaining({ code: 'PKG_TOO_MANY_RELATIONS' }));
  });

  it('arrête la lecture dès le plafond, sans parcourir une dépendance riche d un million de noms', async () => {
    // Avant correction : environ trois secondes dans le fil principal, avant le refus.
    for (const [version, text] of [
      ['3.0', Array.from({ length: 1_300_000 }, (_, index) => `a${index}`).join(' or ')],
      ['3.1', Array.from({ length: 1_300_000 }, () => 'a').join(' or ')],
    ] as const) {
      const parsed = await rpmPackage({ version });
      if (parsed.index?.format !== 'rpm') throw new Error('index rpm attendu');
      const relations = { ...parsed.index.relations, supplements: [{ name: `(${text})` }] };
      const subject = { ...parsed, index: { ...parsed.index, relations } };
      const started = performance.now();
      expect(() => factsOf(repo, subject)).toThrow(expect.objectContaining({ code: 'PKG_TOO_MANY_RELATIONS' }));
      expect(performance.now() - started).toBeLessThan(1000);
    }
  });

  it('ne déclare jamais un paquet essentiel', async () => {
    expect(factsOf(repo, await rpmPackage()).essential).toBe(false);
  });
});

describe('faits d un paquet deb', () => {
  it('compare l epoch aux versions approuvées de toutes les architectures', async () => {
    const repo = insertFormatRepository(db, 'deb');
    const debPackage = (Version: string, Architecture: string) => {
      const control = { ...DEFAULT_CONTROL, Package: 'acme-app', Version, Architecture };
      return parseDeb(new BufferSource(buildDeb({ control })), { limits: DEFAULT_LIMITS });
    };
    addParsedPackage(db, repo, await debPackage('1.0', 'amd64'), 'approved');
    expect(factsOf(repo, await debPackage('1.1', 'all')).epochChanged).toBe(false);
    expect(factsOf(repo, await debPackage('1:1.0', 'all')).epochChanged).toBe(true);
  });
});

describe('faits d un paquet apk', () => {
  let repo: RepositoryRecord;
  beforeEach(() => {
    repo = insertFormatRepository(db, 'apk');
  });

  let release = 0;
  /** Chaque appel reçoit une autre version : l'identité d'un paquet est unique dans son dépôt. */
  async function shadows(...lines: readonly (readonly [string, string])[]) {
    release++;
    return factsOf(repo, await apkPackage(lines, { pkgver: `3.0-r${release}` })).shadows;
  }

  it('n a pas d epoch : aucune version ne le change', async () => {
    addParsedPackage(db, repo, await apkPackage([], { pkgver: '1.0_p1-r0' }), 'approved');
    expect(factsOf(repo, await apkPackage([], { pkgver: '20270101-r0' })).epochChanged).toBe(false);
  });

  it('compare aux versions amont selon les règles d apk', async () => {
    indexUpstream(db, repo, 'acme-app', '1.0-r0');
    expect(factsOf(repo, await apkPackage([], { pkgver: '1.0_rc1-r5' })).exceedsUpstreamVersion).toBe(false);
    expect(factsOf(repo, await apkPackage([], { pkgver: '1.0_p1-r0' })).exceedsUpstreamVersion).toBe(true);
  });

  it('signale un nom d un autre dépôt visé par provides, replaces, un conflit ou install_if', async () => {
    expect(await shadows(['provides', 'openssl=99'])).toEqual(['openssl']);
    expect(await shadows(['provides', 'openssl'])).toEqual(['openssl']);
    expect(await shadows(['replaces', 'openssl'])).toEqual(['openssl']);
    expect(await shadows(['depend', '!openssl'])).toEqual(['openssl']);
    expect(await shadows(['install_if', 'acme-app=2.10-r3 openssl !bash'])).toEqual(['openssl', 'bash']);
  });

  it('signale un chemin fourni, qui peut satisfaire la dépendance d un autre paquet', async () => {
    expect(await shadows(['provides', '/bin/sh cmd:acme=1.0'])).toEqual(['/bin/sh']);
  });

  it('ne signale ni une dépendance, ni les étiquettes so:, cmd: et pc: de provides', async () => {
    const lines = [
      ['depend', 'openssl>=3'],
      ['provides', 'so:libacme.so.1=1.0 cmd:acme=1.0 pc:acme=1.0'],
    ] as const;
    insertFormatRepository(db, 'deb', ['*']);
    expect(await shadows(...lines)).toEqual([]);
  });

  it('signale un install_if lié à une étiquette que rien ne rattache à un paquet', async () => {
    expect(await shadows(['install_if', 'so:libc.musl-x86_64.so.1'])).toEqual(['so:libc.musl-x86_64.so.1']);
  });

  it('signale un conflit avec une capacité : le paquet qui la fournit serait évincé', async () => {
    expect(await shadows(['depend', '!so:libcrypto.so.3 !cmd:openssl !/bin/sh !acme-old so:libacme.so.1'])).toEqual([
      'so:libcrypto.so.3',
      'cmd:openssl',
      '/bin/sh',
    ]);
  });

  it('signale toutes les conditions d install_if quand aucune ne nomme un paquet approuvé du dépôt', async () => {
    expect(await shadows(['install_if', 'busybox'])).toEqual(['busybox']);
    // Remplie partout où busybox est installé, donc partout.
    expect(await shadows(['install_if', '!busybox=999'])).toEqual(['busybox']);
    // Un motif large (`lib*`) couvrirait un paquet de la distribution : être dans les motifs ne suffit pas.
    expect(await shadows(['install_if', 'busybox acme-tools !glibc'])).toEqual(['busybox', 'acme-tools', 'glibc']);
  });

  it('admet install_if quand une de ses conditions, toutes requises, nomme un paquet approuvé du dépôt', async () => {
    addParsedPackage(db, repo, await apkPackage([], { pkgname: 'acme-tools' }), 'approved');
    expect(await shadows(['install_if', 'docs acme-tools=3.0-r1 so:libc.musl-x86_64.so.1 !busybox'])).toEqual([]);
    expect(await shadows(['install_if', 'docs'], ['install_if', 'acme-tools'])).toEqual([]);
  });

  it('ne tient pas pour preuve une condition niée, ni un nom que le paquet porte ou fournit', async () => {
    for (const pkgname of ['acme-app', 'acme-tools']) {
      addParsedPackage(db, repo, await apkPackage([], { pkgname }), 'approved');
    }
    expect(await shadows(['install_if', 'docs !acme-tools'])).toEqual(['docs', 'acme-tools']);
    expect(await shadows(['install_if', 'docs acme-app'])).toEqual(['docs']);
    const providesCondition = [
      ['install_if', 'docs acme-tools'],
      ['provides', 'acme-tools=1'],
    ] as const;
    expect(await shadows(...providesCondition)).toEqual(['docs', 'acme-tools']);
  });

  it('ne tient pas pour preuve un nom protégé, possédé ailleurs ou seulement en revue', async () => {
    const wide = insertFormatRepository(db, 'apk', ['*']);
    for (const pkgname of ['openssl', 'musl']) {
      addParsedPackage(db, wide, await apkPackage([], { pkgname }), 'approved');
    }
    indexUpstream(db, wide, 'musl', '1.2-r0');
    addParsedPackage(db, wide, await apkPackage([], { pkgname: 'zlib' }), 'pending_review');
    for (const name of ['openssl', 'musl', 'zlib']) {
      release++;
      const parsed = await apkPackage([['install_if', `docs ${name}`]], { pkgver: `3.0-r${release}` });
      expect(factsOf(wide, parsed).shadows).toEqual(['docs', name]);
    }
  });

  it('signale un nom fourni hors des motifs du dépôt, sans index amont', async () => {
    expect(await shadows(['provides', 'busybox acme-virtuel'], ['provider_priority', '1000'])).toEqual(['busybox']);
    expect(await shadows(['provides', 'busybox'])).toEqual(['busybox']);
  });

  it('signale un replaces sur un nom que le dépôt ne possède pas, sans index amont', async () => {
    addParsedPackage(db, repo, await apkPackage([], { pkgname: 'acme-old' }), 'approved');
    expect(await shadows(['replaces', 'busybox acme-old'])).toEqual(['busybox']);
  });

  it('signale un replaces conforme aux motifs, mais qui ne nomme aucun paquet approuvé du dépôt', async () => {
    expect(await shadows(['replaces', 'acme-old'])).toEqual(['acme-old']);
  });

  it('signale un nom trop long pour un paquet, visé par un conflit ou install_if', async () => {
    const longest = `acme-${'a'.repeat(250)}`;
    // La lecture du paquet refuse déjà une telle relation : la règle se vérifie sur un paquet déjà lu.
    const parsed = await apkPackage();
    const conflicts = [{ name: longest }, { name: `${longest}a` }];
    const conditions = { ...parsed.control, install_if: `${longest} ${longest}b` };
    expect(factsOf(repo, { ...parsed, conflicts, control: conditions }).shadows).toEqual([
      `${longest}a`,
      longest,
      `${longest}b`,
    ]);
  });

  it('ne lit pas un champ `essential` de .PKGINFO comme le ferait dpkg', async () => {
    expect(factsOf(repo, await apkPackage([['essential', 'yes']])).essential).toBe(false);
  });
});
