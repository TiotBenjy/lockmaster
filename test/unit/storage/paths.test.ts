import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import {
  apkIndexPath,
  apkPackagePath,
  assertApkPackagePath,
  assertPoolPackagePath,
  assertPublishedPath,
  assertSha256,
  blobRelativePath,
  debPoolPath,
  resolvePublishedLink,
} from '#storage/paths.js';

const SHA = 'ab'.repeat(32);

function codeOf(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (error) {
    return error instanceof LockmasterError ? error.code : String(error);
  }
  return undefined;
}

describe('assertSha256 et blobRelativePath', () => {
  it('range un blob sous sha256/<2>/<2>/<sha256>', () => {
    const sha = `0f1e${'2d'.repeat(30)}`;
    expect(blobRelativePath(sha)).toBe(`sha256/0f/1e/${sha}`);
  });

  it("refuse tout identifiant qui n'est pas 64 caractères hexadécimaux en minuscules", () => {
    for (const id of [SHA.toUpperCase(), SHA.slice(1), `${SHA}a`, `../${SHA.slice(3)}`, `${SHA.slice(1)}\0`, '']) {
      expect(
        codeOf(() => assertSha256(id)),
        id,
      ).toBe('BLOB_INVALID_ID');
      expect(
        codeOf(() => blobRelativePath(id)),
        id,
      ).toBe('BLOB_INVALID_ID');
    }
    expect(assertSha256(SHA)).toBe(SHA);
  });
});

describe('assertPublishedPath', () => {
  it('accepte les chemins relatifs des arborescences publiées', () => {
    for (const path of [
      'pool/main/o/openssl/openssl_3.0.11-1_amd64.deb',
      'pool/main/libs/libssl3/libssl3_3.0.11-1~deb12u2+b1_amd64.deb',
      'dists/stable/_gen/000043/InRelease',
      'Packages/k/kernel-5.14.0-427.el9.x86_64.rpm',
      'main/x86_64/musl-1.2.5-r0.apk',
    ]) {
      expect(assertPublishedPath(path)).toBe(path);
    }
  });

  it.each([
    ['vide', ''],
    ['absolu', '/etc/passwd'],
    ['remontée', 'pool/../../etc/passwd'],
    ['segment courant', 'pool/./main'],
    ['segment vide', 'pool//main'],
    ['barre finale', 'pool/main/'],
    ['fichier caché', 'pool/.htaccess'],
    ['octet nul', 'pool/a\0b.deb'],
    ['barre oblique inverse', 'pool\\main'],
    ['espace', 'pool/a b.deb'],
    ['deux-points', 'pool/main/o/openssl/openssl_1:3.0_amd64.deb'],
    ['non ASCII', 'pool/café.deb'],
    ['saut de ligne', 'pool/a\nb.deb'],
    ['segment de plus de 255 octets', `pool/${'a'.repeat(256)}`],
    ['chemin de plus de 1024 octets', Array.from({ length: 10 }, () => 'a'.repeat(110)).join('/')],
    ['plus de 16 segments', Array.from({ length: 17 }, () => 'a').join('/')],
  ])('refuse un chemin %s', (_label, path) => {
    expect(codeOf(() => assertPublishedPath(path))).toBe('PUBLISHED_PATH_INVALID');
  });

  it('tout chemin accepté reste relatif et sans remontée (propriété)', () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 300 }), (path) => {
        let accepted: string | undefined;
        try {
          accepted = assertPublishedPath(path);
        } catch (error) {
          expect(error).toBeInstanceOf(LockmasterError);
          return;
        }
        expect(accepted.startsWith('/')).toBe(false);
        expect(accepted.split('/')).not.toContain('..');
        expect(accepted.split('/')).not.toContain('.');
        expect(accepted).not.toContain('\0');
      }),
    );
  });
});

describe('assertPoolPackagePath (fichier de paquet du pool APT d un dépôt)', () => {
  it('accepte un .deb sous apt/<dépôt>/pool/', () => {
    const path = 'apt/interne/pool/main/a/acme/acme_1.0-1_amd64.deb';
    expect(assertPoolPackagePath('interne', path)).toBe(path);
  });

  it.each([
    ['un autre dépôt', 'apt/autre/pool/main/a/acme/acme_1.0-1_amd64.deb'],
    ['un dépôt dont le nom prolonge celui attendu', 'apt/interne2/pool/main/a/acme/acme_1.0-1_amd64.deb'],
    ['la racine du dépôt', 'apt/interne'],
    ['le pool lui-même', 'apt/interne/pool'],
    ['un dossier du pool', 'apt/interne/pool/main/a/acme'],
    ['une génération', 'apt/interne/_gen/stable/000001/Release'],
    ['une traversée', 'apt/interne/pool/../../autre/pool/a.deb'],
  ])('refuse %s', (_case, path) => {
    expect(codeOf(() => assertPoolPackagePath('interne', path))).toBe('PUBLISHED_PATH_INVALID');
  });
});

describe('debPoolPath (docs/03 §2.2)', () => {
  const base = { component: 'main', name: 'openssl', source: 'openssl', version: '3.0.11-1', arch: 'amd64' };

  it('construit pool/<composant>/<préfixe>/<source>/<nom>_<version sans epoch>_<arch>.deb', () => {
    expect(debPoolPath(base)).toBe('pool/main/o/openssl/openssl_3.0.11-1_amd64.deb');
    expect(debPoolPath({ ...base, version: '1:3.0.11-1' })).toBe('pool/main/o/openssl/openssl_3.0.11-1_amd64.deb');
  });

  it('préfixe libX pour les paquets source lib*, première lettre sinon', () => {
    expect(debPoolPath({ ...base, name: 'libssl3', source: 'openssl' })).toBe(
      'pool/main/o/openssl/libssl3_3.0.11-1_amd64.deb',
    );
    expect(debPoolPath({ ...base, name: 'libc6', source: 'glibc' })).toBe('pool/main/g/glibc/libc6_3.0.11-1_amd64.deb');
    expect(debPoolPath({ ...base, name: 'libfoo1', source: 'libfoo' })).toBe(
      'pool/main/libf/libfoo/libfoo1_3.0.11-1_amd64.deb',
    );
    expect(debPoolPath({ ...base, name: 'lib', source: 'lib' })).toBe('pool/main/l/lib/lib_3.0.11-1_amd64.deb');
  });

  it.each([
    ['nom avec remontée', { name: '../x' }],
    ['source avec barre', { source: 'a/b' }],
    ['composant avec remontée', { component: '..' }],
    ['version avec deux-points hors epoch', { version: '1:2:3' }],
    ['version avec barre', { version: '1.0/../../x' }],
    ['architecture vide', { arch: '' }],
    ['nom commençant par un point', { name: '.hidden' }],
    ['« _ » dans le nom (séparateur du fichier)', { name: 'a_b' }],
    ['« _ » dans la version', { version: '1.0_2' }],
    ["« _ » dans l'architecture", { arch: 'x86_64' }],
  ])('refuse un champ dangereux : %s', (_label, change) => {
    expect(codeOf(() => debPoolPath({ ...base, ...change }))).toBe('PUBLISHED_PATH_INVALID');
  });

  it('le chemin se redécoupe exactement en ses champs : aucune collision possible (propriété)', () => {
    // Les champs peuvent contenir « _ » : debPoolPath doit alors refuser, sinon le découpage serait ambigu.
    const field = fc.stringMatching(/^[a-z0-9][a-z0-9._+~-]{0,8}$/);
    const epoch = fc.option(fc.integer({ min: 0, max: 99 }), { nil: undefined });
    const entry = fc.record({ component: field, source: field, name: field, version: field, arch: field, epoch });
    fc.assert(
      fc.property(entry, ({ epoch: value, ...fields }) => {
        const input = { ...fields, version: value === undefined ? fields.version : `${value}:${fields.version}` };
        let path: string;
        try {
          path = debPoolPath(input);
        } catch (error) {
          expect((error as LockmasterError).code).toBe('PUBLISHED_PATH_INVALID');
          return;
        }
        const segments = path.split('/');
        expect(segments.slice(0, 2)).toEqual(['pool', fields.component]);
        expect(segments[3]).toBe(fields.source);
        const file = segments[4] ?? '';
        expect(file.endsWith('.deb')).toBe(true);
        expect(file.slice(0, -'.deb'.length).split('_')).toEqual([fields.name, fields.version, fields.arch]);
      }),
    );
  });
});

describe('apkPackagePath et apkIndexPath (docs/03 §4.2)', () => {
  const base = { repo: 'interne', channel: 'stable', arch: 'x86_64', name: 'acme-outil', version: '1.0_rc1-r0' };

  it("range paquets et index dans le dossier de l'architecture du canal", () => {
    expect(apkPackagePath(base)).toBe('apk/interne/stable/x86_64/acme-outil-1.0_rc1-r0.apk');
    expect(apkPackagePath({ ...base, arch: 'noarch' })).toBe('apk/interne/stable/noarch/acme-outil-1.0_rc1-r0.apk');
    expect(apkIndexPath(base)).toBe('apk/interne/stable/x86_64/APKINDEX.tar.gz');
  });

  it.each([
    ['traversée dans le nom', { name: '../x' }],
    ['« / » dans le nom', { name: 'a/b' }],
    ['traversée dans la version', { version: '1/../../x' }],
    ['version qui ne commence pas par un chiffre (découpage ambigu avec le nom)', { version: 'b-1.0-r0' }],
    ['tiret de trop dans la version', { version: '1.0-2-r0' }],
    ['architecture', { arch: '..' }],
    ['canal réservé aux générations', { channel: '_gen' }],
    ['dépôt caché', { repo: '.x' }],
  ])('refuse un champ dangereux : %s', (_label, change) => {
    expect(codeOf(() => apkPackagePath({ ...base, ...change }))).toBe('PUBLISHED_PATH_INVALID');
  });

  it('deux paquets distincts du même dossier ont deux chemins (propriété)', () => {
    const name = fc.stringMatching(/^[a-z0-9][a-z0-9.-]{0,5}$/);
    const version = fc.stringMatching(/^[0-9][0-9.]{0,3}(-r[0-9])?$/);
    const pkg = fc.record({ name, version });
    fc.assert(
      fc.property(pkg, pkg, (a, b) => {
        fc.pre(a.name !== b.name || a.version !== b.version);
        // `a-1` en 2 et `a` en `1-2` : la seconde version est refusée, jamais confondue. Reste `a` en `1-r2`
        // et `a-1` en `r2`, refusée aussi.
        expect(apkPackagePath({ ...base, ...a })).not.toBe(apkPackagePath({ ...base, ...b }));
      }),
    );
  });
});

describe('assertApkPackagePath (suppression sur une cible : fichiers de paquets du dépôt seulement)', () => {
  it.each([
    'apk/interne/stable/x86_64/acme-outil-1.0-r0.apk',
    'apk/interne/stable/noarch/acme-doc-2.0_rc1-r1.apk',
    'apk/interne/2027-q1/aarch64/libstdc++-14.2.0.apk',
  ])('accepte %s', (path) => {
    expect(assertApkPackagePath('interne', path)).toBe(path);
  });

  it.each([
    ['autre dépôt', 'apk/autre/stable/x86_64/acme-1.0-r0.apk'],
    ['dépôt dont le nom commence pareil', 'apk/interne2/stable/x86_64/acme-1.0-r0.apk'],
    ['autre format', 'apt/interne/stable/x86_64/acme-1.0-r0.apk'],
    ['dossier de génération', 'apk/interne/_gen/stable/acme-1.0-r0.apk'],
    ['index dans une génération', 'apk/interne/_gen/stable/000001/x86_64/APKINDEX.tar.gz'],
    ['index', 'apk/interne/stable/x86_64/APKINDEX.tar.gz'],
    ['dossier du dépôt', 'apk/interne'],
    ['dossier du canal', 'apk/interne/stable'],
    ["dossier d'architecture", 'apk/interne/stable/x86_64'],
    ['dossier au nom de paquet', 'apk/interne/stable/acme-1.0-r0.apk'],
    ['dossier de trop', 'apk/interne/stable/x86_64/x/acme-1.0-r0.apk'],
    ['fichier sans version', 'apk/interne/stable/x86_64/acme.apk'],
    ['fichier sans nom', 'apk/interne/stable/x86_64/1.0-r0.apk'],
    ['autre extension', 'apk/interne/stable/x86_64/acme-1.0-r0.apk.tmp'],
    ['traversée', 'apk/interne/stable/../acme-1.0-r0.apk'],
    ['saut de ligne final', 'apk/interne/stable/x86_64/acme-1.0-r0.apk\n'],
    ['chemin absolu', '/apk/interne/stable/x86_64/acme-1.0-r0.apk'],
    ['chemin vide', ''],
  ])('refuse : %s', (_label, path) => {
    expect(codeOf(() => assertApkPackagePath('interne', path))).toBe('PUBLISHED_PATH_INVALID');
  });

  it('refuse un nom de dépôt qui contiendrait plusieurs segments', () => {
    const path = 'apk/interne/stable/x86_64/acme-1.0-r0.apk';
    for (const repo of ['interne/stable', '', '.']) {
      expect(codeOf(() => assertApkPackagePath(repo, path))).toBe('PUBLISHED_PATH_INVALID');
    }
  });
});

describe('resolvePublishedLink (liens relatifs internes à public/, ADR-0003)', () => {
  it("n'accepte « .. » qu'en tête de la cible", () => {
    expect(() => resolvePublishedLink('apt/debian/dists/stable', '../_gen/x/../stable/000001')).toThrow(
      LockmasterError,
    );
    expect(() => resolvePublishedLink('apt/debian/dists/stable', '_gen/..')).toThrow(LockmasterError);
  });

  it('résout une cible relative au dossier du lien', () => {
    expect(resolvePublishedLink('apt/debian/dists/stable', '../_gen/stable/000001')).toBe(
      'apt/debian/_gen/stable/000001',
    );
    expect(resolvePublishedLink('rpm/r/stable/x86_64/repodata', '_gen/000002')).toBe('rpm/r/stable/x86_64/_gen/000002');
  });

  it.each([
    ['absolue', '/etc'],
    ['vide', ''],
    ['hors de public/', '../../../../etc'],
    ['vers la racine de public/', '../../..'],
    ['segment caché', '../.hidden'],
    ['segment vide', '..//x'],
  ])('refuse une cible %s', (_label, target) => {
    expect(() => resolvePublishedLink('apt/debian/dists/stable', target)).toThrow(
      expect.objectContaining({ code: 'PUBLISHED_PATH_INVALID' }),
    );
  });
});
