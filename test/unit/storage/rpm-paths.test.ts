import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import { assertPublishedPath, assertRpmPackagePath, rpmPackagePath, rpmRepodataPath } from '#storage/paths.js';

// Chemins publiés des dépôts RPM (docs/03 §3.2, ADR-0003, invariant 4).

const base = {
  repo: 'rocky-9',
  channel: 'stable',
  arch: 'x86_64',
  name: 'acme-outil',
  version: '1.0-1.el9',
  packageArch: 'x86_64',
  sha256: `0123456789abcdef${'f'.repeat(48)}`,
};

function codeOf(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (error) {
    return error instanceof LockmasterError ? error.code : String(error);
  }
  return undefined;
}

describe('rpmPackagePath', () => {
  it('range un paquet sous Packages/<début de son sha256>/, sans epoch', () => {
    const directory = 'rpm/rocky-9/stable/x86_64/Packages/0123456789abcdef';
    expect(rpmPackagePath(base)).toBe(`${directory}/acme-outil-1.0-1.el9.x86_64.rpm`);
    expect(rpmPackagePath({ ...base, version: '3:1.0-1.el9' })).toBe(`${directory}/acme-outil-1.0-1.el9.x86_64.rpm`);
    expect(rpmPackagePath({ ...base, name: 'NetworkManager', version: '1.46~rc1^git2-1' })).toBe(
      `${directory}/NetworkManager-1.46~rc1^git2-1.x86_64.rpm`,
    );
  });

  it("publie un noarch dans le dossier de l'architecture du dépôt", () => {
    expect(rpmPackagePath({ ...base, arch: 'aarch64', packageArch: 'noarch' })).toBe(
      'rpm/rocky-9/stable/aarch64/Packages/0123456789abcdef/acme-outil-1.0-1.el9.noarch.rpm',
    );
  });

  it.each([
    ['nom avec remontée', { name: '../x' }],
    ['nom vide', { name: '' }],
    ['nom commençant par un tiret', { name: '-acme' }],
    ['nom avec barre', { name: 'a/b' }],
    ['version sans release', { version: '1.0' }],
    ['version avec un tiret de trop', { version: '1-0-1' }],
    ['version avec barre', { version: '1.0/../../x-1' }],
    ['epoch illisible', { version: 'a:1.0-1' }],
    ['deux epochs', { version: '1:2:1.0-1' }],
    ["architecture d'un autre dossier", { packageArch: 'aarch64' }],
    ['architecture de dépôt avec remontée', { arch: '..' }],
    ['canal _gen', { channel: '_gen' }],
    ['canal avec remontée', { channel: '..' }],
    ['dépôt avec barre', { repo: 'a/b' }],
    ['sha256 trop court', { sha256: '0123456789abcdef' }],
    ['sha256 avec remontée', { sha256: `../${'0'.repeat(61)}` }],
    ['nom de fichier de 256 octets', { name: 'a'.repeat(256 - '-1.0-1.el9.x86_64.rpm'.length) }],
  ])('refuse : %s', (_label, change) => {
    expect(codeOf(() => rpmPackagePath({ ...base, ...change }))).toBe('PUBLISHED_PATH_INVALID');
  });

  it("donne un autre chemin au même paquet quand son contenu change : un fichier publié n'est jamais remplacé", () => {
    const resigned = { ...base, sha256: 'a'.repeat(64) };
    expect(rpmPackagePath(resigned)).not.toBe(rpmPackagePath(base));
    expect(rpmPackagePath(resigned).split('/').at(-1)).toBe('acme-outil-1.0-1.el9.x86_64.rpm');
  });

  it('donne un chemin distinct à chaque identité, toujours validé pour son dépôt (propriété)', () => {
    const text = (characters: string) =>
      fc.string({ unit: fc.constantFrom(...characters), minLength: 1, maxLength: 6 });
    const identity = fc.record({
      name: text('ab1-._+'),
      version: fc.tuple(text('12a._+~^'), text('12a._+~^')).map(([version, release]) => `${version}-${release}`),
      packageArch: fc.constantFrom('x86_64', 'noarch'),
    });
    let compared = 0;
    fc.assert(
      fc.property(identity, identity, (one, two) => {
        const paths: string[] = [];
        for (const entry of [one, two]) {
          const code = codeOf(() => paths.push(rpmPackagePath({ ...base, ...entry })));
          if (code !== undefined) return;
        }
        compared++;
        for (const path of paths) expect(assertRpmPackagePath(base.repo, path)).toBe(path);
        const same = JSON.stringify(one) === JSON.stringify(two);
        expect(paths[0] === paths[1]).toBe(same);
      }),
      { numRuns: 2000 },
    );
    // Témoin : les noms en « - », « . » ou « + » au début sont refusés, pas les autres.
    expect(compared).toBeGreaterThan(200);
  });
});

describe('rpmRepodataPath', () => {
  it('donne le chemin que lit dnf', () => {
    expect(rpmRepodataPath(base)).toBe('rpm/rocky-9/stable/x86_64/repodata');
  });

  it.each([
    ['canal', { channel: '_gen' }],
    ['architecture', { arch: '../x' }],
    ['dépôt', { repo: '..' }],
  ])('refuse : %s', (_label, change) => {
    expect(codeOf(() => rpmRepodataPath({ ...base, ...change }))).toBe('PUBLISHED_PATH_INVALID');
  });
});

describe('assertRpmPackagePath', () => {
  const file = 'acme-outil-1.0-1.el9.x86_64.rpm';
  const valid = `rpm/rocky-9/stable/x86_64/Packages/0123456789abcdef/${file}`;

  it('rend un chemin de paquet de ce dépôt', () => {
    expect(assertRpmPackagePath('rocky-9', valid)).toBe(valid);
  });

  it.each([
    ['un autre dépôt', valid.replace('rocky-9', 'rocky-10')],
    ['un dépôt dont le nom prolonge celui attendu', valid.replace('rocky-9', 'rocky-95')],
    ['un autre format', valid.replace('rpm/', 'apk/')],
    ['la racine du dépôt', 'rpm/rocky-9'],
    ['un canal', 'rpm/rocky-9/stable'],
    ["le dossier d'une architecture", 'rpm/rocky-9/stable/x86_64'],
    ['le dossier Packages', 'rpm/rocky-9/stable/x86_64/Packages'],
    ["le dossier d'une empreinte", 'rpm/rocky-9/stable/x86_64/Packages/0123456789abcdef'],
    ['un dossier nommé comme un paquet', `rpm/rocky-9/stable/x86_64/Packages/${file}`],
    ['une empreinte trop courte', valid.replace('0123456789abcdef', '0123456789abcde')],
    ['une empreinte en majuscules', valid.replace('abcdef', 'ABCDEF')],
    ['une initiale, comme dans les dépôts officiels', valid.replace('0123456789abcdef', 'a')],
    ['une génération', `rpm/rocky-9/_gen/stable/000001/x86_64/repodata/${file}`],
    ['un index', 'rpm/rocky-9/stable/x86_64/repodata/repomd.xml'],
    ['une extension différente', valid.replace(/rpm$/, 'xml')],
    ['un fichier sans release', 'rpm/rocky-9/stable/x86_64/Packages/0123456789abcdef/acme-1.0.x86_64.rpm'],
    ["l'architecture d'un autre dossier", valid.replace('/x86_64/', '/aarch64/')],
    ['une traversée', `rpm/rocky-9/../rocky-10/stable/x86_64/Packages/0123456789abcdef/${file}`],
    ['un segment de plus', `${valid}/x.rpm`],
    ['un chemin absolu', `/${valid}`],
  ])('refuse %s', (_case, path) => {
    expect(codeOf(() => assertRpmPackagePath('rocky-9', path))).toBe('PUBLISHED_PATH_INVALID');
  });

  it('tout chemin accepté est un fichier .rpm de ce dépôt (propriété)', () => {
    const segment = fc.constantFrom(
      'rpm',
      'rocky-9',
      'stable',
      '_gen',
      'x86_64',
      'Packages',
      '0123456789abcdef',
      file,
      '..',
      '',
    );
    fc.assert(
      fc.property(fc.array(segment, { minLength: 1, maxLength: 9 }), (segments) => {
        const path = segments.join('/');
        if (codeOf(() => assertRpmPackagePath('rocky-9', path)) !== undefined) return;
        expect(assertPublishedPath(path)).toBe(valid);
      }),
      { numRuns: 2000 },
    );
  });
});
