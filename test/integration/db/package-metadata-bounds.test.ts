import { describe, expect, it } from 'vitest';
import { readPackageMetadata } from '#db/repos/package-metadata.js';

// Relecture de package_version.metadata : les bornes et la cohérence vérifiées à l'analyse le sont encore
// avant d'écrire l'index du dépôt. Une ligne altérée en base ne doit pas rendre primary.xml illisible.

const NO_RELATIONS = {
  provides: [],
  requires: [],
  conflicts: [],
  obsoletes: [],
  suggests: [],
  enhances: [],
  recommends: [],
  supplements: [],
};
const INDEX = {
  format: 'rpm',
  headerRange: { start: 10, end: 20 },
  buildTime: 0,
  installedSize: 0,
  archiveSize: 0,
  relations: NO_RELATIONS,
  directories: [],
  ghosts: [],
  changelogs: [],
};

const row = (index: object, files: unknown = ['/a', '/b']) => ({
  metadata: JSON.stringify({ control: { Name: 'a' }, index: { ...INDEX, ...index } }),
  files: files === null ? null : JSON.stringify(files),
});
const read = (index: object) => readPackageMetadata(row(index));
const withRelation = (relation: object) => ({ relations: { ...NO_RELATIONS, provides: [relation] } });
const VERSIONED = { name: 'a', operator: 'eq', epoch: 0, version: '1' };

describe("relecture des données d'index", () => {
  it('admet les valeurs aux bornes', () => {
    const relation = { ...VERSIONED, name: 'n'.repeat(65_536), version: '1'.repeat(1024), release: '1'.repeat(1024) };
    expect(read(withRelation(relation)).index?.relations.provides).toEqual([relation]);
    expect(read(withRelation({ name: 'a' })).index?.relations.provides).toEqual([{ name: 'a' }]);
  });

  it.each<[string, object]>([
    ['version démesurée', withRelation({ ...VERSIONED, version: '1'.repeat(1025) })],
    ['release démesurée', withRelation({ ...VERSIONED, release: '1'.repeat(1025) })],
    ['nom de relation démesuré', withRelation({ name: 'n'.repeat(65_537) })],
    ['epoch sur plus de 32 bits', withRelation({ ...VERSIONED, epoch: 2 ** 32 })],
    ['changelog démesuré', { changelogs: [{ author: 'a', time: 1, text: 'a'.repeat(65_537) }] }],
    ['opérateur sans version', withRelation({ name: 'a', operator: 'eq', epoch: 0 })],
    ['opérateur sans epoch', withRelation({ name: 'a', operator: 'eq', version: '1' })],
    ['version sans opérateur', withRelation({ name: 'a', epoch: 0, version: '1' })],
    ['release sans version', withRelation({ name: 'a', release: '1' })],
    ["étendue d'en-tête vide", { headerRange: { start: 20, end: 20 } }],
    ["étendue d'en-tête inversée", { headerRange: { start: 20, end: 10 } }],
    ['dossier au-delà de la liste des fichiers', { directories: [2] }],
    ['fantôme au-delà de la liste des fichiers', { ghosts: [2] }],
  ])('refuse : %s', (_label, index) => {
    expect(() => read(index)).toThrow(expect.objectContaining({ code: 'PACKAGE_METADATA_INVALID' }));
  });

  it('refuse un champ de contrôle démesuré', () => {
    const metadata = JSON.stringify({ control: { Summary: 'a'.repeat(65_537) }, index: INDEX });
    expect(() => readPackageMetadata({ metadata, files: '[]' })).toThrow(
      expect.objectContaining({ code: 'PACKAGE_METADATA_INVALID' }),
    );
  });

  it('rend la liste des fichiers, à laquelle renvoient les positions', () => {
    expect(readPackageMetadata(row({ directories: [0], ghosts: [1] })).files).toEqual(['/a', '/b']);
  });

  it.each<[string, unknown]>([
    ['liste absente', null],
    ['liste qui n est pas un tableau', { 0: '/a' }],
    ['chemin non textuel', [1]],
    ['chemin relatif', ['a']],
    ['chemin démesuré', [`/${'a'.repeat(4096)}`]],
  ])('refuse une liste de fichiers altérée : %s', (_label, files) => {
    expect(() => readPackageMetadata(row({}, files))).toThrow(
      expect.objectContaining({ code: 'PACKAGE_METADATA_INVALID' }),
    );
  });
});
