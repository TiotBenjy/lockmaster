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

const read = (index: object, control: object = { Name: 'a' }) =>
  readPackageMetadata(JSON.stringify({ control, index: { ...INDEX, ...index } }));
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
  ])('refuse : %s', (_label, index) => {
    expect(() => read(index)).toThrow(expect.objectContaining({ code: 'PACKAGE_METADATA_INVALID' }));
  });
});
