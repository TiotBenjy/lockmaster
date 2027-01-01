import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

// Toute entrée dans un canal doit contrôler ses budgets dans la même transaction (docs/04 §3.1, channel-budget.ts), ce
// que ni ces fonctions ni la base n'imposent. La liste de leurs appelants est donc figée : en ajouter un ici demande
// de vérifier d'abord qu'il fait ce contrôle.

const SOURCES = join(import.meta.dirname, '../../../src');
const sources = readdirSync(SOURCES, { recursive: true, encoding: 'utf8' })
  .filter((path) => /\.(tsx?|sql)$/.test(path))
  .map((path) => ({ path, text: readFileSync(join(SOURCES, path), 'utf8') }));

const filesMatching = (pattern: RegExp) =>
  sources
    .filter(({ text }) => pattern.test(text))
    .map(({ path }) => path)
    .sort();

describe('entrée dans un canal', () => {
  it.each([
    ['admitToEntryChannel', ['modules/pipeline/admission.ts', 'modules/pipeline/review.ts', 'modules/pipeline/run.ts']],
    ['enterEntryChannel', ['modules/pipeline/admission.ts', 'modules/pipeline/resign.ts']],
    ['addChannelEntry', ['infra/db/repos/packages.ts', 'modules/pipeline/admission.ts']],
  ])('%s n est cité que par des fichiers relus', (name, expected) => {
    expect(filesMatching(new RegExp(`\\b${name}\\b`))).toEqual(expected);
  });

  it('seul addChannelEntry écrit dans la table', () => {
    const insertion = /(insertInto|replaceInto)\(\s*['"`]channel_entry|INTO\s+channel_entry/i;
    expect(filesMatching(insertion)).toEqual(['infra/db/repos/packages.ts']);
  });

  // Une requête de publication ou de retrait qui lirait la table autrement peut aussi fausser ce que le canal contient.
  // Cette liste ne dit pas qui appelle les fonctions de ces fichiers : une fonction intermédiaire ajoutée dans l'un
  // d'eux, puis appelée d'ailleurs, ne se voit qu'à la relecture.
  it('la table n est citée, lectures comprises, que par des fichiers relus', () => {
    expect(filesMatching(/channel_entry/)).toEqual([
      'infra/db/migrations/0001_init.sql',
      'infra/db/migrations/0009_package_resignature.sql',
      'infra/db/repos/index-costs.ts',
      'infra/db/repos/packages.ts',
      'infra/db/repos/packages.types.ts',
      'infra/db/repos/publication.ts',
      'infra/db/repos/retirement.ts',
      'infra/db/repos/retirement.types.ts',
      'infra/db/schema.ts',
    ]);
  });

  it.each([
    ['modules/pipeline/run.ts', 'approvalReview'],
    ['modules/pipeline/review.ts', 'assertApprovalFits'],
    ['modules/pipeline/resign.ts', 'overrunReview'],
  ])('%s contrôle le budget par %s', (path, control) => {
    expect(filesMatching(new RegExp(`\\b${control}\\(t, `))).toContain(path);
  });
});
