import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

// Toute entrée dans un canal doit contrôler ses budgets dans la même transaction (docs/04 §3.1, channel-budget.ts), ce
// que ni ces fonctions ni la base n'imposent. La liste de leurs appelants est donc figée : en ajouter un ici demande
// de vérifier d'abord qu'il fait ce contrôle.

const SOURCES = join(import.meta.dirname, '../../../src');
const sources = readdirSync(SOURCES, { recursive: true, encoding: 'utf8' })
  .filter((path) => /\.tsx?$/.test(path))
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

  it.each([
    ['modules/pipeline/run.ts', 'approvalReview'],
    ['modules/pipeline/review.ts', 'assertApprovalFits'],
    ['modules/pipeline/resign.ts', 'overrunReview'],
  ])('%s contrôle le budget par %s', (path, control) => {
    expect(filesMatching(new RegExp(`\\b${control}\\(t, `))).toContain(path);
  });
});
