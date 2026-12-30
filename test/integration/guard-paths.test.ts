import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { REPO_ROOT } from '#test/helpers/run-script.js';
import vitestConfig from '../../vitest.config.js';

// Un contrôle qui vise un chemin disparu reste au vert sans rien vérifier (ADR-0019) : règles de couches,
// motifs interdits, seuils de couverture, relecture obligatoire. Chaque chemin de src/ cité par un contrôle
// désigne donc un fichier existant, ou un emplacement prévu et pas encore créé, listé ici.
const PLANNED = [
  'src/infra/net/',
  'src/modules/notify/',
  'src/modules/stats/',
  'src/modules/upstream/',
  'src/web/client/',
  'src/web/static/vendor',
];

const sourceFiles = readdirSync(join(REPO_ROOT, 'src'), { recursive: true, withFileTypes: true })
  .filter((entry) => entry.isFile())
  .map((entry) => join(entry.parentPath, entry.name).slice(REPO_ROOT.length + 1));
const candidates = [...sourceFiles, ...PLANNED.map((path) => `${path.replace(/\/$/, '')}/planned.ts`)];

const readRepoFile = (path: string) => readFileSync(join(REPO_ROOT, path), 'utf8');

function matchesNothing(pattern: string): boolean {
  const regex = new RegExp(pattern);
  return !candidates.some((path) => regex.test(path));
}

function pointsNowhere(path: string): boolean {
  const isPlanned = PLANNED.some((planned) => path.startsWith(planned.replace(/\/$/, '')));
  return !isPlanned && !existsSync(join(REPO_ROOT, path));
}

/** `^src/(a|b)/` -> `^src/a/` et `^src/b/` : une seule branche morte suffit à affaiblir une règle. */
function alternatives(pattern: string): string[] {
  const group = /\(([\w|-]+)\)/.exec(pattern);
  if (group?.[1] === undefined) return [pattern];
  const [whole, names] = group;
  return names.split('|').flatMap((name) => alternatives(pattern.replace(whole, name)));
}

interface RuleSide {
  readonly path?: string | string[];
  readonly pathNot?: string | string[];
}

function layerPatterns(): string[] {
  const { forbidden } = createRequire(import.meta.url)(join(REPO_ROOT, '.dependency-cruiser.cjs')) as {
    forbidden: Array<{ from: RuleSide; to: RuleSide }>;
  };
  return forbidden
    .flatMap((rule) => [rule.from, rule.to])
    .flatMap((side) => [side.path, side.pathNot])
    .flatMap((pattern) => pattern ?? [])
    .filter((pattern) => pattern.startsWith('^src/') && !pattern.includes('$1'));
}

/** Chemins `src/...` écrits entre apostrophes ou guillemets, sans joker. */
function quotedPaths(file: string): string[] {
  return [...readRepoFile(file).matchAll(/['"]!?(src\/[\w./-]+)['"]/g)].flatMap((match) => match[1] ?? []);
}

describe('chemins cités par les contrôles', () => {
  it('règles de couches (.dependency-cruiser.cjs)', () => {
    const patterns = layerPatterns();
    expect(patterns.length).toBeGreaterThan(10);
    expect(patterns.flatMap(alternatives).filter(matchesNothing)).toEqual([]);
  });

  it.each(['scripts/check-forbidden.mjs', 'scripts/build.mjs', 'biome.json'])('%s', (file) => {
    const paths = quotedPaths(file);
    expect(paths.length).toBeGreaterThan(0);
    expect(paths.filter(pointsNowhere)).toEqual([]);
  });

  it('seuils de couverture (vitest.config.ts)', () => {
    const thresholds = Object.keys(vitestConfig.test?.coverage?.thresholds ?? {});
    const folders = thresholds.filter((key) => key.startsWith('src/')).map((key) => key.replace('/**', ''));
    expect(folders).toHaveLength(4);
    expect(folders.filter(pointsNowhere)).toEqual([]);
  });

  it('relecture obligatoire (.github/CODEOWNERS)', () => {
    const paths = [...readRepoFile('.github/CODEOWNERS').matchAll(/^\/(src\/\S+)/gm)].flatMap(
      (match) => match[1] ?? [],
    );
    expect(paths.length).toBeGreaterThan(0);
    expect(paths.filter(pointsNowhere)).toEqual([]);
  });

  it('un emplacement prévu quitte la liste dès sa création', () => {
    expect(PLANNED.filter((path) => existsSync(join(REPO_ROOT, path)))).toEqual([]);
  });
});
