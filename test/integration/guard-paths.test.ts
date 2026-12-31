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
  'src/modules/notify/',
  'src/modules/stats/',
  'src/modules/upstream/',
  'src/web/client/',
  'src/web/contracts/',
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
  const target = path.replace(/\/$/, '');
  const isPlanned = PLANNED.map((planned) => planned.replace(/\/$/, '')).some(
    (planned) => target === planned || target.startsWith(`${planned}/`),
  );
  return !isPlanned && !existsSync(join(REPO_ROOT, target));
}

/**
 * `^src/(a|b)/` -> `^src/a/` et `^src/b/` : une seule branche morte suffit à affaiblir une règle. Une
 * alternative imbriquée ou hors d'un groupe simple masquerait une branche morte : elle est refusée.
 */
function alternatives(pattern: string): string[] {
  const group = /\(([\w|-]+)\)/.exec(pattern);
  if (group?.[1] === undefined) {
    if (pattern.includes('|')) throw new Error(`motif trop complexe pour être vérifié : ${pattern}`);
    return [pattern];
  }
  const [whole, names] = group;
  return names.split('|').flatMap((name) => alternatives(pattern.replace(whole, name)));
}

const deadPatterns = (patterns: string[]) => patterns.flatMap(alternatives).filter(matchesNothing);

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
    .filter((pattern) => pattern.includes('src') && !pattern.includes('$1'));
}

/** Chemins `src/...` écrits entre apostrophes ou guillemets, sans joker. */
function quotedPaths(file: string): string[] {
  return [...readRepoFile(file).matchAll(/['"]!?(src\/[\w./-]+)['"]/g)].flatMap((match) => match[1] ?? []);
}

describe('chemins cités par les contrôles', () => {
  it('règles de couches (.dependency-cruiser.cjs)', () => {
    const patterns = layerPatterns();
    expect(patterns.length).toBeGreaterThan(10);
    expect(patterns.filter((pattern) => !pattern.startsWith('^src/'))).toEqual([]);
    expect(deadPatterns(patterns)).toEqual([]);
  });

  it('une seule branche morte est détectée, un motif imbriqué est refusé', () => {
    expect(deadPatterns(['^src/(cli|disparu)/', '^src/(app|main)\\.ts$'])).toEqual(['^src/disparu/']);
    expect(() => deadPatterns(['^src/((cli|http)/|(app|main)\\.ts$)'])).toThrow('trop complexe');
  });

  it("un chemin disparu est détecté, même s'il commence comme un emplacement prévu", () => {
    expect(['src/disparu/', 'src/infra/network/', 'src/infra/net/', 'src/main.ts'].filter(pointsNowhere)).toEqual([
      'src/disparu/',
      'src/infra/network/',
    ]);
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
