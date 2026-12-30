import { readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { cruise, type ICruiseOptions, type ICruiseResult, type IForbiddenRuleType } from 'dependency-cruiser';
import extractTSConfig from 'dependency-cruiser/config-utl/extract-ts-config';
import { build } from 'esbuild';
import { afterEach, describe, expect, it } from 'vitest';
import { makeTree, REPO_ROOT } from '#test/helpers/run-script.js';

// SEC-07 (docs/11, ADR-0009) : le code de l'application n'importe jamais src/signer/. Les clés privées
// n'existent que dans le signataire : un import, même indirect ou dynamique, mettrait son code (accès à
// signer.db, déchiffrement des clés) dans le processus de l'application. Trois preuves sur le vrai code :
// les règles de .dependency-cruiser.cjs (présentes et sans violation), le graphe réellement embarqué par
// esbuild dans dist/lockmaster.mjs, et l'absence d'import() ou de require() que ni l'un ni l'autre ne
// sauraient résoudre.

const CONFIG_PATH = join(REPO_ROOT, '.dependency-cruiser.cjs');
const SIGNER_RULES = ['only-signer-imports-signer', 'signer-isolated', 'signer-isolated-transitive'] as const;

const config = createRequire(import.meta.url)(CONFIG_PATH) as {
  forbidden: IForbiddenRuleType[];
  options: ICruiseOptions;
};
const rule = (name: string) => config.forbidden.find((candidate) => candidate.name === name);

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
});

/** dependency-cruiser par son API, avec la vraie configuration, sur `src/` du dossier `baseDir`. */
async function cruiseSrc(baseDir: string): Promise<ICruiseResult> {
  const { output } = await cruise(
    ['src'],
    { ...config.options, ruleSet: { forbidden: config.forbidden }, validate: true, baseDir },
    {},
    { tsConfig: extractTSConfig(join(baseDir, 'tsconfig.json')) },
  );
  if (typeof output === 'string') throw new Error('résultat de dependency-cruiser inattendu');
  return output;
}

/**
 * Bundle en mémoire, mêmes options essentielles que scripts/build.mjs ; rend les fichiers embarqués,
 * relatifs à `root`. L'application (src/main.ts) et le signataire (src/signer/main.ts) sont deux bundles
 * distincts (ADR-0009, scripts/build.mjs) : aucun fichier de src/signer/ ne doit entrer dans le premier.
 */
async function bundledInputs(root: string, entry: string): Promise<string[]> {
  const result = await build({
    absWorkingDir: root,
    entryPoints: [join(root, entry)],
    bundle: true,
    platform: 'node',
    target: 'node24',
    format: 'esm',
    external: ['better-sqlite3', 'openpgp'],
    loader: { '.sql': 'text' },
    write: false,
    metafile: true,
    logLevel: 'silent',
  });
  return Object.keys(result.metafile.inputs);
}

/**
 * import() ou require() dont l'argument n'est pas une chaîne littérale : un chemin calculé échappe à
 * dependency-cruiser comme à esbuild (le module serait chargé depuis le disque à l'exécution).
 */
const COMPUTED_IMPORT = /\b(?:import|require)\s*\(\s*(?!['"])/;

/** Fichiers TypeScript de l'application : tout src/ sauf src/signer/. */
function applicationSources(): string[] {
  return readdirSync(join(REPO_ROOT, 'src'), { recursive: true, encoding: 'utf8' })
    .filter((path) => /\.tsx?$/.test(path) && !path.startsWith('signer/'))
    .map((path) => `src/${path}`);
}

describe("SEC-07 : l'application n'importe jamais src/signer/", () => {
  it('les règles du signataire existent, en erreur, avec leur portée attendue', () => {
    for (const name of SIGNER_RULES) expect(rule(name), name).toMatchObject({ severity: 'error' });
    expect(rule('only-signer-imports-signer')).toMatchObject({
      from: { path: '^src/', pathNot: '^src/signer/' },
      to: { path: '^src/signer/' },
    });
    expect(rule('signer-isolated-transitive')).toMatchObject({
      from: { path: '^src/signer/' },
      to: { reachable: true },
    });
    // Les imports de type comptent aussi (un `import type` peut devenir un import de valeur).
    expect(config.options.tsPreCompilationDeps).toBe(true);
  });

  it('dependency-cruiser sur le vrai src/ : aucune violation des règles du signataire', async () => {
    const result = await cruiseSrc(REPO_ROOT);
    const sources = result.modules.map((module) => module.source);
    // Témoins : le graphe couvre bien l'application et le signataire.
    expect(sources).toEqual(expect.arrayContaining(['src/main.ts', 'src/signer/main.ts']));
    expect(sources.some((source) => source.startsWith('src/infra/signer-client/'))).toBe(true);
    const violations = result.summary.violations.filter((violation) =>
      (SIGNER_RULES as readonly string[]).includes(violation.rule.name),
    );
    expect(violations).toEqual([]);
    const fromApplication = result.modules
      .filter((module) => module.source.startsWith('src/') && !module.source.startsWith('src/signer/'))
      .flatMap((module) => module.dependencies.map((dependency) => `${module.source} -> ${dependency.resolved}`))
      .filter((edge) => edge.includes('-> src/signer/'));
    expect(fromApplication).toEqual([]);
    // Analyse de tout src/ : plusieurs secondes quand la suite complète charge la machine.
  }, 60_000);

  it("le bundle de l'application (src/main.ts) n'embarque aucun fichier de src/signer/", async () => {
    const application = await bundledInputs(REPO_ROOT, 'src/main.ts');
    expect(application).toContain('src/main.ts');
    expect(application.filter((input) => input.startsWith('src/signer/'))).toEqual([]);
    // Témoin : le bundle du signataire, lui, les embarque.
    expect(await bundledInputs(REPO_ROOT, 'src/signer/main.ts')).toContain('src/signer/server.ts');
  });

  it("aucun import() ni require() à argument calculé dans le code de l'application", () => {
    const offenders = applicationSources().filter((path) =>
      COMPUTED_IMPORT.test(readFileSync(join(REPO_ROOT, path), 'utf8')),
    );
    expect(offenders).toEqual([]);
  });
});

describe('SEC-07 : un import dynamique de src/signer/ est détecté', () => {
  const tree = (main: string) => {
    const { root, cleanup } = makeTree({
      'tsconfig.json': JSON.stringify({ compilerOptions: { module: 'nodenext', moduleResolution: 'nodenext' } }),
      'src/main.ts': main,
      'src/signer/keys.ts': 'export const secret = 1;\n',
    });
    cleanups.push(cleanup);
    return root;
  };

  it('par dependency-cruiser (règle only-signer-imports-signer) et par esbuild', async () => {
    const root = tree("export const load = () => import('./signer/keys.js');\n");
    const violations = (await cruiseSrc(root)).summary.violations.map((violation) => violation.rule.name);
    expect(violations).toContain('only-signer-imports-signer');
    expect(await bundledInputs(root, 'src/main.ts')).toContain('src/signer/keys.ts');
  });

  it("import() à chemin calculé : invisible des deux outils, d'où la recherche textuelle", async () => {
    const main = "const dir = './signer/';\nexport const load = () => import(dir + 'keys.js');\n";
    const root = tree(main);
    expect((await cruiseSrc(root)).summary.violations).toEqual([]);
    expect(await bundledInputs(root, 'src/main.ts')).not.toContain('src/signer/keys.ts');
    expect(COMPUTED_IMPORT.test(main)).toBe(true);
    expect(COMPUTED_IMPORT.test("const a = await import('./signer-client/index.js');\n")).toBe(false);
  });
});
