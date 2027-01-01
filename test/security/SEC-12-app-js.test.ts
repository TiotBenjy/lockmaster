import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { makeTree, REPO_ROOT, runScript } from '#test/helpers/run-script.js';

// SEC-12 : le script servi au navigateur n'évalue aucune chaîne. Deux contrôles complémentaires :
//  - l'exécution sous un drapeau V8 qui refuse toute évaluation, sur le chemin de code parcouru par un montage
//    et un clic. C'est elle qui reconnaît l'évaluateur de la build standard d'Alpine ;
//  - un motif sur tout le fichier, y compris le code jamais exécuté ici, qui ne voit que les écritures
//    directes : il ne reconnaît ni un constructeur obtenu par un prototype ni un `Function` renommé.

const DIRECT_EVALUATION = /\beval\b|\bFunction\s*\(|\bnew\s+Function\b|AsyncFunction|\bsetTimeout\(\s*["'`]/;
const NO_EVALUATION_FLAG = '--disallow-code-generation-from-strings';

// Les trois dernières écritures échappent au motif.
const EVALUATIONS = [
  'eval("1")',
  'Object.getPrototypeOf(async function(){}).constructor("return 1")',
  'const F=Function;new F("return 1")',
  '(()=>{}).constructor("return 1")',
];

const tree = makeTree({});
const appJs = join(tree.root, 'app.js');
let code = '';

beforeAll(() => {
  const result = runScript('scripts/build-client.mjs', [`--out=${appJs}`]);
  if (result.status !== 0) throw new Error(result.stderr);
  code = readFileSync(appJs, 'utf8');
}, 60_000);
afterAll(() => tree.cleanup());

function mountAndClick(file: string, flags: readonly string[]) {
  const harness = join(REPO_ROOT, 'test/helpers/run-app-js.mjs');
  return spawnSync(process.execPath, [...flags, harness, file], { encoding: 'utf8', shell: false, timeout: 30_000 });
}

/** Le vrai app.js, dont la méthode appelée par le clic évalue d'abord une chaîne. */
function withEvaluation(evaluation: string): string {
  const method = 'toggleNav(){';
  expect(code.split(method)).toHaveLength(2);
  const file = join(tree.root, 'altered.js');
  writeFileSync(
    file,
    code.replace(method, () => `${method}${evaluation};`),
  );
  return file;
}

const CLICKED = JSON.stringify({ before: 'false', after: 'true' });

describe('SEC-12 : static/app.js', () => {
  it('monte un composant et répond au clic quand V8 refuse toute évaluation de chaîne', () => {
    const result = mountAndClick(appJs, [NO_EVALUATION_FLAG]);
    expect(result.stderr).toBe('');
    expect(result.stdout.trim()).toBe(CLICKED);
    expect(result.status).toBe(0);
  });

  it.each(EVALUATIONS)('contre-épreuve : %s fait échouer ce contrôle, et lui seul', (evaluation) => {
    const file = withEvaluation(evaluation);
    const refused = mountAndClick(file, [NO_EVALUATION_FLAG]);
    expect(refused.status).not.toBe(0);
    expect(refused.stderr).toContain('Code generation from strings disallowed');
    expect(mountAndClick(file, []).stdout.trim()).toBe(CLICKED);
  });

  it("n'écrit aucune évaluation directe, même dans le code non exécuté ci-dessus", () => {
    expect(code.length).toBeGreaterThan(10_000);
    expect(DIRECT_EVALUATION.exec(code)?.[0]).toBeUndefined();
  });

  it('le motif reconnaît une évaluation directe (htmx en contient, derrière allowEval)', () => {
    const htmx = readFileSync(join(REPO_ROOT, 'src/web/static/vendor/htmx.min.js'), 'utf8');
    expect(DIRECT_EVALUATION.test(htmx)).toBe(true);
  });
});
