import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { makeTree, runScript } from '#test/helpers/run-script.js';

// SEC-12 : le script servi au navigateur n'évalue aucune chaîne. La CSP sans `unsafe-eval` le bloquerait ;
// ce test arrête le build avant, par exemple si la build standard d'Alpine remplaçait la build CSP.

const EVALUATION = /\beval\b|\bFunction\s*\(|\bnew\s+Function\b|AsyncFunction|\bsetTimeout\(\s*["'`]/;

const tree = makeTree({});
let code = '';

beforeAll(() => {
  const outfile = join(tree.root, 'app.js');
  const result = runScript('scripts/build-client.mjs', [`--out=${outfile}`]);
  if (result.status !== 0) throw new Error(result.stderr);
  code = readFileSync(outfile, 'utf8');
}, 60_000);
afterAll(() => tree.cleanup());

describe('SEC-12 : static/app.js', () => {
  it("n'évalue aucune chaîne", () => {
    expect(code.length).toBeGreaterThan(10_000);
    expect(EVALUATION.exec(code)?.[0]).toBeUndefined();
  });

  it('le motif reconnaît bien une évaluation (htmx en contient, éteintes par allowEval)', () => {
    const htmx = readFileSync(join(import.meta.dirname, '../../src/web/static/vendor/htmx.min.js'), 'utf8');
    expect(EVALUATION.test(htmx)).toBe(true);
  });
});
