import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { makeTree, REPO_ROOT, runScript } from '#test/helpers/run-script.js';
import packageJson from '../../package.json' with { type: 'json' };

// Fichiers du navigateur livrés par `pnpm build` : compilés par le build, jamais repris d'un essai local.

const tree = makeTree({});
const out = join(tree.root, 'dist');
const read = (path: string) => readFileSync(join(out, path), 'utf8');

beforeAll(() => {
  const result = runScript('scripts/build.mjs', [`--out=${out}`, '--dev']);
  if (result.status !== 0) throw new Error(`build en échec : ${result.stderr}`);
}, 120_000);
afterAll(() => tree.cleanup());

describe('scripts/build.mjs, fichiers du navigateur', () => {
  it('livre app.js, sans carte de source ni référence à une carte', () => {
    expect(read('static/app.js')).toContain('navDisclosure');
    expect(read('static/app.js')).not.toContain('sourceMappingURL');
    expect(existsSync(join(out, 'static/app.js.map'))).toBe(false);
  });

  it('livre la feuille de style, les polices et htmx, identiques aux sources', () => {
    const files = ['app.css', 'vendor/htmx.min.js', 'vendor/LICENSE-htmx.txt', 'fonts/inter-latin-wght-normal.woff2'];
    for (const file of files) {
      const source = readFileSync(join(REPO_ROOT, 'src/web/static', file));
      expect(readFileSync(join(out, 'static', file)).equals(source), file).toBe(true);
    }
  });

  it('joint les licences de htmx et des icônes, copiés dans le livrable sans être des dépendances de production', () => {
    const licenses = read('THIRD-PARTY-LICENSES.txt');
    const { devDependencies } = packageJson;
    expect(licenses).toContain(`htmx.org ${devDependencies['htmx.org']} : 0BSD`);
    expect(licenses).toContain('Zero-Clause BSD');
    expect(licenses).toContain(`@phosphor-icons/core ${devDependencies['@phosphor-icons/core']} : MIT`);
    expect(licenses).toContain('Phosphor Icons');
    for (const name of ['preact ', 'preact-render-to-string ', '@alpinejs/csp ']) expect(licenses).toContain(name);
  });
});
