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

/** Paquets dont du code est dans app.js, d'après la carte de source du même build. Alpine embarque lui-même
 * du code de Vue : les commentaires `// node_modules/...` de son fichier le disent. */
function bundledPackages(): string[] {
  const appJs = join(tree.root, 'app.js');
  const result = runScript('scripts/build-client.mjs', [`--out=${appJs}`]);
  if (result.status !== 0) throw new Error(result.stderr);
  const { sources, sourcesContent } = JSON.parse(readFileSync(`${appJs}.map`, 'utf8')) as {
    sources: string[];
    sourcesContent: string[];
  };
  const embedded = sourcesContent.flatMap((content) => content.match(/^\/\/ node_modules\/.+$/gm) ?? []);
  const names = [...sources, ...embedded].flatMap(
    (source) => /.*node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(source)?.[1] ?? [],
  );
  return [...new Set(names)].sort();
}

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

  it('joint le texte de licence de chaque paquet inclus dans app.js', () => {
    const packages = bundledPackages();
    expect(packages).toEqual(['@alpinejs/csp', '@vue/reactivity', '@vue/shared']);
    const sections = read('THIRD-PARTY-LICENSES.txt').split(`\n${'-'.repeat(72)}\n`);
    for (const name of packages) {
      const section = sections.find((text) => `\n${text}`.includes(`\n${name} `)) ?? '';
      expect(section, name).toContain('Permission is hereby granted, free of charge');
      expect(section, name).not.toContain('non fourni par le paquet ;');
    }
  });
});
