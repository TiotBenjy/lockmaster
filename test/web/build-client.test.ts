import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { makeTree, REPO_ROOT, runScript } from '#test/helpers/run-script.js';
import { COMPONENTS } from '#web/client/registry.js';
import packageJson from '../../package.json' with { type: 'json' };

// static/app.js : Alpine (build CSP) et nos composants, compilés par esbuild (ADR-0011).

const tree = makeTree({});
const appJs = join(tree.root, 'app.js');
let code = '';

beforeAll(() => {
  const result = runScript('scripts/build-client.mjs', [`--out=${appJs}`]);
  if (result.status !== 0) throw new Error(result.stderr);
  code = readFileSync(appJs, 'utf8');
}, 60_000);
afterAll(() => tree.cleanup());

describe('scripts/build-client.mjs', () => {
  it('contient chaque composant enregistré', () => {
    expect(Object.keys(COMPONENTS).length).toBeGreaterThan(0);
    for (const name of Object.keys(COMPONENTS)) expect(code, name).toContain(name);
  });

  it('tient en un seul fichier, sans import ni code de Node, avec sa carte de source à côté', () => {
    expect(code).not.toMatch(/\bimport\s*[({"']|\brequire\(/);
    expect(code).not.toContain('process.env');
    expect(existsSync(`${appJs}.map`)).toBe(true);
  });

  it('ne contient que de l ASCII (aucun caractère à interpréter selon l encodage)', () => {
    expect(/^[\x20-\x7e\n\t]*$/.test(code)).toBe(true);
  });

  it('pnpm dev le construit avant de démarrer', () => {
    expect(packageJson.scripts.dev).toMatch(/^node scripts\/build-client\.mjs && tsx watch /);
  });

  it('esbuild compile le TSX du serveur avec le moteur JSX de Preact (tsconfig.json)', () => {
    const outfile = join(tree.root, 'page.mjs');
    writeFileSync(
      join(tree.root, 'build.mjs'),
      `import { build } from '${join(REPO_ROOT, 'node_modules/esbuild/lib/main.js')}';
await build({ stdin: { contents: "import { renderDocument } from '#web/render.js';\\nimport { Badge } from '#web/components/Badge.js';\\nconsole.log(renderDocument(<Badge>a&b</Badge>));", loader: 'tsx', resolveDir: '${REPO_ROOT}' }, outfile: '${outfile}', bundle: true, platform: 'node', format: 'esm', tsconfig: '${join(REPO_ROOT, 'tsconfig.json')}' });
`,
    );
    const built = spawnSync(process.execPath, [join(tree.root, 'build.mjs')], { encoding: 'utf8', shell: false });
    expect(built.stderr).toBe('');
    const page = spawnSync(process.execPath, [outfile], { encoding: 'utf8', shell: false });
    expect(page.stdout).toMatch(/^<!doctype html><span class="badge">a&amp;b<\/span>/);
  });
});
