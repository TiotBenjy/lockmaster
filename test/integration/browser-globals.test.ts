import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { makeTree, REPO_ROOT } from '#test/helpers/run-script.js';

// tsconfig.json déclare les types du DOM pour tout le dépôt : sans cette règle, `name` ou `location` oublié dans
// le code serveur compilerait puis échouerait à l'exécution (biome.browser-globals.json).

const readRepoFile = (path: string) => readFileSync(join(REPO_ROOT, path), 'utf8');

/** Contrôle un seul fichier avec la configuration du dépôt. */
function lint(path: string, code: string): { status: number | null; output: string } {
  const tree = makeTree({
    'biome.json': readRepoFile('biome.json'),
    'biome.browser-globals.json': readRepoFile('biome.browser-globals.json'),
    '.gitignore': readRepoFile('.gitignore'),
    [path]: code,
  });
  try {
    const biome = join(REPO_ROOT, 'node_modules/@biomejs/biome/bin/biome');
    const result = spawnSync(process.execPath, [biome, 'lint', '.'], {
      cwd: tree.root,
      encoding: 'utf8',
      shell: false,
    });
    return { status: result.status, output: result.stdout + result.stderr };
  } finally {
    tree.cleanup();
  }
}

describe('globales du navigateur', () => {
  it.each(['src/signer/a.ts', 'src/modules/auth/a.ts', 'src/http/a.ts', 'src/web/components/A.tsx'])(
    'refusées dans %s',
    (path) => {
      const names = ['name', 'location', 'document', 'window', 'HTMLElement', 'XMLHttpRequest'];
      const { status, output } = lint(path, `export const a = [${names.join(', ')}];\n`);
      expect(status).toBe(1);
      expect(output.match(/lint\/style\/noRestrictedGlobals/g)).toHaveLength(names.length);
    },
  );

  it('admises dans le code du navigateur ; un nom déclaré localement reste permis ailleurs', () => {
    expect(lint('src/web/client/a.ts', 'export const a = document.title;\n').status).toBe(0);
    const local = 'export function a(name: string): string {\n  return name;\n}\n';
    expect(lint('src/signer/a.ts', local).status).toBe(0);
  });

  it('la liste couvre toute globale du DOM que Node ne fournit pas', () => {
    const lib = readRepoFile('node_modules/typescript/lib/lib.dom.d.ts');
    const declared = [...lib.matchAll(/^declare (?:var|let|const|function) (\w+)/gm)].flatMap(
      (match) => match[1] ?? [],
    );
    expect(declared.length).toBeGreaterThan(500);
    const config = readRepoFile('biome.browser-globals.json');
    const missing = declared.filter((name) => !(name in globalThis) && !config.includes(`"${name}":`));
    expect(missing).toEqual([]);
  });
});
