import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { makeTree, REPO_ROOT, runScript } from '#test/helpers/run-script.js';

// htmx est servi au navigateur depuis src/web/static/vendor/ : copie conforme du paquet npm épinglé par le
// lockfile (scripts/vendor-htmx.mjs), jamais modifiée à la main (ADR-0004).

const PACKAGE = join(REPO_ROOT, 'node_modules/htmx.org');
const VENDOR = join(REPO_ROOT, 'src/web/static/vendor');

describe('htmx vendorisé', () => {
  it.each([
    ['htmx.min.js', 'dist/htmx.min.js'],
    ['LICENSE-htmx.txt', 'LICENSE'],
  ])('%s est identique à %s du paquet npm', (vendored, source) => {
    expect(readFileSync(join(VENDOR, vendored)).equals(readFileSync(join(PACKAGE, source)))).toBe(true);
  });

  it("a une licence admise à l'exécution (CONVENTIONS.md §Licence)", () => {
    const { license } = JSON.parse(readFileSync(join(PACKAGE, 'package.json'), 'utf8')) as { license: string };
    expect(license).toBe('0BSD');
  });

  it('le script recopie les deux fichiers dans le dossier demandé', () => {
    const { root, cleanup } = makeTree({});
    try {
      const result = runScript('scripts/vendor-htmx.mjs', [`--out=${root}/vendor`]);
      expect(result.status, result.stderr).toBe(0);
      const copied = readFileSync(join(root, 'vendor/htmx.min.js'));
      expect(copied.equals(readFileSync(join(PACKAGE, 'dist/htmx.min.js')))).toBe(true);
      expect(readFileSync(join(root, 'vendor/LICENSE-htmx.txt'), 'utf8')).toContain('Zero-Clause BSD');
    } finally {
      cleanup();
    }
  });
});
