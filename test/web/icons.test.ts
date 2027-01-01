import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { makeTree, REPO_ROOT, runScript } from '#test/helpers/run-script.js';
import { ICON_PATHS } from '#web/icons/generated.js';
import { ICON_NAMES } from '#web/icons/list.js';

// Icônes Phosphor « regular » (docs/12 §7) : liste blanche src/web/icons/list.ts, tracés extraits du paquet
// de développement par scripts/build-icons.mjs, fichier commité et comparé ici à une nouvelle extraction.

const ICONS = join(REPO_ROOT, 'src/web/icons');
const PACKAGE = join(REPO_ROOT, 'node_modules/@phosphor-icons/core');

describe('icônes Phosphor', () => {
  it('generated.ts est exactement ce que produit le script', () => {
    const { root, cleanup } = makeTree({});
    try {
      const result = runScript('scripts/build-icons.mjs', [`--out=${root}`]);
      expect(result.status, result.stderr).toBe(0);
      for (const file of ['generated.ts', 'LICENSE-phosphor.txt']) {
        expect(readFileSync(join(ICONS, file), 'utf8'), file).toBe(readFileSync(join(root, file), 'utf8'));
      }
    } finally {
      cleanup();
    }
  });

  it("contient la liste blanche et rien d'autre, sans doublon et dans l'ordre alphabétique", () => {
    expect(Object.keys(ICON_PATHS)).toEqual([...ICON_NAMES]);
    expect([...new Set(ICON_NAMES)].sort()).toEqual([...ICON_NAMES]);
  });

  it('chaque tracé est celui du fichier regular du paquet', () => {
    for (const name of ICON_NAMES) {
      const svg = readFileSync(join(PACKAGE, `assets/regular/${name}.svg`), 'utf8');
      expect(svg, name).toContain(`d="${ICON_PATHS[name]}"`);
    }
  });

  it('joint la licence MIT de Phosphor', () => {
    const license = readFileSync(join(ICONS, 'LICENSE-phosphor.txt'), 'utf8');
    expect(license).toBe(readFileSync(join(PACKAGE, 'LICENSE'), 'utf8'));
    expect(license).toContain('MIT License');
  });

  it('aucune image dans src/web : tous les dessins passent par les tracés générés', () => {
    const images = readdirSync(join(REPO_ROOT, 'src/web'), { recursive: true, encoding: 'utf8' }).filter((file) =>
      /\.(svg|png|jpe?g|gif|webp|ico)$/.test(file),
    );
    expect(images).toEqual([]);
  });
});
