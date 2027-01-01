#!/usr/bin/env node
// Extrait du paquet de développement `@phosphor-icons/core` les icônes « regular » de la liste blanche
// src/web/icons/list.ts (docs/12 §7) : src/web/icons/generated.ts (tracés) et LICENSE-phosphor.txt. Les deux
// fichiers sont commités ; test/web/icons.test.ts les compare à une nouvelle extraction.
// Usage : node scripts/build-icons.mjs [--out=dossier]
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
// Node 24 lit directement un fichier TypeScript sans syntaxe à transformer.
import { ICON_NAMES } from '../src/web/icons/list.ts';

const root = resolve(import.meta.dirname, '..');
const { values } = parseArgs({ options: { out: { type: 'string' } } });
const out = resolve(root, values.out ?? 'src/web/icons');
const source = join(root, 'node_modules/@phosphor-icons/core');

// Forme unique des icônes « regular » : un seul tracé, sur une grille de 256. Toute autre forme (script, style,
// plusieurs tracés) arrête l'extraction.
const SINGLE_PATH_SVG =
  /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="0 0 256 256" fill="currentColor"><path d="([MmLlHhVvCcSsQqTtAaZz0-9.,\s-]+)"\/><\/svg>\s*$/;

function iconPath(name) {
  const svg = readFileSync(join(source, `assets/regular/${name}.svg`), 'utf8');
  const path = SINGLE_PATH_SVG.exec(svg)?.[1];
  if (path === undefined) throw new Error(`icône ${name} : forme inattendue, un seul tracé est admis`);
  return path;
}

/** Une clé qui est un identifiant s'écrit sans apostrophes, comme le veut le formateur. */
function propertyKey(name) {
  return /^[a-z]+$/.test(name) ? name : `'${name}'`;
}

function propertyLines(name) {
  const key = propertyKey(name);
  const value = `'${iconPath(name)}'`;
  const line = `  ${key}: ${value},`;
  // Comme le formateur : au-delà de 120 caractères la valeur passe à la ligne, sauf après une clé très courte.
  if (line.length <= 120 || key.length <= 4) return line;
  return `  ${key}:\n    ${value},`;
}

const content = [
  '// Fichier généré par scripts/build-icons.mjs depuis @phosphor-icons/core (MIT, LICENSE-phosphor.txt) : ne pas',
  '// modifier. Ajouter une icône : src/web/icons/list.ts, puis relancer le script.',
  "import type { IconName } from './list.types.js';",
  '',
  'export const ICON_PATHS: Readonly<Record<IconName, string>> = {',
  ...ICON_NAMES.map(propertyLines),
  '};',
  '',
].join('\n');

mkdirSync(out, { recursive: true });
writeFileSync(join(out, 'generated.ts'), content);
copyFileSync(join(source, 'LICENSE'), join(out, 'LICENSE-phosphor.txt'));
console.log(`icônes : ${ICON_NAMES.length}`);
