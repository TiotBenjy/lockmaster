#!/usr/bin/env node
// Copie htmx (paquet npm de développement `htmx.org`, version épinglée par le lockfile) dans
// src/web/static/vendor/, avec sa licence. À relancer après chaque mise à jour du paquet ; le fichier copié
// ne se modifie pas à la main (ADR-0004), test/web/vendor-htmx.test.ts le compare à celui du paquet.
// Usage : node scripts/vendor-htmx.mjs [--out=dossier]
import { copyFileSync, mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';

const root = resolve(import.meta.dirname, '..');
const { values } = parseArgs({ options: { out: { type: 'string' } } });
const out = resolve(root, values.out ?? 'src/web/static/vendor');
const source = join(root, 'node_modules/htmx.org');

mkdirSync(out, { recursive: true });
copyFileSync(join(source, 'dist/htmx.min.js'), join(out, 'htmx.min.js'));
copyFileSync(join(source, 'LICENSE'), join(out, 'LICENSE-htmx.txt'));
console.log(`htmx : ${out}`);
