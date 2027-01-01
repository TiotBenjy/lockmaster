#!/usr/bin/env node
// Compile les composants Alpine en src/web/static/app.js (ignoré par git), avec sa carte de source, pour
// `pnpm dev`. À relancer après une modification de src/web/client/ pendant que le serveur tourne.
// Usage : node scripts/build-client.mjs [--out=fichier]
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { buildClient } from './lib/client-bundle.mjs';

const root = resolve(import.meta.dirname, '..');
const { values } = parseArgs({ options: { out: { type: 'string' } } });
const outfile = resolve(root, values.out ?? 'src/web/static/app.js');

await buildClient(outfile, { sourcemap: true });
console.log(`client : ${outfile}`);
