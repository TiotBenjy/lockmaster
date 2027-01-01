// Compilation du code navigateur (src/web/client/main.ts) en un seul fichier servi depuis 'self' (ADR-0011),
// commune à `pnpm dev` (scripts/build-client.mjs) et à `pnpm build` (scripts/build.mjs).
import { join, resolve } from 'node:path';
import { build } from 'esbuild';

const root = resolve(import.meta.dirname, '../..');

// Premières versions qui connaissent `light-dark()`, dont dépend src/web/static/app.css.
const BROWSERS = ['chrome123', 'edge123', 'firefox120', 'safari17.5'];

/**
 * @param {string} outfile
 * @param {{ sourcemap: boolean }} options la carte de source sert au développement, jamais livrée
 */
export async function buildClient(outfile, { sourcemap }) {
  await build({
    entryPoints: [join(root, 'src/web/client/main.ts')],
    outfile,
    bundle: true,
    platform: 'browser',
    format: 'iife',
    target: BROWSERS,
    define: { 'process.env.NODE_ENV': '"production"' },
    minify: true,
    sourcemap,
    // Les licences sont dans THIRD-PARTY-LICENSES.txt.
    legalComments: 'none',
    logLevel: 'warning',
  });
}
