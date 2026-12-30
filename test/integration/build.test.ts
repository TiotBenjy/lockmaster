import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { WorkerPool } from '#pipeline/sandbox/pool.js';
import { buildDeb } from '#test/fixtures/builders/deb.js';
import { REPO_ROOT, runScript } from '#test/helpers/run-script.js';
import packageJson from '../../package.json' with { type: 'json' };

// `pnpm build` (scripts/build.mjs) : deux bundles distincts (application, signataire, ADR-0009),
// better-sqlite3 externe copié avec son module natif, openpgp externe copié tel quel (exception LGPL),
// licences tierces jointes.

let out: string;
beforeAll(() => {
  out = mkdtempSync(join(tmpdir(), 'lockmaster-dist-'));
  const result = runScript('scripts/build.mjs', [`--out=${out}`, '--dev']);
  if (result.status !== 0) throw new Error(`build en échec : ${result.stderr}`);
}, 120_000);
afterAll(() => rmSync(out, { recursive: true, force: true }));

const run = (file: string, args: string[]) =>
  spawnSync(process.execPath, [join(out, file), ...args], { cwd: REPO_ROOT, encoding: 'utf8', shell: false });

describe('scripts/build.mjs', () => {
  it('exige le module natif compilé depuis les sources pour une livraison (--out sans --native)', () => {
    const target = mkdtempSync(join(tmpdir(), 'lockmaster-dist-'));
    try {
      const result = runScript('scripts/build.mjs', [`--out=${target}`]);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toMatch(/--native/);
    } finally {
      rmSync(target, { recursive: true, force: true });
    }
  });

  it("produit le bundle de l'application, exécutable", () => {
    const result = run('lockmaster.mjs', ['--version']);
    expect(result.stdout.trim()).toBe(packageJson.version);
    expect(run('lockmaster.mjs', ['--help']).stdout).toContain('lockmaster serve');
  });

  it('produit le bundle du signataire, exécutable', () => {
    expect(run('lockmaster-signer.mjs', ['--help']).stdout).toContain('lockmaster signer init');
  });

  it("produit le worker d'analyse, sans base, serveur HTTP ni OpenPGP, utilisable par le pool", async () => {
    const worker = readFileSync(join(out, 'analysis-worker.mjs'), 'utf8');
    for (const forbidden of ['better-sqlite3', 'fastify', 'openpgp'])
      expect(worker, forbidden).not.toContain(forbidden);
    const deb = buildDeb();
    const path = join(out, 'paquet.deb');
    writeFileSync(path, deb);
    const pool = new WorkerPool({
      size: 1,
      maxQueued: 0,
      deadlineMs: 20_000,
      heapMb: 128,
      script: { url: pathToFileURL(join(out, 'analysis-worker.mjs')), execArgv: [] },
    });
    try {
      const parsed = await pool.parse({ format: 'deb', path, size: deb.length, limits: DEFAULT_LIMITS });
      expect(parsed).toMatchObject({ name: 'hello' });
    } finally {
      await pool.close();
    }
  });

  it("n'embarque aucun code du signataire dans l'application, ni de serveur HTTP dans le signataire", () => {
    const app = readFileSync(join(out, 'lockmaster.mjs'), 'utf8');
    const signer = readFileSync(join(out, 'lockmaster-signer.mjs'), 'utf8');
    expect(app).not.toContain('signer.request_refused');
    expect(signer).toContain('signer.request_refused');
    expect(signer).not.toContain('fastify');
    expect(signer).not.toContain('@fastify/helmet');
  });

  it('copie better-sqlite3 et son module natif, utilisables par le bundle', () => {
    expect(existsSync(join(out, 'node_modules/better-sqlite3/build/Release/better_sqlite3.node'))).toBe(true);
    expect(existsSync(join(out, 'node_modules/better-sqlite3/prebuilds'))).toBe(false);
    const probe = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        "import D from 'better-sqlite3'; console.log(new D(':memory:').prepare('select 1 as x').get().x)",
      ],
      { cwd: out, encoding: 'utf8', shell: false },
    );
    expect(probe.stdout.trim()).toBe('1');
  });

  it('livre openpgp comme module séparé, copié sans modification avec sa licence (exception LGPL)', () => {
    const source = join(REPO_ROOT, 'node_modules/openpgp');
    const target = join(out, 'node_modules/openpgp');
    for (const file of ['package.json', 'LICENSE', 'dist/node/openpgp.mjs', 'dist/node/openpgp.min.cjs']) {
      expect(readFileSync(join(target, file)).equals(readFileSync(join(source, file))), file).toBe(true);
    }
    const probe = spawnSync(
      process.execPath,
      ['--input-type=module', '-e', "import * as o from 'openpgp'; console.log(typeof o.generateKey)"],
      { cwd: out, encoding: 'utf8', shell: false },
    );
    expect(probe.stdout.trim()).toBe('function');
    // Aucun bundle n'embarque le code de la bibliothèque : un import resterait un import.
    for (const bundle of ['lockmaster.mjs', 'lockmaster-signer.mjs']) {
      expect(readFileSync(join(out, bundle), 'utf8'), bundle).not.toContain('OpenPGP.js');
    }
  });

  it('joint les licences des dépendances de production', () => {
    const licenses = readFileSync(join(out, 'THIRD-PARTY-LICENSES.txt'), 'utf8');
    for (const name of ['fastify', 'better-sqlite3', 'zod', 'pino', 'smol-toml', 'openpgp'])
      expect(licenses).toContain(name);
    expect(readFileSync(join(out, 'LICENSE'), 'utf8')).toContain('MIT');
  });
});
