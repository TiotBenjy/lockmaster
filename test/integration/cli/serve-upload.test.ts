import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type RunningServer, startServer } from '#cli/commands/serve.js';
import { loadConfig } from '#config/load.js';
import { databasePath, openDatabase } from '#db/connection.js';
import { FakeMalwareScanner } from '#test/fakes/malware-scanner.js';
import { FakeVulnScanner } from '#test/fakes/vuln-scanner.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { type InitReady, readyForInit } from '#test/helpers/init.js';
import {
  createDebRepository,
  createToken,
  createUploadToken,
  grantRole,
  grantUploader,
  packageState,
  waitFor,
} from '#test/helpers/upload-install.js';

// Parcours de `serve` : jeton créé par la CLI, upload par l'API, pipeline de sécurité complet avec le faux
// antivirus et le faux analyseur CVE (suites de conformité), file de revue pour un nom nouveau, décision d'un
// second compte par l'API, puis publication du premier canal par la file de jobs sur la cible locale.

const MIB = 1024 * 1024;
let install: ReturnType<typeof installation>;
let ready: InitReady;
let token: string;
let reviewerToken: string;
const REPO = 'interne';

beforeAll(async () => {
  // Sonde des limites de l'antivirus bornée à 2 Mio : le faux la passe sans lire la taille par défaut.
  install = installation(await freePort(), `\n[scanners.clamav]\nmax_stream_bytes = ${2 * MIB}\n`);
  ready = await readyForInit(install);
  // Racine de la cible locale : créée par le paquet lockmaster-repo (ou le volume du conteneur repo).
  mkdirSync(join(install.root, 'repo'));
  expect((await cli(ready.initArgs)).code).toBe(0);
  await createDebRepository(install.config, REPO);
  grantUploader(install.dataDir);
  grantRole(install.dataDir, 'relecteur', 'maintainer');
  token = await createUploadToken(install.config, REPO);
  reviewerToken = await createToken(install.config, 'relecteur', [`review:decide:${REPO}`]);
}, 120_000);

afterAll(async () => {
  await ready.stop();
  install.cleanup();
});

async function upload(base: string, version: string): Promise<Response> {
  const body = buildDeb({ control: { ...DEFAULT_CONTROL, Package: 'acme-app', Source: 'acme-app', Version: version } });
  return fetch(`${base}/api/v1/repos/${REPO}/packages`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/octet-stream' },
    body: Buffer.from(body),
  });
}

describe('serve : pipeline de sécurité, revue et publication', () => {
  const config = () => loadConfig({ path: install.config, env: {} });
  const base = () => `http://127.0.0.1:${config().http.listen.port}`;
  const inRelease = () => join(install.root, 'repo', 'public', 'apt', REPO, 'dists', 'stable', 'InRelease');
  let running: RunningServer;
  let packageId: string;

  beforeAll(async () => {
    const scanners = { malware: new FakeMalwareScanner(2 * MIB), vulns: new FakeVulnScanner() };
    running = await startServer(config(), { scanners });
  });
  afterAll(async () => {
    await running.stop();
  });

  it('analyse le paquet reçu et le met en revue (nom nouveau), sans rien publier', async () => {
    const response = await upload(base(), '1.0');
    expect(response.status).toBe(202);
    const body = (await response.json()) as { id: string; state: string };
    expect(body.state).toBe('received');
    packageId = body.id;
    await waitFor(() => packageState(install.dataDir, packageId) === 'pending_review');
    expect(existsSync(inRelease())).toBe(false);
  });

  it('publie le paquet sur la cible locale par la file de jobs une fois approuvé par un relecteur', async () => {
    const response = await fetch(`${base()}/api/v1/packages/${packageId}/decisions`, {
      method: 'POST',
      headers: { authorization: `Bearer ${reviewerToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ verdict: 'allow', reason: 'nom nouveau vérifié : paquet interne attendu' }),
    });
    expect(response.status, await response.clone().text()).toBe(200);
    expect(await response.json()).toMatchObject({ state: 'approved', channel: 'stable' });
    await waitFor(() => existsSync(inRelease()));
    expect(readFileSync(inRelease(), 'utf8')).toContain('Suite: stable');
    const pool = join(install.root, 'repo', 'public', 'apt', REPO, 'pool', 'main', 'a', 'acme-app');
    expect(existsSync(join(pool, 'acme-app_1.0_amd64.deb'))).toBe(true);
  });
});

/**
 * Vide la file laissée par les `serve` précédents : selon la vitesse de la machine, la vérification de la
 * cible (public_url injoignable) a pu y mettre une resynchronisation, que `publish` ne double pas.
 */
function emptyJobQueue(): void {
  const db = openDatabase(databasePath(install.dataDir), { create: false });
  try {
    db.prepare("DELETE FROM job WHERE state IN ('queued', 'running')").run();
  } finally {
    db.close();
  }
}

describe('CLI des cibles et de la publication', () => {
  const args = (...words: string[]) => [...words, '--config', install.config];

  it('targets list montre la génération servie par canal', async () => {
    const result = await cli(args('targets', 'list'));
    expect(result.code).toBe(0);
    expect(result.stdout).toMatch(/^local\tlocal\thttp:\/\/127\.0\.0\.1:1/m);
    expect(result.stdout).toMatch(new RegExp(`^  ${REPO}/stable\tgénération 1\t`, 'm'));
  });

  it('targets check signale le fichier InRelease que nginx ne sert pas, et sort en 1', async () => {
    const result = await cli(args('targets', 'check', 'local'));
    expect(result.code).toBe(1);
    expect(result.stdout).toMatch(/^local\t\d+ écart\(s\)/m);
    expect(result.stdout).toMatch(/^ {2}http/m);
  });

  it('targets check refuse une cible inconnue et un second argument', async () => {
    expect((await cli(args('targets', 'check', 'inconnue'))).code).toBe(64);
    expect((await cli(args('targets', 'check', 'local', 'autre'))).code).toBe(64);
    expect((await cli(args('targets', 'list', 'local'))).code).toBe(64);
  });

  it('publish met en file des jobs sans publier, et vérifie ses options', async () => {
    emptyJobQueue();
    const queued = await cli(args('publish', '--repo', REPO, '--channel', 'stable'));
    expect(queued.code).toBe(0);
    expect(queued.stdout).toMatch(/^1 job\(s\) mis en file/);
    const again = await cli(args('publish', '--all'));
    expect(again.stdout).toMatch(/^0 job\(s\) mis en file/);
    const resync = await cli(args('publish', '--repo', REPO, '--target', 'local'));
    expect(resync.stdout).toMatch(/^1 job\(s\) mis en file/);
    expect((await cli(args('publish'))).code).toBe(64);
    expect((await cli(args('publish', '--all', '--repo', REPO))).code).toBe(64);
    expect((await cli(args('publish', '--repo', 'absent'))).code).toBe(1);
    expect((await cli(args('publish', '--repo', REPO, '--target', 'absente'))).code).toBe(1);
  });
});
