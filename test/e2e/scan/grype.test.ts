import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { createGrypeScanner } from '#scan/grype.js';
import { buildSbom } from '#scan/sbom.js';
import type { GrypeOptions } from '#scan/types.js';
import { describeVulnScannerContract } from '#test/contracts/vuln-scanner.contract.js';
import { FakeClock } from '#test/fakes/clock.js';
import { FakeRandom } from '#test/fakes/random.js';
import { REPO_ROOT } from '#test/helpers/run-script.js';
import { fixedSbom, UNKNOWN_PACKAGE, VULN_SAMPLES, vulnerableSbom } from '#test/helpers/vuln-samples.js';

// Client Grype face au vrai binaire épinglé et à la vraie base (ADR-0005), préparés à la main par
// `sh packaging/grype-dev.sh --db` (docs/10). Les CVE cherchées sont anciennes et closes : le résultat ne
// dépend pas de la base du jour, dont l'âge n'est donc pas limité ici.

const BINARY = join(REPO_ROOT, 'out/grype/bin/grype');
const DB_DIR = join(REPO_ROOT, 'out/grype/db');
const TEN_YEARS_MS = 10 * 365 * 24 * 3600 * 1000;
const FORMATS = ['deb', 'rpm', 'apk'] as const;

const root = mkdtempSync(join(tmpdir(), 'lockmaster-grype-e2e-'));
const workDir = join(root, 'tmp');

beforeAll(() => {
  const missing = [BINARY, join(DB_DIR, '6/vulnerability.db')].filter((path) => !existsSync(path));
  if (missing.length > 0) {
    throw new Error(`Grype non préparé (${missing.join(', ')}) : lancer « sh packaging/grype-dev.sh --db »`);
  }
});
afterEach(() => vi.unstubAllEnvs());
afterAll(() => rmSync(root, { recursive: true, force: true }));

function scanner(patch: Partial<GrypeOptions> = {}) {
  return createGrypeScanner({
    binary: BINARY,
    dbDir: DB_DIR,
    workDir,
    timeoutMs: 120_000,
    maxDbAgeMs: TEN_YEARS_MS,
    clock: { now: () => new Date() },
    random: new FakeRandom('grype-e2e'),
    ...patch,
  });
}

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? (error as Error).message;
  }
}

async function vulnIds(sbom: Parameters<ReturnType<typeof scanner>['scan']>[0]): Promise<string[]> {
  const { findings } = await scanner().scan(sbom);
  return findings.map(({ vulnId }) => vulnId);
}

describeVulnScannerContract('Grype réel', () => scanner());

describe('Grype réel : résultats', () => {
  it('est la version épinglée', async () => {
    const pins = readFileSync(join(REPO_ROOT, 'packaging/versions.env'), 'utf8');
    const pinned = /^GRYPE_VERSION=(.+)$/m.exec(pins)?.[1];
    expect((await scanner().scan(vulnerableSbom('deb'))).scannerVersion).toBe(pinned);
  });

  it.each(FORMATS)('ne rend plus la CVE d un paquet corrigé (%s)', async (format) => {
    expect(await vulnIds(fixedSbom(format))).not.toContain(VULN_SAMPLES[format].vulnId);
  });

  it.each(FORMATS)('ne trouve la CVE que par le paquet source nommé dans le SBOM (%s)', async (format) => {
    const { vulnerable, distro, vulnId } = VULN_SAMPLES[format];
    const withoutSource = { ...vulnerable, sourceName: vulnerable.name };
    expect(await vulnIds(buildSbom(withoutSource, distro))).not.toContain(vulnId);
  });

  it('tient compte de la distribution : la même version n a pas les mêmes correctifs', async () => {
    const { vulnerable, vulnId } = VULN_SAMPLES.deb;
    const fixVersions = async (distro: string) => {
      const { findings } = await scanner().scan(buildSbom(vulnerable, distro));
      return findings.find((finding) => finding.vulnId === vulnId)?.fixVersions;
    };
    expect(await fixVersions('debian-12')).not.toEqual(await fixVersions('debian-13'));
  });
});

describe('Grype réel : fin de vie', () => {
  it.each(['debian-9', 'alpine-3.20', 'amzn-2'])('signale %s, même sans correspondance', async (distro) => {
    const format = ({ 'debian-9': 'deb', 'alpine-3.20': 'apk', 'amzn-2': 'rpm' } as const)[distro] ?? 'deb';
    const report = await scanner().scan(buildSbom({ ...UNKNOWN_PACKAGE, format }, distro));
    expect(report).toMatchObject({ distroEndOfLife: true, findings: [] });
  });
});

describe('Grype réel : paquet noyau', () => {
  // Sans GRYPE_MATCH_UPSTREAM_KERNEL_HEADERS, Grype écarte toutes les CVE de ce paquet et rend une liste vide.
  // Sa sortie est parmi les plus grosses relevées : environ 63 Mo.
  it('rend les CVE du noyau pour un paquet d en-têtes, sans dépasser la limite de sortie', async () => {
    const version = '6.1.1-1';
    const headers = { name: 'linux-libc-dev', arch: 'amd64', sourceName: 'linux', sourceVersion: version };
    const { findings } = await scanner().scan(buildSbom({ format: 'deb', version, ...headers }, 'debian-12'));
    expect(findings.length).toBeGreaterThan(1000);
    expect(findings.find(({ vulnId }) => vulnId === 'CVE-2023-0179')).toMatchObject({ fixState: 'fixed' });
  });
});

describe('Grype réel : isolement (SEC-15)', () => {
  const { vulnId } = VULN_SAMPLES.deb;
  const rule = `ignore:\n  - vulnerability: ${vulnId}\n`;
  const trapDir = join(root, 'trap');

  /** Lance Grype sans le client, avec les variables données : montre que le piège fonctionne. */
  async function rawScan(cwd: string, env: Record<string, string>): Promise<string> {
    const sbomPath = join(root, 'raw-sbom.json');
    writeFileSync(sbomPath, JSON.stringify(vulnerableSbom('deb')));
    const args = [`sbom:${sbomPath}`, '-o', 'json', '--by-cve'];
    const base = { GRYPE_DB_CACHE_DIR: DB_DIR, GRYPE_DB_AUTO_UPDATE: 'false', GRYPE_DB_VALIDATE_AGE: 'false' };
    const options = { cwd, env: { ...base, ...env }, maxBuffer: 64 * 1024 * 1024 };
    const { stdout } = await promisify(execFile)(BINARY, args, options);
    const { matches } = JSON.parse(stdout) as { matches: { vulnerability: { id: string } }[] };
    return matches.some(({ vulnerability }) => vulnerability.id === vulnId) ? 'trouvée' : 'masquée';
  }

  beforeAll(() => {
    mkdirSync(join(trapDir, 'grype'), { recursive: true });
    mkdirSync(join(root, 'neutral'), { recursive: true });
    writeFileSync(join(trapDir, '.grype.yaml'), rule);
    writeFileSync(join(trapDir, 'grype/config.yaml'), rule);
  });

  it('une configuration du répertoire courant, de HOME ou de XDG masque bien la CVE sans le client', async () => {
    const neutral = join(root, 'neutral');
    const none = { HOME: neutral, XDG_CONFIG_HOME: neutral, XDG_CONFIG_DIRS: neutral };
    expect(await rawScan(neutral, none)).toBe('trouvée');
    expect(await rawScan(trapDir, none)).toBe('masquée');
    for (const name of Object.keys(none)) {
      expect(await rawScan(neutral, { ...none, [name]: trapDir }), name).toBe('masquée');
    }
  });

  it('le client ignore ces configurations et les variables GRYPE_* de l application', async () => {
    for (const name of ['HOME', 'XDG_CONFIG_HOME', 'XDG_CONFIG_DIRS']) vi.stubEnv(name, trapDir);
    vi.stubEnv('GRYPE_ONLY_NOTFIXED', 'true');
    mkdirSync(workDir, { recursive: true });
    writeFileSync(join(workDir, '.grype.yaml'), rule);
    expect(await vulnIds(vulnerableSbom('deb'))).toContain(vulnId);
    expect(readdirSync(workDir)).toEqual(['.grype.yaml']);
  });
});

describe('Grype réel : base inutilisable (fail closed)', () => {
  async function bothCodes(client: ReturnType<typeof scanner>): Promise<string[]> {
    return [await codeOf(() => client.scan(vulnerableSbom('deb'))), await codeOf(() => client.dbStatus())];
  }

  it('échoue sans base (GRYPE_DB_MISSING), sans la télécharger', async () => {
    const dbDir = join(root, 'no-db');
    mkdirSync(dbDir);
    expect(await bothCodes(scanner({ dbDir }))).toEqual(['GRYPE_DB_MISSING', 'GRYPE_DB_MISSING']);
    expect(readdirSync(dbDir)).toEqual([]);
  });

  it('refuse une base plus vieille que max_db_age (GRYPE_DB_STALE)', async () => {
    const { builtAt } = await scanner().dbStatus();
    // Horloge du client à la date de la base : le refus vient de Grype, par GRYPE_DB_MAX_ALLOWED_BUILT_AGE.
    const strict = scanner({ maxDbAgeMs: 1000, clock: new FakeClock(builtAt) });
    expect(await bothCodes(strict)).toEqual(['GRYPE_DB_STALE', 'GRYPE_DB_STALE']);
  });

  it('refuse un fichier de base illisible', async () => {
    const dbDir = join(root, 'bad-db');
    mkdirSync(join(dbDir, '6'), { recursive: true });
    writeFileSync(join(dbDir, '6/vulnerability.db'), 'pas une base SQLite');
    const [scanCode, statusCode] = await bothCodes(scanner({ dbDir }));
    expect(scanCode).toBe('GRYPE_DB_INVALID');
    expect(statusCode).toMatch(/^GRYPE_/);
  });
});
