import { chmodSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createGrypeScanner } from '#scan/grype.js';
import { DEFAULT_MAX_OUTPUT_BYTES } from '#scan/grype-process.js';
import { buildSbom, sbomDistro } from '#scan/sbom.js';
import type { CycloneDxBom } from '#scan/sbom.types.js';
import type { GrypeOptions } from '#scan/types.js';
import { describeVulnScannerContract } from '#test/contracts/vuln-scanner.contract.js';
import { FakeClock } from '#test/fakes/clock.js';
import { FakeRandom } from '#test/fakes/random.js';
import { grypeOutput, installFakeGrype } from '#test/helpers/fake-grype.js';
import type { FakeGrypeScenario } from '#test/helpers/fake-grype.types.js';
import { UNCOVERED_DISTRO, UNKNOWN_PACKAGE, vulnerableSbom } from '#test/helpers/vuln-samples.js';

// Client Grype face à un faux binaire scripté : isolement (SEC-15), arguments sans donnée de paquet (A14),
// et fail closed pour chaque issue anormale. Les sorties et messages d'erreur joués sont ceux du vrai
// Grype 0.120.1 (test/fixtures/scan/README.md) ; le vrai binaire est éprouvé en e2e.

const DAY = 24 * 3600 * 1000;
const NOW = new Date('2026-12-31T00:00:00Z');
const root = mkdtempSync(join(tmpdir(), 'lockmaster-grype-'));
const workDir = join(root, 'tmp');
const dbDir = join(root, 'vulndb');
beforeEach(() => mkdirSync(workDir, { recursive: true }));
afterEach(() => vi.unstubAllEnvs());
afterAll(() => rmSync(root, { recursive: true, force: true }));

const STDERR = {
  missing: '[0000] ERROR failed to load vulnerability db: database does not exist\n',
  stale:
    '[0001] ERROR failed to load vulnerability db: the vulnerability database was built 16 hours ago ' +
    '(max allowed age is 1 hour)\n',
  checksum: '[0001] ERROR failed to load vulnerability db: bad db checksum (/db): "a" vs "b"\n',
  uncovered: '[0001] ERROR unable to get affected packages for any: OS not present\n',
};
const EMPTY_SCAN = { scan: { stdout: grypeOutput('empty') } };
const COVERED = { search: { stdout: '[]\n' } };

function setup(scenario: FakeGrypeScenario, patch: Partial<GrypeOptions> = {}) {
  const fake = installFakeGrype(root, scenario);
  const scanner = createGrypeScanner({
    binary: fake.binary,
    dbDir,
    workDir,
    timeoutMs: 20_000,
    maxDbAgeMs: 5 * DAY,
    clock: new FakeClock(NOW),
    random: new FakeRandom('grype'),
    ...patch,
  });
  return { scanner, calls: fake.calls };
}

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? (error as Error).message;
  }
}

/** Réponse du vrai Grype pour les SBOM de la suite de conformité. */
function scenarioFor(sbom: CycloneDxBom): FakeGrypeScenario {
  const status = { stdout: grypeOutput('db-status') };
  const distro = sbomDistro(sbom).id;
  if (distro === UNCOVERED_DISTRO) {
    const stdout = grypeOutput('empty').replace('"version": "12"', '"version": "99"');
    return { status, scan: { stdout }, search: { exitCode: 1, stderr: STDERR.uncovered } };
  }
  if (sbom.components[0].name === UNKNOWN_PACKAGE.name) return { status, ...EMPTY_SCAN, ...COVERED };
  const format = ({ 'debian-12': 'deb', 'rocky-9': 'rpm', 'alpine-3.20': 'apk' } as const)[distro];
  return { status, scan: { stdout: grypeOutput(format ?? 'empty') } };
}

describeVulnScannerContract('Grype, faux binaire', (sbom) => setup(scenarioFor(sbom)).scanner);

describe('client Grype : isolement (SEC-15)', () => {
  it('ne transmet que l environnement reconstruit, jamais celui de l application', async () => {
    vi.stubEnv('GRYPE_ONLY_FIXED', 'true');
    vi.stubEnv('LOCKMASTER_SECRET_TEST', 'secret');
    const { scanner, calls } = setup({ scan: { stdout: grypeOutput('deb') } });
    await scanner.scan(vulnerableSbom('deb'));
    const [call] = calls();
    const env = { ...call?.env };
    // Posées par le shell du lanceur de test, pas par le client.
    for (const name of ['PWD', 'SHLVL', '_', 'OLDPWD']) delete env[name];
    const isolated = call?.cwd;
    expect(env).toEqual({
      HOME: isolated,
      XDG_CONFIG_HOME: isolated,
      XDG_CONFIG_DIRS: isolated,
      XDG_CACHE_HOME: isolated,
      XDG_DATA_HOME: isolated,
      TMPDIR: expect.stringContaining(workDir),
      GRYPE_CHECK_FOR_APP_UPDATE: 'false',
      GRYPE_MATCH_UPSTREAM_KERNEL_HEADERS: 'true',
      GRYPE_DB_CACHE_DIR: dbDir,
      GRYPE_DB_AUTO_UPDATE: 'false',
      GRYPE_DB_UPDATE_URL: 'https://grype.anchore.io/databases',
      GRYPE_DB_VALIDATE_AGE: 'true',
      GRYPE_DB_VALIDATE_BY_HASH_ON_START: 'true',
      GRYPE_DB_MAX_ALLOWED_BUILT_AGE: '432000s',
      HTTP_PROXY: 'http://127.0.0.1:9',
      HTTPS_PROXY: 'http://127.0.0.1:9',
      ALL_PROXY: 'http://127.0.0.1:9',
      NO_PROXY: '',
    });
  });

  it('lance Grype dans un dossier vide du dossier de travail, supprimé ensuite', async () => {
    const { scanner, calls } = setup({ scan: { stdout: grypeOutput('deb') } });
    await scanner.scan(vulnerableSbom('deb'));
    expect(calls()[0]?.cwd.startsWith(`${workDir}/`)).toBe(true);
    expect(calls()[0]?.cwdEntries).toEqual([]);
    expect(readdirSync(workDir)).toEqual([]);
  });

  it('supprime ses fichiers après un échec aussi', async () => {
    const { scanner } = setup({ scan: { exitCode: 1 } });
    expect(await codeOf(() => scanner.scan(vulnerableSbom('deb')))).toBe('GRYPE_FAILED');
    expect(readdirSync(workDir)).toEqual([]);
  });
});

describe('client Grype : arguments (A14)', () => {
  it('donne le SBOM par un fichier 0600 et aucun champ de paquet en argument', async () => {
    const sbom = vulnerableSbom('deb');
    const { scanner, calls } = setup({ scan: { stdout: grypeOutput('deb') } });
    await scanner.scan(sbom);
    const [call] = calls();
    expect(call?.args).toEqual([
      expect.stringMatching(/^sbom:\/.*\/[0-9a-f]{32}\/sbom\.json$/),
      '-o',
      'json',
      '--by-cve',
    ]);
    expect(call?.args.join(' ')).not.toMatch(/libssl3|openssl|3\.0\.9/);
    expect(call?.sbom).toEqual(sbom);
    expect(call?.sbomMode).toBe(0o600);
  });
});

describe('client Grype : couverture de la distribution', () => {
  it('la vérifie une seule fois par distribution et par base, seulement sans résultat', async () => {
    const { scanner, calls } = setup({ ...EMPTY_SCAN, ...COVERED });
    const sbom = buildSbom(UNKNOWN_PACKAGE, 'debian-12');
    await scanner.scan(sbom);
    await scanner.scan(sbom);
    const searches = calls().filter(({ args }) => args[0] === 'db');
    expect(searches.map(({ args }) => args)).toEqual([
      ['db', 'search', '--distro', 'debian-12', '--pkg', 'lockmaster-coverage-probe', '-o', 'json'],
    ]);
  });

  it('refuse un SBOM que Grype n a pas rattaché à sa distribution (GRYPE_DISTRO_MISMATCH)', async () => {
    const { scanner } = setup({ scan: { stdout: grypeOutput('no-distro') }, ...COVERED });
    expect(await codeOf(() => scanner.scan(vulnerableSbom('deb')))).toBe('GRYPE_DISTRO_MISMATCH');
  });
});

describe('client Grype : fail closed', () => {
  it('refuse une analyse dont des correspondances ont été écartées (GRYPE_MATCHES_IGNORED)', async () => {
    const { scanner } = setup({ scan: { stdout: grypeOutput('ignored') }, ...COVERED });
    expect(await codeOf(() => scanner.scan(vulnerableSbom('deb')))).toBe('GRYPE_MATCHES_IGNORED');
  });

  it.each([
    ['base absente', { exitCode: 1, stderr: STDERR.missing }, 'GRYPE_DB_MISSING'],
    ['base trop vieille', { exitCode: 1, stderr: STDERR.stale }, 'GRYPE_DB_STALE'],
    ['base altérée', { exitCode: 1, stderr: STDERR.checksum }, 'GRYPE_DB_INVALID'],
    ['autre échec', { exitCode: 1, stderr: 'panic\n' }, 'GRYPE_FAILED'],
    ['échec avec une sortie valide', { exitCode: 2, stdout: grypeOutput('empty') }, 'GRYPE_FAILED'],
    ['sortie vide', {}, 'GRYPE_BAD_OUTPUT'],
    ['sortie illisible', { stdout: '{"matches":[' }, 'GRYPE_BAD_OUTPUT'],
  ])('%s : %o -> %s', async (_label, reply, code) => {
    const { scanner } = setup({ scan: reply, status: reply });
    expect(await codeOf(() => scanner.scan(vulnerableSbom('deb')))).toBe(code);
    expect(await codeOf(() => scanner.dbStatus())).toBe(
      code === 'GRYPE_FAILED' || code.startsWith('GRYPE_DB') ? code : 'GRYPE_BAD_OUTPUT',
    );
  });

  it('refuse lui-même une base trop vieille ou datée du futur, même si Grype l accepte', async () => {
    const scenario = { scan: { stdout: grypeOutput('deb') }, status: { stdout: grypeOutput('db-status') } };
    const late = setup(scenario, { clock: new FakeClock(new Date('2027-01-04T06:20:27Z')) }).scanner;
    expect(await codeOf(() => late.scan(vulnerableSbom('deb')))).toBe('GRYPE_DB_STALE');
    expect(await codeOf(() => late.dbStatus())).toBe('GRYPE_DB_STALE');
    const early = setup(scenario, { clock: new FakeClock(new Date('2026-12-28T00:00:00Z')) }).scanner;
    expect(await codeOf(() => early.scan(vulnerableSbom('deb')))).toBe('GRYPE_DB_INVALID');
  });

  it('échoue si le binaire est absent ou non exécutable (GRYPE_UNAVAILABLE)', async () => {
    const absent = setup({}, { binary: join(root, 'absent') }).scanner;
    expect(await codeOf(() => absent.scan(vulnerableSbom('deb')))).toBe('GRYPE_UNAVAILABLE');
    const plain = join(root, 'plain');
    writeFileSync(plain, 'x');
    chmodSync(plain, 0o644);
    expect(await codeOf(() => setup({}, { binary: plain }).scanner.dbStatus())).toBe('GRYPE_UNAVAILABLE');
  });

  it('tue Grype à l échéance, même s il ignore SIGTERM (GRYPE_TIMEOUT)', async () => {
    const { scanner } = setup({ scan: { hang: true } }, { timeoutMs: 700 });
    const started = Date.now();
    expect(await codeOf(() => scanner.scan(vulnerableSbom('deb')))).toBe('GRYPE_TIMEOUT');
    expect(Date.now() - started).toBeLessThan(5000);
    expect(readdirSync(workDir)).toEqual([]);
  });

  it('tue Grype à l annulation en cours d analyse (GRYPE_ABORTED)', async () => {
    const { scanner, calls } = setup({ scan: { hang: true } });
    const controller = new AbortController();
    const code = codeOf(() => scanner.scan(vulnerableSbom('deb'), controller.signal));
    await vi.waitFor(() => expect(calls()).toHaveLength(1), { timeout: 10_000 });
    controller.abort();
    expect(await code).toBe('GRYPE_ABORTED');
    expect(readdirSync(workDir)).toEqual([]);
  });

  it('ne lance rien si l analyse est déjà annulée', async () => {
    const { scanner, calls } = setup({});
    expect(await codeOf(() => scanner.dbStatus(AbortSignal.abort()))).toBe('GRYPE_ABORTED');
    expect(calls()).toEqual([]);
  });

  it('borne la sortie standard et la sortie d erreur (GRYPE_OUTPUT_TOO_LARGE)', async () => {
    const flooded = setup({ scan: { floodBytes: 200_000 } }, { maxOutputBytes: 100_000 }).scanner;
    expect(await codeOf(() => flooded.scan(vulnerableSbom('deb')))).toBe('GRYPE_OUTPUT_TOO_LARGE');
    const noisy = setup({ scan: { stderr: 'e'.repeat(200_000) } }, { maxOutputBytes: 100_000 }).scanner;
    expect(await codeOf(() => noisy.scan(vulnerableSbom('deb')))).toBe('GRYPE_OUTPUT_TOO_LARGE');
  });

  it('accepte par défaut une sortie juste sous 128 Mio et refuse celle juste au-dessus', async () => {
    expect(DEFAULT_MAX_OUTPUT_BYTES).toBe(128 * 1024 * 1024);
    const padToBytes = DEFAULT_MAX_OUTPUT_BYTES - 1024;
    const large = setup({ scan: { stdout: grypeOutput('deb'), padToBytes } }).scanner;
    expect((await large.scan(vulnerableSbom('deb'))).findings.length).toBeGreaterThan(0);
    const over = setup({ scan: { floodBytes: DEFAULT_MAX_OUTPUT_BYTES + 1 } }).scanner;
    expect(await codeOf(() => over.scan(vulnerableSbom('deb')))).toBe('GRYPE_OUTPUT_TOO_LARGE');
  }, 60_000);

  it('ne met jamais la sortie d erreur dans le message, seulement un extrait borné et nettoyé en cause', async () => {
    const stderr = `libssl3\u001b[31m\n${'e'.repeat(10_000)}`;
    const { scanner } = setup({ scan: { exitCode: 1, stderr } });
    const error = await scanner.scan(vulnerableSbom('deb')).catch((reason: unknown) => reason as Error);
    expect(error).toMatchObject({ code: 'GRYPE_FAILED' });
    expect((error as Error).message).not.toContain('libssl3');
    const cause = ((error as Error).cause as Error).message;
    expect(cause.length).toBeLessThanOrEqual(2048);
    expect(cause).not.toContain('\u001b');
  });

  it.each([
    ['binaire', { binary: 'grype' }],
    ['binaire vide', { binary: '' }],
    ['base', { dbDir: 'vulndb' }],
    ['dossier de travail', { workDir: 'tmp' }],
  ])('refuse un chemin non absolu : %s (GRYPE_CONFIG_INVALID)', async (_label, patch) => {
    expect(await codeOf(async () => setup({}, patch))).toBe('GRYPE_CONFIG_INVALID');
  });
});
