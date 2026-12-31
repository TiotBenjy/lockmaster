import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readlinkSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createGrypeScanner } from '#scan/grype.js';
import { createGrypeDatabaseUpdater, currentDatabaseDir } from '#scan/grype-database.js';
import type { GrypeDatabaseOptions } from '#scan/grype-database.types.js';
import { describeVulnDatabaseUpdaterContract } from '#test/contracts/vuln-database-updater.contract.js';
import { FakeClock } from '#test/fakes/clock.js';
import { FakeRandom } from '#test/fakes/random.js';
import { testDeps } from '#test/helpers/deps.js';
import { grypeOutput, installFakeGrype } from '#test/helpers/fake-grype.js';
import type { FakeGrypeScenario } from '#test/helpers/fake-grype.types.js';
import { vulnerableSbom } from '#test/helpers/vuln-samples.js';

// Mise à jour de la base Grype (docs/04 §6, SEC-15) face à un faux binaire : `grype db update` télécharge dans
// une génération neuve, `grype db status` la vérifie hors réseau, puis le lien `current` bascule d'un coup.
// Tout échec laisse la base en place et supprime la génération neuve.

const DAY = 24 * 3600 * 1000;
const NOW = new Date('2026-12-31T00:00:00Z');
const PINNED_URL = 'https://grype.anchore.io/databases';
const DEAD_PROXY = 'http://127.0.0.1:9';
const GENERATION = /^gen-[0-9a-f]{32}$/;
const root = mkdtempSync(join(tmpdir(), 'lockmaster-grype-db-'));
const workDir = join(root, 'tmp');
let dbDir: string;
let testIndex = 0;

beforeEach(() => {
  testIndex++;
  dbDir = join(root, `vulndb-${testIndex}`);
  mkdirSync(workDir, { recursive: true });
});
afterEach(() => vi.unstubAllEnvs());
afterAll(() => rmSync(root, { recursive: true, force: true }));

function dbStatus(built: string, valid = true): string {
  return JSON.stringify({ schemaVersion: 'v6.1.11', from: 'test', built, path: '/db/6/vulnerability.db', valid });
}

const FRESH = dbStatus('2026-12-30T06:20:26Z');
const FRESHER = dbStatus('2026-12-30T18:00:00Z');
const INSTALLS_FRESH: FakeGrypeScenario = { update: { installs: FRESH } };

function setup(scenario: FakeGrypeScenario, patch: Partial<GrypeDatabaseOptions> = {}) {
  const fake = installFakeGrype(root, scenario);
  const { logger, logs } = testDeps();
  const updater = createGrypeDatabaseUpdater({
    binary: fake.binary,
    rootDir: dbDir,
    workDir,
    timeoutMs: 20_000,
    maxDbAgeMs: 5 * DAY,
    dbUpdateUrl: PINNED_URL,
    clock: new FakeClock(NOW),
    random: new FakeRandom(`grype-db-${testIndex}-${fake.binary}`),
    logger,
    ...patch,
  });
  return { updater, calls: fake.calls, logs };
}

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? (error as Error).message;
  }
}

function installedGeneration(): string {
  return readlinkSync(currentDatabaseDir(dbDir));
}

function generations(): string[] {
  return readdirSync(dbDir).filter((name) => GENERATION.test(name));
}

describeVulnDatabaseUpdaterContract('base Grype, faux binaire', (outcome) => {
  dbDir = join(root, `vulndb-contract-${++testIndex}`);
  if (outcome === 'fails') return setup({ update: { exitCode: 1, stderr: 'unable to download db\n' } }).updater;
  return setup(INSTALLS_FRESH).updater;
});

describe('mise à jour de la base Grype : bascule', () => {
  it('installe la base dans une génération neuve et y fait pointer current', async () => {
    const { updater, calls } = setup(INSTALLS_FRESH);
    await updater.update();
    const installed = installedGeneration();
    expect(installed).toMatch(GENERATION);
    expect(lstatSync(currentDatabaseDir(dbDir)).isSymbolicLink()).toBe(true);
    expect(existsSync(join(dbDir, installed, 'status.json'))).toBe(true);
    const [update, status] = calls();
    expect(update?.args).toEqual(['db', 'update']);
    expect(update?.env).toMatchObject({ GRYPE_DB_CACHE_DIR: join(dbDir, installed) });
    expect(status?.args).toEqual(['db', 'status', '-o', 'json']);
    expect(status?.env).toMatchObject({ GRYPE_DB_CACHE_DIR: join(dbDir, installed) });
  });

  it('remplace la génération précédente puis la supprime', async () => {
    await setup(INSTALLS_FRESH).updater.update();
    const first = installedGeneration();
    await setup({ update: { installs: FRESHER } }).updater.update();
    const second = installedGeneration();
    expect(second).not.toBe(first);
    expect(generations()).toEqual([second]);
  });

  it('journalise la base installée', async () => {
    const { updater, logs } = setup(INSTALLS_FRESH);
    await updater.update();
    expect(logs.lines).toContainEqual(
      expect.objectContaining({ event: 'grype.db_updated', builtAt: '2026-12-30T06:20:26.000Z' }),
    );
  });

  it('l analyse lit la base installée par le lien current', async () => {
    await setup(INSTALLS_FRESH).updater.update();
    const fake = installFakeGrype(root, { scan: { stdout: grypeOutput('deb') } });
    const scanner = createGrypeScanner({
      binary: fake.binary,
      dbDir: currentDatabaseDir(dbDir),
      workDir,
      timeoutMs: 20_000,
      maxDbAgeMs: 5 * DAY,
      clock: new FakeClock(NOW),
      random: new FakeRandom('grype-db-scan'),
    });
    await scanner.scan(vulnerableSbom('deb'));
    expect(fake.calls()[0]?.env).toMatchObject({ GRYPE_DB_CACHE_DIR: join(dbDir, 'current') });
  });
});

describe('mise à jour de la base Grype : échecs (base en place gardée)', () => {
  it.each([
    ['téléchargement en échec', { update: { exitCode: 1, stderr: 'unable to download db\n' } }, 'GRYPE_FAILED'],
    ['base installée invalide', { update: { installs: dbStatus('2026-12-30T18:00:00Z', false) } }, 'GRYPE_BAD_OUTPUT'],
    ['base installée trop vieille', { update: { installs: dbStatus('2026-12-20T00:00:00Z') } }, 'GRYPE_DB_STALE'],
    [
      'base plus ancienne que celle en place',
      { update: { installs: dbStatus('2026-12-29T00:00:00Z') } },
      'GRYPE_DB_ROLLBACK',
    ],
    ['aucune base installée malgré la sortie à 0', { update: {} }, 'GRYPE_BAD_OUTPUT'],
  ] as const)('%s -> %s', async (_case, scenario, expected) => {
    await setup(INSTALLS_FRESH).updater.update();
    const before = installedGeneration();
    expect(await codeOf(() => setup(scenario).updater.update())).toBe(expected);
    expect(installedGeneration()).toBe(before);
    expect(generations()).toEqual([before]);
  });

  it('délai dépassé -> GRYPE_TIMEOUT, base en place gardée', async () => {
    await setup(INSTALLS_FRESH).updater.update();
    const before = installedGeneration();
    const { updater } = setup({ update: { hang: true } }, { timeoutMs: 1000 });
    expect(await codeOf(() => updater.update())).toBe('GRYPE_TIMEOUT');
    expect(generations()).toEqual([before]);
  });

  it('première installation en échec : ni lien current ni génération', async () => {
    const { updater } = setup({ update: { exitCode: 1 } });
    expect(await codeOf(() => updater.update())).toBe('GRYPE_FAILED');
    expect(existsSync(currentDatabaseDir(dbDir))).toBe(false);
    expect(generations()).toEqual([]);
  });
});

describe('mise à jour de la base Grype : dossier de la base', () => {
  it('supprime les restes d une mise à jour interrompue, sans toucher aux fichiers inconnus', async () => {
    mkdirSync(join(dbDir, `gen-${'a'.repeat(32)}`), { recursive: true });
    symlinkSync(`gen-${'a'.repeat(32)}`, join(dbDir, `current.next-${'b'.repeat(32)}`));
    writeFileSync(join(dbDir, 'notes.txt'), 'opérateur');
    await setup(INSTALLS_FRESH).updater.update();
    expect(readdirSync(dbDir).sort()).toEqual(['current', installedGeneration(), 'notes.txt'].sort());
  });

  it.each([
    ['current est un dossier', () => mkdirSync(join(dbDir, 'current'), { recursive: true })],
    [
      'current désigne un chemin hors des générations',
      () => {
        mkdirSync(dbDir, { recursive: true });
        symlinkSync('/etc', join(dbDir, 'current'));
      },
    ],
  ])('%s -> GRYPE_DB_LAYOUT_INVALID, rien n est supprimé', async (_case, prepare) => {
    prepare();
    const before = readdirSync(dbDir).sort();
    const { updater, calls } = setup(INSTALLS_FRESH);
    expect(await codeOf(() => updater.update())).toBe('GRYPE_DB_LAYOUT_INVALID');
    expect(readdirSync(dbDir).sort()).toEqual(before);
    expect(calls()).toEqual([]);
  });
});

describe('mise à jour de la base Grype : isolement (SEC-15)', () => {
  it('db update : URL épinglée, réseau direct sans proxy hérité, rien d hérité de l application', async () => {
    vi.stubEnv('HTTPS_PROXY', 'http://proxy.example:3128');
    vi.stubEnv('LOCKMASTER_SECRET_TEST', 'secret');
    vi.stubEnv('GRYPE_DB_UPDATE_URL', 'https://evil.example/databases');
    const { updater, calls } = setup(INSTALLS_FRESH, { dbUpdateUrl: 'https://mirror.example/databases' });
    await updater.update();
    const [update] = calls();
    expect(update?.env).toMatchObject({
      GRYPE_DB_UPDATE_URL: 'https://mirror.example/databases',
      GRYPE_CHECK_FOR_APP_UPDATE: 'false',
      GRYPE_DB_VALIDATE_AGE: 'true',
    });
    for (const name of ['HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY', 'LOCKMASTER_SECRET_TEST']) {
      expect(update?.env, name).not.toHaveProperty(name);
    }
    for (const name of ['HOME', 'XDG_CONFIG_HOME', 'XDG_CONFIG_DIRS']) {
      expect(update?.env[name], name).toBe(update?.cwd);
    }
    expect(update?.cwdEntries).toEqual([]);
  });

  it('la vérification de la génération neuve se fait sans réseau', async () => {
    const { updater, calls } = setup(INSTALLS_FRESH);
    await updater.update();
    const [, status] = calls();
    expect(status?.env).toMatchObject({ GRYPE_DB_AUTO_UPDATE: 'false', HTTPS_PROXY: DEAD_PROXY });
  });

  it('refuse une URL de mise à jour autre que https', () => {
    expect(() => setup(INSTALLS_FRESH, { dbUpdateUrl: 'http://grype.example/databases' })).toThrow(
      expect.objectContaining({ code: 'GRYPE_CONFIG_INVALID' }),
    );
  });
});
