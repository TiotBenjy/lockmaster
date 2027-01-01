import { randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createClamdScanner } from '#scan/clamd.js';
import { clamavTestDatabase } from '#test/helpers/malware-samples.js';
import type { ClamdLimits, ClamdServer } from './clamd-server.types.js';
import { engineRun, pinnedImage } from './containers.js';

// Vrai clamd (image épinglée CLAMAV de packaging/versions.env) chargé de la seule base de test
// (malware-samples.ts) : démarrage en quelques secondes, sans téléchargement des bases officielles.
// Limites réduites pour éprouver le fail closed : StreamMaxLength 4 Mio, MaxScanSize et MaxFileSize
// 1 Mio, AlertExceedsMax activé (docs/04 §2.3).

const MOUNT = '/lockmaster-test';
const TCP_PORT = 3310;
const READY_TIMEOUT_MS = 120_000;

/** Limites de clamd : par défaut celles du fail closed décrites plus haut. */
const DEFAULT_CLAMD_LIMITS: ClamdLimits = {
  streamMaxLength: '4M',
  maxScanSize: '1M',
  maxFileSize: '1M',
  alertExceedsMax: true,
};

function clamdConf(limits: ClamdLimits): string {
  return `Foreground yes
DatabaseDirectory ${MOUNT}/db
LocalSocket ${MOUNT}/run/clamd.sock
LocalSocketMode 666
TCPSocket ${TCP_PORT}
TCPAddr 0.0.0.0
StreamMaxLength ${limits.streamMaxLength}
MaxScanSize ${limits.maxScanSize}
MaxFileSize ${limits.maxFileSize}
AlertExceedsMax ${limits.alertExceedsMax ? 'yes' : 'no'}
${optionalLimits(limits)}`;
}

function optionalLimits(limits: ClamdLimits): string {
  const lines: string[] = [];
  if (limits.maxRecursion !== undefined) lines.push(`MaxRecursion ${limits.maxRecursion}`);
  if (limits.maxFiles !== undefined) lines.push(`MaxFiles ${limits.maxFiles}`);
  return lines.map((line) => `${line}\n`).join('');
}

/** Limites de la configuration livrée (deploy/clamav/clamd.conf), lues dans le fichier. */
export function deployedClamdLimits(): ClamdLimits {
  const conf = readFileSync(join(import.meta.dirname, '../../../deploy/clamav/clamd.conf'), 'utf8');
  const value = (name: string) => new RegExp(`^${name} (\\S+)$`, 'm').exec(conf)?.[1] ?? '';
  return {
    streamMaxLength: value('StreamMaxLength'),
    maxScanSize: value('MaxScanSize'),
    maxFileSize: value('MaxFileSize'),
    alertExceedsMax: value('AlertExceedsMax') === 'yes',
    maxRecursion: Number(value('MaxRecursion')),
    maxFiles: Number(value('MaxFiles')),
  };
}

async function publishedPort(container: string): Promise<number> {
  const output = await engineRun(['port', container, `${TCP_PORT}/tcp`]);
  const match = /:(\d+)$/.exec((output.split('\n')[0] ?? '').trim());
  if (match?.[1] === undefined) throw new Error(`port clamd non publié : ${output.slice(0, 200)}`);
  return Number(match[1]);
}

async function waitUntilReady(address: string, readLogs: () => Promise<string>): Promise<void> {
  const probe = createClamdScanner({ address, timeoutMs: 2000, maxStreamBytes: 1024 });
  const deadline = Date.now() + READY_TIMEOUT_MS;
  for (;;) {
    try {
      await probe.health();
      return;
    } catch {
      if (Date.now() > deadline) throw new Error(`clamd ne démarre pas :\n${await readLogs()}`);
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
  }
}

export async function startClamd(limits: ClamdLimits = DEFAULT_CLAMD_LIMITS): Promise<ClamdServer> {
  const name = `lockmaster-e2e-clamd-${randomBytes(4).toString('hex')}`;
  const work = mkdtempSync(join(tmpdir(), 'lockmaster-clamd-e2e-'));
  const database = clamavTestDatabase();
  mkdirSync(join(work, 'db'));
  mkdirSync(join(work, 'run'));
  // Le conteneur crée son socket dans run/ ; sous Docker son compte n'est pas celui de l'hôte.
  chmodSync(join(work, 'run'), 0o777);
  writeFileSync(join(work, 'db/lockmaster-test.hdb'), database.hdb, { mode: 0o644 });
  writeFileSync(join(work, 'db/lockmaster-test.ndb'), database.ndb, { mode: 0o644 });
  writeFileSync(join(work, 'clamd.conf'), clamdConf(limits), { mode: 0o644 });
  const readLogs = async () => {
    try {
      return await engineRun(['logs', name]);
    } catch {
      return '(journal indisponible)';
    }
  };
  let started = false;
  const stop = async () => {
    if (started) await engineRun(['rm', '-f', '-t', '0', name]);
    started = false;
    rmSync(work, { recursive: true, force: true });
  };
  try {
    await engineRun([
      'run',
      '-d',
      '--rm',
      '--name',
      name,
      '-p',
      `127.0.0.1::${TCP_PORT}`,
      '-v',
      `${work}:${MOUNT}:z`,
      '--entrypoint',
      '/usr/sbin/clamd',
      pinnedImage('CLAMAV'),
      `--config-file=${MOUNT}/clamd.conf`,
    ]);
    started = true;
    const tcpAddress = `tcp://127.0.0.1:${await publishedPort(name)}`;
    await waitUntilReady(tcpAddress, readLogs);
    const unixAddress = `unix://${join(work, 'run/clamd.sock')}`;
    await waitUntilReady(unixAddress, readLogs);
    return { unixAddress, tcpAddress, logs: readLogs, stop };
  } catch (error) {
    await stop().catch(() => undefined);
    throw error;
  }
}
