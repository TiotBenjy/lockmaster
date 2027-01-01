import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createClamdScanner } from '#scan/clamd.js';
import { probeClamdLimits } from '#scan/clamd-probe.js';
import { startClamd } from '../support/clamd-server.js';
import type { ClamdLimits, ClamdServer } from '../support/clamd-server.types.js';

/** Limites de la configuration livrée (deploy/clamav/clamd.conf), lues dans le fichier. */
function deployedLimits(): ClamdLimits {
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

// Sonde des limites (docs/04 §2.3) face au clamd de l'image épinglée : un clamd qui signale le dépassement
// est déclaré sûr, celui qui répond « OK » au-delà d'une de ses limites (taille, récursion, nombre de
// fichiers) est refusé. MaxRecursion 1000 sans alerte reste refusé : clamd y ouvre moins de niveaux que la
// profondeur de la sonde (PROBE_DEPTH).

const MIB = 1024 * 1024;

const PROBE_FILES = 20_000;
// MaxScanSize compte les octets de chaque niveau d'archive ouvert : la sonde de taille (un tar dans un tar)
// en fait lire trois fois sa taille (flux, tar interne, remplissage).
const SCAN_SIZE = '256M';

function describeClamd(
  title: string,
  limits: ClamdLimits,
  expected: { status: 'verified' | 'unsafe'; probe?: 'size' | 'depth' | 'files' },
): void {
  describe(title, () => {
    let clamd: ClamdServer;
    beforeAll(async () => {
      clamd = await startClamd(limits);
    }, 180_000);
    afterAll(async () => {
      await clamd?.stop();
    });

    it(`rend « ${expected.status} » pour des sondes de 32 Mio et ${PROBE_FILES} fichiers`, async () => {
      const scanner = createClamdScanner({ address: clamd.unixAddress, timeoutMs: 60_000, maxStreamBytes: 32 * MIB });
      const result = await probeClamdLimits(scanner, { maxStreamBytes: 32 * MIB, maxFiles: PROBE_FILES });
      expect(result, await clamd.logs()).toMatchObject(expected);
    }, 180_000);
  });
}

describeClamd(
  'clamd aux limites par défaut (récursion 17, 10 000 fichiers) avec AlertExceedsMax',
  { streamMaxLength: '64M', maxScanSize: '1M', maxFileSize: '1M', alertExceedsMax: true },
  { status: 'verified' },
);

describeClamd(
  'clamd aux limites de taille basses sans AlertExceedsMax',
  { streamMaxLength: '64M', maxScanSize: '1M', maxFileSize: '1M', alertExceedsMax: false },
  { status: 'unsafe', probe: 'size' },
);

describeClamd(
  'clamd aux tailles suffisantes mais à la récursion par défaut, sans alerte',
  { streamMaxLength: '64M', maxScanSize: SCAN_SIZE, maxFileSize: '64M', alertExceedsMax: false },
  { status: 'unsafe', probe: 'depth' },
);

describeClamd(
  'clamd à la récursion la plus haute demandée (1000), sans alerte',
  {
    streamMaxLength: '64M',
    maxScanSize: SCAN_SIZE,
    maxFileSize: '64M',
    alertExceedsMax: false,
    maxRecursion: 1000,
    maxFiles: 100_000,
  },
  { status: 'unsafe', probe: 'depth' },
);

describeClamd(
  'clamd à moins de fichiers qu un paquet admis, avec alerte sur la taille seulement',
  { streamMaxLength: '64M', maxScanSize: '64M', maxFileSize: '64M', alertExceedsMax: true, maxFiles: 5_000 },
  { status: 'verified' },
);

describeClamd('clamd configuré comme deploy/clamav/clamd.conf', deployedLimits(), { status: 'verified' });
