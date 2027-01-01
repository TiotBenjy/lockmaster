import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { configSchema } from '#config/schema.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';

// docs/04 §2.3 : au-delà de ses limites, clamd répond « OK » sans tout analyser, sauf avec AlertExceedsMax.
// La configuration livrée garde des limites au moins égales à scanners.clamav.max_stream_bytes par défaut,
// et l'alerte au-delà ; compose et quadlet la montent à la place de celle de l'image.

const ROOT = join(import.meta.dirname, '../..');
const read = (path: string) => readFileSync(join(ROOT, path), 'utf8');

/** Valeur d'une directive de clamd.conf (première occurrence non commentée). */
function directive(conf: string, name: string): string | undefined {
  const line = conf.split('\n').find((entry) => entry.startsWith(`${name} `));
  return line?.slice(name.length + 1).trim();
}

/** Taille de clamd.conf en octets : nombre suivi de K ou M (multiples de 1024), ou nombre seul. */
function sizeInBytes(value: string | undefined): number {
  const match = /^(\d+)([KM]?)$/.exec(value ?? '');
  if (!match) throw new Error(`taille illisible : ${value}`);
  const units: Record<string, number> = { '': 1, K: 1024, M: 1024 * 1024 };
  return Number(match[1]) * (units[match[2] ?? ''] ?? 1);
}

describe('configuration de clamd livrée (deploy/clamav/clamd.conf)', () => {
  const conf = read('deploy/clamav/clamd.conf');
  const maxStreamBytes = configSchema.shape.scanners.parse({}).clamav.max_stream_bytes;

  it.each(['StreamMaxLength', 'MaxScanSize', 'MaxFileSize'])('%s au moins égal à max_stream_bytes', (name) => {
    expect(sizeInBytes(directive(conf, name))).toBeGreaterThanOrEqual(maxStreamBytes);
  });

  it('analyse plus de fichiers qu un paquet admis n en contient, et laisse trancher le délai du client', () => {
    expect(Number(directive(conf, 'MaxFiles'))).toBeGreaterThan(DEFAULT_LIMITS.maxInstalledFiles);
    expect(Number(directive(conf, 'MaxRecursion'))).toBeGreaterThanOrEqual(17);
    expect(Number(directive(conf, 'MaxScanTime'))).toBeGreaterThanOrEqual(3_600_000);
  });

  it('alerte au-delà des limites, socket Unix seul, sans TCP', () => {
    expect(directive(conf, 'AlertExceedsMax')).toBe('yes');
    expect(directive(conf, 'LocalSocket')).toBe('/run/clamav/clamd.sock');
    expect(conf).not.toMatch(/^TCPSocket /m);
  });

  it('montée en lecture seule par compose et par le quadlet clamav', () => {
    expect(read('deploy/compose.yaml')).toContain('./clamav/clamd.conf:/etc/clamav/clamd.conf:ro,z');
    expect(read('deploy/quadlet/lockmaster/clamav.container')).toMatch(
      /^Volume=\S+\/clamd\.conf:\/etc\/clamav\/clamd\.conf:ro,z$/m,
    );
  });
});
