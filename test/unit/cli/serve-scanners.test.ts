import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { createServeScanners, grypeScannerOptions } from '#cli/commands/serve-scanners.js';
import { GatedMalwareScanner } from '#scan/gated-scanner.js';
import { currentDatabaseDir } from '#scan/grype-database.js';
import { FakeMalwareScanner } from '#test/fakes/malware-scanner.js';
import { FakeVulnScanner } from '#test/fakes/vuln-scanner.js';
import { testConfig, testDeps } from '#test/helpers/deps.js';

// Le client d'analyse de serve lit la base installée (lien `current` basculé par grype.db_update), jamais la
// racine de scanners.grype.db_dir où vivent les générations et les fichiers temporaires.

describe('client Grype de serve', () => {
  it('analyse avec la base installée, sous le lien current de db_dir', () => {
    const deps = testDeps(testConfig({ scanners: { grype: { db_dir: '/var/lib/lockmaster/grype-db' } } }));
    const options = grypeScannerOptions(deps);
    expect(options.dbDir).toBe(currentDatabaseDir('/var/lib/lockmaster/grype-db'));
    expect(options.dbDir).not.toBe('/var/lib/lockmaster/grype-db');
    expect(options.workDir).toBe(join(deps.config.server.data_dir, 'tmp'));
  });

  it('le pipeline passe par la borne de la taille éprouvée, pas par clamd directement', () => {
    const deps = testDeps();
    const scanners = createServeScanners(deps, {
      scanners: { malware: new FakeMalwareScanner(), vulns: new FakeVulnScanner() },
    });
    expect(scanners.malware).toBeInstanceOf(GatedMalwareScanner);
  });
});
