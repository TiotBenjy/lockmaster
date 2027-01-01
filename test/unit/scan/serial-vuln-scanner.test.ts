import { describe, expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import { SerialVulnScanner } from '#scan/serial-vuln-scanner.js';
import type { VulnReport, VulnScanner } from '#scan/types.js';
import { describeVulnScannerContract } from '#test/contracts/vuln-scanner.contract.js';
import { FakeVulnScanner } from '#test/fakes/vuln-scanner.js';
import { vulnerableSbom } from '#test/helpers/vuln-samples.js';

// Une seule analyse CVE à la fois (docs/04 §2.4) : la sortie de Grype est lue en entier en mémoire.

describeVulnScannerContract('SerialVulnScanner', () => new SerialVulnScanner(new FakeVulnScanner()));

describe('SerialVulnScanner', () => {
  it('ne lance une analyse qu après la fin de la précédente', async () => {
    const inner = new FakeVulnScanner();
    let running = 0;
    let maxRunning = 0;
    const slow: VulnScanner = {
      async scan(sbom, signal): Promise<VulnReport> {
        running++;
        maxRunning = Math.max(maxRunning, running);
        await new Promise((resolve) => setTimeout(resolve, 5));
        running--;
        return inner.scan(sbom, signal);
      },
      dbStatus: (signal) => inner.dbStatus(signal),
    };
    const serial = new SerialVulnScanner(slow);
    const reports = await Promise.all([1, 2, 3].map(() => serial.scan(vulnerableSbom('deb'))));
    expect(maxRunning).toBe(1);
    expect(reports).toHaveLength(3);
  });

  it('continue la file après un échec et rend l erreur à son seul appelant', async () => {
    const inner = new FakeVulnScanner();
    const serial = new SerialVulnScanner(inner);
    inner.failure = new LockmasterError('GRYPE_UNAVAILABLE', 'absent');
    const failed = serial.scan(vulnerableSbom('deb'));
    await expect(failed).rejects.toMatchObject({ code: 'GRYPE_UNAVAILABLE' });
    inner.failure = undefined;
    await expect(serial.scan(vulnerableSbom('deb'))).resolves.toMatchObject({ scannerVersion: 'fake' });
  });
});
