import { expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import { describeVulnScannerContract } from '#test/contracts/vuln-scanner.contract.js';
import { FakeVulnScanner } from '#test/fakes/vuln-scanner.js';
import { fixedSbom } from '#test/helpers/vuln-samples.js';

describeVulnScannerContract('FakeVulnScanner', () => new FakeVulnScanner());

it('garde les SBOM analysés et simule une panne', async () => {
  const scanner = new FakeVulnScanner();
  expect((await scanner.scan(fixedSbom('deb'))).findings).toEqual([]);
  expect(scanner.scanned).toHaveLength(1);
  scanner.failure = new LockmasterError('GRYPE_TIMEOUT', 'délai');
  await expect(scanner.scan(fixedSbom('deb'))).rejects.toMatchObject({ code: 'GRYPE_TIMEOUT' });
  await expect(scanner.dbStatus()).rejects.toMatchObject({ code: 'GRYPE_TIMEOUT' });
});
