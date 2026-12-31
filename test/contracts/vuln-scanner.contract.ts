import { describe, expect, it } from 'vitest';
import { buildSbom } from '#scan/sbom.js';
import type { CycloneDxBom } from '#scan/sbom.types.js';
import type { VulnScanner } from '#scan/types.js';
import { UNCOVERED_DISTRO, UNKNOWN_PACKAGE, VULN_SAMPLES, vulnerableSbom } from '#test/helpers/vuln-samples.js';

// Suite de conformité de `VulnScanner` : le faux, le client Grype face à un faux binaire et face au vrai
// (e2e) la passent. Une liste vide n'est rendue que si la base couvre la distribution du SBOM.

/** Analyseur prêt pour ce SBOM (un faux binaire scripté a besoin de connaître la réponse attendue). */
export type VulnScannerFactory = (sbom: CycloneDxBom) => VulnScanner;

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? (error as Error).message;
  }
}

export function describeVulnScannerContract(name: string, scannerFor: VulnScannerFactory): void {
  describe(`contrat VulnScanner (${name})`, () => {
    it.each(['deb', 'rpm', 'apk'] as const)('trouve une CVE du paquet source (%s)', async (format) => {
      const sbom = vulnerableSbom(format);
      const { findings } = await scannerFor(sbom).scan(sbom);
      const finding = findings.find(({ vulnId }) => vulnId === VULN_SAMPLES[format].vulnId);
      expect(finding).toMatchObject({ fixState: 'fixed' });
      expect(finding?.fixVersions).not.toEqual([]);
    });

    it('rend une liste vide pour un paquet sans vulnérabilité connue, avec la base utilisée', async () => {
      const sbom = buildSbom(UNKNOWN_PACKAGE, 'debian-12');
      const report = await scannerFor(sbom).scan(sbom);
      expect(report.findings).toEqual([]);
      expect(report.scannerVersion).not.toBe('');
      expect(report.database.builtAt.getTime()).toBeGreaterThan(0);
    });

    it('signale une distribution en fin de vie', async () => {
      const sbom = vulnerableSbom('apk');
      expect((await scannerFor(sbom).scan(sbom)).distroEndOfLife).toBe(true);
    });

    it('échoue si la base ne couvre pas la distribution (GRYPE_DISTRO_UNKNOWN)', async () => {
      const sbom = buildSbom(UNKNOWN_PACKAGE, UNCOVERED_DISTRO);
      expect(await codeOf(() => scannerFor(sbom).scan(sbom))).toBe('GRYPE_DISTRO_UNKNOWN');
    });

    it('échoue si l analyse est annulée (GRYPE_ABORTED)', async () => {
      const sbom = vulnerableSbom('deb');
      expect(await codeOf(() => scannerFor(sbom).scan(sbom, AbortSignal.abort()))).toBe('GRYPE_ABORTED');
    });

    it('donne la version et la date de la base', async () => {
      const status = await scannerFor(vulnerableSbom('deb')).dbStatus();
      expect(status.schemaVersion).toMatch(/^v\d+/);
      expect(status.builtAt.getTime()).toBeGreaterThan(0);
    });
  });
}
