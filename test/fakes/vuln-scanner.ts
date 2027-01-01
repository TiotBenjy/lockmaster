import { LockmasterError } from '#domain/errors.js';
import { sbomDistro } from '#scan/sbom.js';
import type { CycloneDxBom } from '#scan/sbom.types.js';
import type { VulnDatabase, VulnFinding, VulnReport, VulnScanner } from '#scan/types.js';
import { UNCOVERED_DISTRO, VULN_SAMPLES } from '#test/helpers/vuln-samples.js';

// Analyseur CVE en mémoire (suite vuln-scanner.contract.ts) : connaît les paquets vulnérables de
// vuln-samples.ts, reconnus par nom et version, et ceux ajoutés par `declare`.

const DATABASE: VulnDatabase = { schemaVersion: 'v6.0.0', builtAt: new Date('2026-12-30T00:00:00Z') };

/** Signalée en fin de vie, comme par le vrai Grype. */
const END_OF_LIFE_DISTRO: string = VULN_SAMPLES.apk.distro;

export class FakeVulnScanner implements VulnScanner {
  /** SBOM analysés, pour les tests du pipeline. */
  readonly scanned: CycloneDxBom[] = [];
  /** Erreur rendue par chaque appel, pour simuler une panne. */
  failure: LockmasterError | undefined;
  /** Base qui déclare toute distribution en fin de vie, comme une base Grype altérée. */
  endOfLife = false;
  readonly #findings = new Map<string, readonly VulnFinding[]>();
  readonly #failures = new Map<string, LockmasterError>();

  constructor() {
    for (const { vulnerable, fixed, vulnId } of Object.values(VULN_SAMPLES)) {
      this.declare(vulnerable, [
        { vulnId, severity: 'high', cvss: 7.5, fixState: 'fixed', fixVersions: [fixed.version] },
      ]);
    }
  }

  declare(pkg: { readonly name: string; readonly version: string }, findings: readonly VulnFinding[]): void {
    this.#findings.set(`${pkg.name}@${pkg.version}`, findings);
  }

  /** Fait échouer l'analyse de ce seul paquet (reconnu par nom et version) ; `undefined` la rétablit. */
  failFor(pkg: { readonly name: string; readonly version: string }, error: LockmasterError | undefined): void {
    const key = `${pkg.name}@${pkg.version}`;
    if (error === undefined) this.#failures.delete(key);
    else this.#failures.set(key, error);
  }

  async scan(sbom: CycloneDxBom, signal?: AbortSignal): Promise<VulnReport> {
    this.#throwIfUnavailable(signal);
    const distro = sbomDistro(sbom).id;
    if (distro === UNCOVERED_DISTRO) {
      throw new LockmasterError('GRYPE_DISTRO_UNKNOWN', 'distribution absente de la base');
    }
    const [component] = sbom.components;
    const failure = this.#failures.get(`${component.name}@${component.version}`);
    if (failure !== undefined) throw failure;
    this.scanned.push(sbom);
    const findings = this.#findings.get(`${component.name}@${component.version}`) ?? [];
    return {
      scannerVersion: 'fake',
      database: DATABASE,
      distroEndOfLife: this.endOfLife || distro === END_OF_LIFE_DISTRO,
      findings,
    };
  }

  async dbStatus(signal?: AbortSignal): Promise<VulnDatabase> {
    this.#throwIfUnavailable(signal);
    return DATABASE;
  }

  #throwIfUnavailable(signal: AbortSignal | undefined): void {
    if (this.failure !== undefined) throw this.failure;
    if (signal?.aborted) throw new LockmasterError('GRYPE_ABORTED', 'analyse annulée');
  }
}
