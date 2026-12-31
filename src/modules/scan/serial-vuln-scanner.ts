import type { CycloneDxBom } from './sbom.types.js';
import type { VulnDatabase, VulnReport, VulnScanner } from './types.js';

// Une seule analyse CVE à la fois (docs/04 §2.4) : chaque sortie de Grype peut atteindre 128 Mio, en tampon
// puis en arbre JSON, et sa lecture bloque la boucle d'événements près d'une seconde. Le pipeline et le
// re-matching partagent donc la même instance, qui met les analyses en file.

export class SerialVulnScanner implements VulnScanner {
  readonly #inner: VulnScanner;
  #tail: Promise<unknown> = Promise.resolve();

  constructor(inner: VulnScanner) {
    this.#inner = inner;
  }

  scan(sbom: CycloneDxBom, signal?: AbortSignal): Promise<VulnReport> {
    return this.#enqueue(() => this.#inner.scan(sbom, signal));
  }

  dbStatus(signal?: AbortSignal): Promise<VulnDatabase> {
    return this.#enqueue(() => this.#inner.dbStatus(signal));
  }

  #enqueue<T>(task: () => Promise<T>): Promise<T> {
    const result = this.#tail.then(task, task);
    this.#tail = result.catch(() => undefined);
    return result;
  }
}
