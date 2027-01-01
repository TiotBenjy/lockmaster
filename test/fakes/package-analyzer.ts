import type { ContentInventory } from '#domain/content-inventory.js';
import { LockmasterError } from '#domain/errors.js';
import type { ParsedPackage } from '#domain/package.js';
import { PACKAGE_FORMATS } from '#formats/registry.js';
import { inspectRpm } from '#formats/rpm/resign.js';
import type { InspectedRpm } from '#formats/rpm/resign.types.js';
import type {
  AnalysisTarget,
  InnerStreamConsumer,
  InspectionResult,
  PackageAnalyzer,
  RpmInspector,
} from '#pipeline/sandbox/types.js';
import { FileByteSource } from '#storage/file-source.js';

// Analyse dans le fil du test, sans worker : même comportement observable que le pool (suite de
// conformité), pour les tests du pipeline qui n'éprouvent pas l'isolation.

export class InProcessAnalyzer implements PackageAnalyzer, RpmInspector {
  async inspectRpm(target: AnalysisTarget): Promise<InspectedRpm> {
    return inspectRpm(new FileByteSource(target.path, target.size), { limits: target.limits });
  }

  async parse(target: AnalysisTarget): Promise<ParsedPackage> {
    const source = new FileByteSource(target.path, target.size);
    return PACKAGE_FORMATS[target.format].parse(source, { limits: target.limits });
  }

  async inspect(target: AnalysisTarget, consume: InnerStreamConsumer): Promise<InspectionResult> {
    const source = new FileByteSource(target.path, target.size);
    const streams: string[] = [];
    const inventories: ContentInventory[] = [];
    for await (const stream of PACKAGE_FORMATS[target.format].innerStreams(source, { limits: target.limits })) {
      const reading = new TrackedStream(stream.data);
      await consume(stream.name, reading);
      if (!reading.fullyRead) throw new LockmasterError('ANALYSIS_STREAM_ABANDONED', 'flux interne non lu en entier');
      streams.push(stream.name);
      if (stream.inventory !== undefined) inventories.push(stream.inventory());
    }
    const [inventory, ...others] = inventories;
    if (inventory === undefined || others.length > 0) {
      throw new LockmasterError('ANALYSIS_FAILED', 'inventaire des fichiers absent ou multiple');
    }
    return { streams, inventory };
  }
}

/** Flux qui sait s'il a été lu jusqu'au bout. */
class TrackedStream implements AsyncIterable<Uint8Array> {
  readonly #data: AsyncIterable<Uint8Array>;
  fullyRead = false;

  constructor(data: AsyncIterable<Uint8Array>) {
    this.#data = data;
  }

  async *[Symbol.asyncIterator](): AsyncGenerator<Uint8Array> {
    yield* this.#data;
    this.fullyRead = true;
  }
}
