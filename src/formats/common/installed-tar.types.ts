import type { ContentInventory } from '#domain/content-inventory.js';

/** Flux d'une archive de fichiers installés et inventaire relevé pendant sa lecture. */
export interface InstalledTar {
  readonly data: AsyncIterable<Uint8Array>;
  readonly inventory: () => ContentInventory;
}
