import { LockmasterError } from '#domain/errors.js';
import type { RepoFormat } from '#domain/signing-key.js';
import { AptPublisher } from './apt/apt-publisher.js';
import type { ChannelPublisher, ChannelPublishers } from './publisher.types.js';

// Registre des publieurs (docs/01 §6) : seul endroit où un format de dépôt est relié à son code.

export const CHANNEL_PUBLISHERS: ChannelPublishers = new Map([['deb', new AptPublisher()]]);

/** Dossiers de public/ que l'application remplit : les clés, et la racine de chaque format inscrit. */
export function managedRoots(publishers: ChannelPublishers | undefined): string[] {
  const roots = [...(publishers ?? CHANNEL_PUBLISHERS).values()].map((publisher) => publisher.publicRoot);
  return [...new Set([...roots, 'keys'])];
}

export function publisherFor(publishers: ChannelPublishers | undefined, format: RepoFormat): ChannelPublisher {
  const publisher = (publishers ?? CHANNEL_PUBLISHERS).get(format);
  if (publisher === undefined) {
    throw new LockmasterError('PUBLISH_FORMAT_UNSUPPORTED', `format ${format} publié à partir de M5`);
  }
  return publisher;
}
