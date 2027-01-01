import { LockmasterError } from '#domain/errors.js';
import type { RepoFormat } from '#domain/signing-key.js';
import { ApkPublisher } from './apk/apk-publisher.js';
import { AptPublisher } from './apt/apt-publisher.js';
import type { ChannelPublisher, ChannelPublishers } from './publisher.types.js';

// Registre des publieurs (docs/01 §6) : seul endroit où un format de dépôt est relié à son code.

export const CHANNEL_PUBLISHERS: ChannelPublishers = new Map<RepoFormat, ChannelPublisher>([
  ['deb', new AptPublisher()],
  ['apk', new ApkPublisher()],
]);

export function publisherFor(publishers: ChannelPublishers | undefined, format: RepoFormat): ChannelPublisher {
  const publisher = (publishers ?? CHANNEL_PUBLISHERS).get(format);
  if (publisher === undefined) {
    throw new LockmasterError('PUBLISH_FORMAT_UNSUPPORTED', `format ${format} publié à partir de M5`);
  }
  return publisher;
}
