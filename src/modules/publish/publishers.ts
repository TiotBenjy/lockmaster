import { LockmasterError } from '#domain/errors.js';
import type { RepoFormat } from '#domain/signing-key.js';
import { ApkPublisher } from './apk/apk-publisher.js';
import { AptPublisher } from './apt/apt-publisher.js';
import type { ChannelPublisher, PublishedFormat, PublishedFormats } from './publisher.types.js';
import { RpmFormat, RpmPublisher } from './rpm/rpm-publisher.js';
import { rpmPublisherSources } from './rpm/sources.js';
import type { PublishDeps } from './types.js';

// Registre des publieurs (docs/01 §6) : seul endroit où un format de dépôt est relié à son code.

const apt = new AptPublisher();
const apk = new ApkPublisher();

/** Sans dépendance : ce que lisent le retrait, la vérification des cibles et le renouvellement. */
export const CHANNEL_PUBLISHERS: PublishedFormats = new Map<RepoFormat, PublishedFormat>([
  ['deb', apt],
  ['rpm', new RpmFormat()],
  ['apk', apk],
]);

/** Construction des index : le publieur RPM relit chaque paquet en base et le début de son fichier. */
const CHANNEL_BUILDERS: Readonly<Record<RepoFormat, (deps: BuilderDeps) => ChannelPublisher>> = {
  deb: () => apt,
  rpm: (deps) => new RpmPublisher(rpmPublisherSources(deps)),
  apk: () => apk,
};

type BuilderDeps = Pick<PublishDeps, 'db' | 'blobs'>;

const unsupported = (format: RepoFormat): LockmasterError =>
  new LockmasterError('PUBLISH_FORMAT_UNSUPPORTED', `format ${format} sans publieur`);

export function publisherFor(publishers: PublishedFormats | undefined, format: RepoFormat): PublishedFormat {
  const publisher = (publishers ?? CHANNEL_PUBLISHERS).get(format);
  if (publisher === undefined) throw unsupported(format);
  return publisher;
}

/** Publieur qui construit les index d'un canal, lié à la base et aux blobs de `deps`. */
export function builderFor(deps: BuilderDeps & Pick<PublishDeps, 'publishers'>, format: RepoFormat): ChannelPublisher {
  if (deps.publishers === undefined) return CHANNEL_BUILDERS[format](deps);
  const publisher = deps.publishers.get(format);
  if (publisher === undefined) throw unsupported(format);
  return publisher;
}
