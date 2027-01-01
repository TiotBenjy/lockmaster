import { createHash } from 'node:crypto';
import type { PublishablePackage } from '#db/repos/publication.types.js';

/** Empreinte du contenu d'un canal, commune aux formats : sha256 de la liste triée des sha256 publiés. */
export function manifestOf(packages: readonly Pick<PublishablePackage, 'sha256'>[]): string {
  const digests = packages.map((pkg) => pkg.sha256).sort();
  return createHash('sha256').update(digests.join('\n')).digest('hex');
}
