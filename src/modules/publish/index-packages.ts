import type { PublishablePackage } from '#db/repos/publication.types.js';
import { LockmasterError } from '#domain/errors.js';
import type { GenerationPackageEntry } from './publisher.types.js';

// Ce que les publieurs partagent pour ranger des paquets dans des index par architecture, et nommer un paquet fautif.

/** Architecture des paquets installables partout, en RPM comme en APK. */
export const NOARCH = 'noarch';

/** Un paquet de cette architecture figure dans l'index de `indexArch`. */
export function belongsToIndex(arch: string, indexArch: string): boolean {
  return arch === indexArch || arch === NOARCH;
}

/** Ordre des chemins, par unité de code : le même quelle que soit la locale. */
export function byPath(a: GenerationPackageEntry, b: GenerationPackageEntry): number {
  if (a.path < b.path) return -1;
  if (a.path > b.path) return 1;
  return 0;
}

type PackageIdentity = Pick<PublishablePackage, 'id' | 'name' | 'version'>;

/** Désigne le paquet fautif : sans cela, l'échec de tout le canal serait inexplicable. */
export function describePackage(pkg: PackageIdentity): string {
  return `paquet ${JSON.stringify(`${pkg.name} ${pkg.version}`.slice(0, 200))} (${pkg.id})`;
}

export function metadataInvalid(pkg: PackageIdentity, reason: string): LockmasterError {
  return new LockmasterError('PUBLISH_METADATA_INVALID', `${describePackage(pkg)} : ${reason}`);
}
