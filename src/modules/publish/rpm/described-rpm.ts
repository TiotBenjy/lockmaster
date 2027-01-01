import { readPackageMetadata } from '#db/repos/package-metadata.js';
import type { PackageMetadata } from '#db/repos/package-metadata.types.js';
import type { PublishableIdentity } from '#db/repos/publication.types.js';
import type { RpmPublicationSource } from '#db/repos/rpm-publication.types.js';
import { LockmasterError } from '#domain/errors.js';
import { formatRpmEvr } from '#formats/rpm/version.js';
import { describePackage, metadataInvalid } from '../index-packages.js';
import type { DescribedRpm, RpmPublisherOptions } from './types.js';

// Relecture d'un paquet RPM en base. Un refus nomme toujours le paquet : il arrête la publication de tout le
// canal, qui resterait sinon inexplicable.

function readMetadata(pkg: PublishableIdentity, source: RpmPublicationSource): PackageMetadata {
  try {
    return readPackageMetadata(source);
  } catch (error) {
    if (!(error instanceof LockmasterError)) throw error;
    throw metadataInvalid(pkg, 'métadonnées illisibles en base');
  }
}

/** Le chemin publié vient des colonnes, le XML des champs de contrôle : ils doivent désigner le même paquet. */
function assertSameIdentity(pkg: PublishableIdentity, control: PackageMetadata['control']): void {
  const epoch = control['Epoch'] === undefined ? undefined : Number(control['Epoch']);
  const version = formatRpmEvr({ epoch, version: control['Version'] ?? '', release: control['Release'] ?? '' });
  const isSame = control['Name'] === pkg.name && control['Arch'] === pkg.arch && version === pkg.version;
  if (!isSame) throw metadataInvalid(pkg, "identité différente de celle de l'en-tête");
}

export function describeRpm(pkg: PublishableIdentity, { packageSource }: RpmPublisherOptions): DescribedRpm {
  const source = packageSource(pkg.id);
  if (source === undefined) throw metadataInvalid(pkg, 'absent de la base');
  // La liste des paquets est lue avant eux : une re-signature a pu passer entre les deux.
  if (source.artifact !== pkg.sha256) throw metadataInvalid(pkg, 'fichier remplacé pendant la publication');
  const { control, index, files = [] } = readMetadata(pkg, source);
  if (index === undefined) throw metadataInvalid(pkg, "données d'index absentes, paquet à réanalyser");
  assertSameIdentity(pkg, control);
  const entry = { index, files, control, digests: { sha256: pkg.sha256 }, size: pkg.size };
  return { pkg, entry, signMode: source.signMode };
}

/**
 * Mode `resign` (docs/03 §3.4) : un paquet sans signature, ou signé par son producteur ou par un autre dépôt, serait
 * refusé par tous les clients (`gpgcheck=1`), et la clé du dépôt n'attesterait de rien. Re-signer décale l'en-tête
 * principal : une position restée celle de l'original rendrait `rpm:header-range` faux.
 */
export async function assertResigned(
  { pkg, signMode, entry }: DescribedRpm,
  { resignedHeader }: RpmPublisherOptions,
): Promise<void> {
  if (signMode !== 'resign') return;
  const actual = await resignedHeader(pkg.id);
  if (actual === undefined) {
    throw new LockmasterError(
      'PUBLISH_PACKAGE_NOT_RESIGNED',
      `${describePackage(pkg)} : pas re-signé avec la clé du dépôt`,
    );
  }
  const indexed = entry.index?.headerRange;
  if (indexed?.start !== actual.start || indexed.end !== actual.end) {
    throw metadataInvalid(pkg, "position de l'en-tête différente de celle du fichier, paquet à réanalyser");
  }
}
