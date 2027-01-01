import { resignedRpmFile, rpmPublicationSource } from '#db/repos/rpm-publication.js';
import type { ResignedRpmFile } from '#db/repos/rpm-publication.types.js';
import { FormatError } from '#formats/common/errors.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { locateMainHeader } from '#formats/rpm/layout.js';
import type { BlobStore } from '#storage/types.js';
import type { PublishDeps } from '../types.js';
import type { RpmHeaderRange, RpmPublisherOptions } from './types.js';

// Ce que le publieur RPM lit en base et dans les blobs.

type SourceDeps = Pick<PublishDeps, 'db' | 'blobs'>;

export function rpmPublisherSources({
  db,
  blobs,
}: SourceDeps): Pick<RpmPublisherOptions, 'packageSource' | 'resignedHeader'> {
  return {
    packageSource: (packageId) => rpmPublicationSource(db, packageId),
    async resignedHeader(packageId) {
      const file = resignedRpmFile(db, packageId);
      return file === undefined ? undefined : readHeaderRange(blobs, file);
    },
  };
}

/**
 * Quelques Kio en tête du blob, sans revérifier son sha256 : l'envoi vers les cibles le fait. Un blob illisible n'a
 * pas de position, et le refus qui suit nomme le paquet.
 */
async function readHeaderRange(
  blobs: BlobStore,
  { artifact, size }: ResignedRpmFile,
): Promise<RpmHeaderRange | undefined> {
  try {
    const { headerStart, length } = await locateMainHeader(blobs.source(artifact, size), { limits: DEFAULT_LIMITS });
    return { start: headerStart, end: headerStart + length };
  } catch (error) {
    if (error instanceof FormatError) return undefined;
    throw error;
  }
}
