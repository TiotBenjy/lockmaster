import { serializePackageMetadata } from '#db/repos/package-metadata.js';
import type { PublishablePackage } from '#db/repos/publication.types.js';
import type { RpmPublicationSource } from '#db/repos/rpm-publication.types.js';
import type { ParsedPackage } from '#domain/package.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { rpmFormat } from '#formats/rpm/format.js';
import type { RpmHeaderRange } from '#publish/rpm/types.js';
import { buildRpm, type RpmSpec } from '#test/fixtures/builders/rpm.js';

// Paquet RPM tel que le publieur le lit en base, sans base : les colonnes sont écrites par le vrai
// sérialiseur à partir d'un vrai .rpm analysé.

export interface PublishableRpm {
  pkg: PublishablePackage;
  source: RpmPublicationSource;
  /** Position de l'en-tête principal dans le fichier re-signé par ce dépôt ; undefined s'il ne l'est pas. */
  resignedHeader: RpmHeaderRange | undefined;
}

export async function parseTestRpm(spec: RpmSpec): Promise<ParsedPackage> {
  return rpmFormat.parse(new BufferSource(buildRpm(spec)), { limits: DEFAULT_LIMITS });
}

/** Par défaut, paquet re-signé d'un dépôt en mode `resign`. */
export function publishableRpm(id: string, parsed: ParsedPackage): PublishableRpm {
  const { name, version, arch, size, digests, sourceName = null, headerRange } = parsed;
  const metadata = serializePackageMetadata(parsed);
  return {
    pkg: { id, name, version, arch, sourceName, size, ...digests, metadata },
    source: { artifact: digests.sha256, metadata, files: JSON.stringify(parsed.files), signMode: 'resign' },
    resignedHeader: headerRange,
  };
}
