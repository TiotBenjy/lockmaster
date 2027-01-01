import type { Db } from '../connection.js';
import { all, first, qb } from '../query.js';
import type { RpmPublicationSource, RpmResignature } from './rpm-publication.types.js';

/**
 * Colonnes d'un paquet qu'il faut pour le décrire. Une lecture par paquet : métadonnées et liste de fichiers pèsent
 * jusqu'à des dizaines de Mo, et tout un canal ne tiendrait pas en mémoire.
 */
export function rpmPublicationSource(db: Db, packageId: string): RpmPublicationSource | undefined {
  const query = qb
    .selectFrom('package_version')
    .innerJoin('repository', 'repository.id', 'package_version.repo_id')
    .select([
      'package_version.artifact as artifact',
      'package_version.metadata as metadata',
      'package_version.files as files',
      'repository.sign_mode as signMode',
    ])
    .where('package_version.id', '=', packageId);
  return first(db, query);
}

/** Re-signature d'un paquet et clés de son dépôt ; undefined si le paquet n'existe plus. */
export function rpmResignature(db: Db, packageId: string): RpmResignature | undefined {
  const artifact = first(
    db,
    qb
      .selectFrom('package_version')
      .innerJoin('artifact', 'artifact.sha256', 'package_version.artifact')
      .select(['artifact.sha256 as artifact', 'artifact.size as size', 'artifact.derived_from as derivedFrom'])
      .where('package_version.id', '=', packageId),
  );
  if (artifact === undefined) return undefined;
  const keys = all(
    db,
    qb
      .selectFrom('package_version')
      .innerJoin('signing_key', 'signing_key.repo_id', 'package_version.repo_id')
      .select(['signing_key.fingerprint as fingerprint', 'signing_key.public_key as publicKey'])
      .where('package_version.id', '=', packageId)
      .where('signing_key.state', '<>', 'retired'),
  );
  return { ...artifact, keys };
}
