import type { Db } from '../connection.js';
import { first, qb } from '../query.js';
import type { RpmPublicationSource } from './rpm-publication.types.js';

/**
 * Colonnes d'un paquet que seule la publication RPM lit. Une lecture par paquet : chargées avec
 * `publishablePackages`, les listes de fichiers pèseraient aussi sur chaque publication APT et APK.
 */
export function rpmPublicationSource(db: Db, packageId: string): RpmPublicationSource | undefined {
  const query = qb
    .selectFrom('package_version')
    .innerJoin('artifact', 'artifact.sha256', 'package_version.artifact')
    .innerJoin('repository', 'repository.id', 'package_version.repo_id')
    .select([
      'package_version.files as files',
      'artifact.derived_from as derivedFrom',
      'repository.sign_mode as signMode',
    ])
    .where('package_version.id', '=', packageId);
  return first(db, query);
}
