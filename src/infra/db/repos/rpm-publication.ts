import type { Db } from '../connection.js';
import { first, qb } from '../query.js';
import type { ResignedRpmFile, RpmPublicationSource } from './rpm-publication.types.js';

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

/**
 * Seul endroit qui répond à « ce paquet est-il re-signé par ce dépôt ? » : son fichier est celui qu'une re-signature
 * achevée a enregistré, avec une clé de son dépôt que les clients acceptent encore. La signature elle-même a été
 * prouvée avant cet enregistrement. L'empreinte comparée est celle de la clé primaire ; `RSAHEADER` annonce la
 * sous-clé. Une nouvelle demande en attente ne change rien : le fichier actuel reste valable jusqu'au suivant.
 */
export function resignedRpmFile(db: Db, packageId: string): ResignedRpmFile | undefined {
  const query = qb
    .selectFrom('package_version')
    .innerJoin('package_resignature', (join) =>
      join
        .onRef('package_resignature.package_id', '=', 'package_version.id')
        .onRef('package_resignature.resigned', '=', 'package_version.artifact'),
    )
    .innerJoin('signing_key', (join) =>
      join
        .onRef('signing_key.fingerprint', '=', 'package_resignature.key_fingerprint')
        .onRef('signing_key.repo_id', '=', 'package_version.repo_id'),
    )
    .innerJoin('artifact', 'artifact.sha256', 'package_version.artifact')
    .select(['artifact.sha256 as artifact', 'artifact.size as size'])
    .where('package_version.id', '=', packageId)
    .where('package_resignature.completed_at', 'is not', null)
    .where('signing_key.state', '<>', 'retired');
  return first(db, query);
}
