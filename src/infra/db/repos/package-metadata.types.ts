import type { Selectable } from 'kysely';
import type { ParsedPackage } from '#domain/package.js';
import type { PackageVersionTable } from '../schema.js';

/** Colonnes de package_version relues ensemble : les positions de `metadata` renvoient à `files`. */
export type PackageMetadataRow = Pick<Selectable<PackageVersionTable>, 'metadata' | 'files'>;

/** Champs de contrôle et, selon le format, données d'index et fichiers (rpm) ou identifiant `C:` (apk). */
export type PackageMetadata = Pick<ParsedPackage, 'control' | 'index' | 'files' | 'indexChecksum'>;
