import type { Selectable } from 'kysely';
import type { ParsedPackage } from '#domain/package.js';
import type { PackageVersionTable } from '../schema.js';

/** Colonnes de package_version relues ensemble : les positions de `metadata` renvoient à `files`. */
export type PackageMetadataRow = Pick<Selectable<PackageVersionTable>, 'metadata' | 'files'>;

/** Champs de contrôle et, si le format a des données d'index, celles-ci et la liste des fichiers. */
export type PackageMetadata = Pick<ParsedPackage, 'control' | 'index' | 'files'>;
