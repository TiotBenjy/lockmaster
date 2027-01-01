import type { ParsedPackage } from '#domain/package.js';

/** Contenu de package_version.metadata : champs de contrôle et, si le format en a, données d'index. */
export type PackageMetadata = Pick<ParsedPackage, 'control' | 'index'>;
