import { isDeepStrictEqual } from 'node:util';
import { readPackageMetadata, serializePackageMetadata } from '#db/repos/package-metadata.js';
import type { PackageMetadata } from '#db/repos/package-metadata.types.js';
import type { PackageDescription } from '#db/repos/packages.types.js';
import { LockmasterError } from '#domain/errors.js';
import type { ParsedPackage } from '#domain/package.js';

// Le contenu lu pendant une re-signature est comparé à ce qui a été approuvé, gardé en base depuis la réception :
// comparer deux lectures du même job ne prouverait rien si le worker d'analyse ment de la même façon aux deux.

/** Forme relue de la base, appliquée aussi au paquet lu : les deux côtés se comparent à l'identique. */
function storedForm(parsed: ParsedPackage): PackageMetadata | undefined {
  try {
    const files = JSON.stringify(parsed.files ?? []);
    return readPackageMetadata({ metadata: serializePackageMetadata(parsed), files });
  } catch {
    return undefined;
  }
}

/** Données d'index sans celles qui dépendent de l'en-tête de signature. */
function stableIndex(index: PackageMetadata['index']): unknown {
  if (index === undefined) return undefined;
  const { headerRange: _headerRange, archiveSize: _archiveSize, ...stable } = index;
  return stable;
}

function differences(approved: PackageDescription, parsed: ParsedPackage): string[] {
  const read = storedForm(parsed);
  if (read === undefined) return ['metadata'];
  const differing: string[] = [];
  for (const field of ['name', 'version', 'arch'] as const) {
    if (parsed[field] !== approved[field]) differing.push(field);
  }
  if (!isDeepStrictEqual(read.control, approved.control)) differing.push('control');
  if (!isDeepStrictEqual(read.files, approved.files)) differing.push('files');
  if (!isDeepStrictEqual(stableIndex(read.index), stableIndex(approved.index))) differing.push('index');
  return differing;
}

/**
 * Lève RESIGN_METADATA_CHANGED si le paquet est lu autrement qu'à sa réception. L'empreinte étant déjà comparée, la
 * cause est un worker qui ment ou un analyseur mis à jour depuis : ce qui a été approuvé n'est plus ce qui serait lu.
 */
export function assertApprovedContent(approved: PackageDescription, parsed: ParsedPackage): void {
  const differing = differences(approved, parsed);
  if (differing.length === 0) return;
  throw new LockmasterError(
    'RESIGN_METADATA_CHANGED',
    `contenu lu autrement qu'à sa réception (${differing.join(', ')}) : analyseur mis à jour ou compromis, paquet à réanalyser`,
  );
}
