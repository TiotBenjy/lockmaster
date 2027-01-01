import type { PackageDigests, ParsedPackage } from '#domain/package.js';
import type { RpmIndex } from '#domain/package-index.types.js';

/** Ce qui suffit à placer un paquet dans un document, sans le relire. */
export interface RpmIdentity {
  readonly name: string;
  /** `[epoch:]version-release`. */
  readonly version: string;
  readonly arch: string;
  readonly sha256: string;
}

/** Paquet à décrire dans primary.xml, filelists.xml et other.xml. */
export interface RpmRepodataEntry {
  /** Absent pour un paquet enregistré sans données d'index : il doit être réanalysé, l'écriture le refuse. */
  readonly index: RpmIndex | undefined;
  /** Chemins installés, auxquels renvoient les positions de `index`. */
  readonly files: readonly string[];
  readonly control: ParsedPackage['control'];
  readonly digests: Pick<PackageDigests, 'sha256'>;
  /** Taille du fichier .rpm publié. */
  readonly size: number;
  /** Chemin du .rpm relatif au dossier qui contient repodata/, calculé par src/infra/storage/paths.ts. */
  readonly href: string;
}
