// Types de repomd.xml (repomd.ts), partagés par la publication, qui l'écrit, et le signataire, qui le relit.

/** Types de `data` admis. Un type de plus s'ajoute ici et dans la table `DATA_FILES` de repomd.ts. */
export type RepomdDataType = 'primary' | 'filelists' | 'other';

/** Un fichier de repodata/ : empreintes en hexadécimal minuscule, tailles en octets. */
export interface RepomdFile {
  /** Empreinte et taille du fichier compressé, tel que servi. */
  readonly sha256: string;
  readonly size: number;
  /** Empreinte et taille du XML décompressé. */
  readonly openSha256: string;
  readonly openSize: number;
  /** Secondes depuis l'époque Unix. */
  readonly timestamp: number;
}

export interface Repomd {
  /** Secondes depuis l'époque Unix : âge des métadonnées vu par la supervision (SEC-05). */
  readonly revision: number;
  readonly data: Readonly<Record<RepomdDataType, RepomdFile>>;
}
