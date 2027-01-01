// Données d'un paquet qui servent seulement à écrire l'index de son dépôt, lues dans le paquet à l'analyse
// et gardées en base avec ses champs de contrôle (package_version.metadata). Sérialisables en JSON et
// transmissibles entre threads. `format` distingue les variantes gardées en base.

export type PackageIndex = RpmIndex | ApkIndex;

export interface ApkIndex {
  readonly format: 'apk';
  /** `C:` de l'APKINDEX : empreinte du membre contrôle compressé, absente de .PKGINFO (docs/03 §4.1). */
  readonly indexChecksum: string;
}

/** Opérateurs des relations RPM : `<<`/`LT`/`<` -> lt, etc. */
export type RpmVersionOperator = 'lt' | 'le' | 'eq' | 'ge' | 'gt';

/** Relation telle que primary.xml la décrit : epoch, version et release séparés. */
export interface RpmIndexRelation {
  readonly name: string;
  /** Absent, avec epoch et version, pour une relation sans version. */
  readonly operator?: RpmVersionOperator;
  readonly epoch?: number;
  readonly version?: string;
  readonly release?: string;
  /** Dépendance à satisfaire avant les scripts d'installation (attribut `pre` d'une entrée de requires). */
  readonly pre?: true;
}

export type RpmRelationKind =
  'provides' | 'requires' | 'conflicts' | 'obsoletes' | 'suggests' | 'enhances' | 'recommends' | 'supplements';

export interface RpmChangelog {
  readonly author: string;
  /** Secondes depuis l'époque Unix. */
  readonly time: number;
  readonly text: string;
}

export interface RpmIndex {
  readonly format: 'rpm';
  /** Octets de l'en-tête principal dans le fichier. */
  readonly headerRange: { readonly start: number; readonly end: number };
  /** PAYLOADDIGEST absent : une signature de l'en-tête ne couvrirait pas le payload (docs/03 §3.4). */
  readonly payloadDigestMissing?: true;
  /** Secondes depuis l'époque Unix, 0 si le paquet ne l'indique pas (comme createrepo_c). */
  readonly buildTime: number;
  /** Tailles installée et du payload décompressé, 0 si le paquet ne les indique pas. */
  readonly installedSize: number;
  readonly archiveSize: number;
  /** Relations dans l'ordre de l'en-tête, sans aucun filtre. */
  readonly relations: Readonly<Record<RpmRelationKind, readonly RpmIndexRelation[]>>;
  /**
   * Positions, dans `ParsedPackage.files`, des dossiers et des fichiers `%ghost`. Les chemins n'y sont pas
   * répétés : un paquet peut en avoir des dizaines de milliers, déjà gardés dans package_version.files.
   */
  readonly directories: readonly number[];
  readonly ghosts: readonly number[];
  /** Entrées les plus récentes, dans l'ordre de l'en-tête (de la plus récente à la plus ancienne). */
  readonly changelogs: readonly RpmChangelog[];
}
