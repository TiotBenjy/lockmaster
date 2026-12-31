// Types des distributions couvertes par l'analyse CVE (implémentation : distribution.ts, docs/04 §2.4).

/** Distribution prise en charge par l'analyse CVE. */
export interface SupportedDistro {
  /** Identifiant du dépôt : debian-12, rocky-9, alpine-3.20. */
  readonly id: string;
  /** Nom que Grype donne à cette distribution dans sa sortie (rocky -> rockylinux). */
  readonly grypeName: string;
  readonly version: string;
}
