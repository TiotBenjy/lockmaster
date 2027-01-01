/** Paquet à construire (implémentation : rpm-build.ts). */
export interface BuiltRpmSpec {
  readonly name: string;
  readonly version: string;
  readonly release: string;
  /** Architecture de l'hôte si absent. */
  readonly noarch?: boolean;
}
