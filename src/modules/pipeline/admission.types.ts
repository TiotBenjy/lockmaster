// Types de l'entrée d'un paquet approuvé dans son canal (docs/04 §1). Le code est dans admission.ts.

export interface AdmissionInput {
  packageId: string;
  repoId: string;
  repoName: string;
  /** Compte à l'origine de l'approbation, ou null pour le pipeline. */
  by: string | null;
  now: number;
}
