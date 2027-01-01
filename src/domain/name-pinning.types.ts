// Types de l'épinglage par noms (implémentation : name-pinning.ts).

/** Valeurs des options `includepkgs` et `excludepkgs` d'un dépôt dnf. */
export interface DnfPinning {
  readonly include: readonly string[];
  /** Noms que dnf rendrait visibles hors des motifs : à exclure du dépôt. */
  readonly exclude: readonly string[];
}
