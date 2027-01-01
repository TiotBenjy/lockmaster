// Nom d'un dépôt (docs/05 §Notes) : règle unique de l'application et du signataire. Deux longueurs différentes
// feraient échouer la création de la clé d'un dépôt que l'application accepte.

/** Longueur maximale, aussi imposée par la contrainte SQL de la table repository. */
export const MAX_REPOSITORY_NAME_LENGTH = 64;

// Sert dans des URL et des chemins publiés (ADR-0003) : regex stricte, « .. » refusé à part.
const REPOSITORY_NAME = /^[a-z0-9][a-z0-9.-]*$/;

export function isRepositoryName(value: string): boolean {
  return value.length <= MAX_REPOSITORY_NAME_LENGTH && REPOSITORY_NAME.test(value) && !value.includes('..');
}
