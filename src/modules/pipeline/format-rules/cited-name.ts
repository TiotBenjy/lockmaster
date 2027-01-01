/** Longueur maximale d'un nom de fichier sous Linux : aucun paquet publié ne peut porter un nom plus long. */
const MAX_PACKAGE_NAME_BYTES = 255;

/**
 * Vrai si ce nom cité ne peut désigner aucun paquet. À tester avant toute expression régulière : ces règles
 * s'exécutent dans le fil principal, sur des chaînes choisies par l'auteur du paquet.
 */
export function isTooLongForPackage(name: string): boolean {
  return Buffer.byteLength(name) > MAX_PACKAGE_NAME_BYTES;
}
