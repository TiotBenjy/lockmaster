// Identité commune aux échantillons du canari : un nom qu'aucun dépôt ne publie, une version fixe, et le
// fichier de test installé dans un dossier qui lui est propre. Les échantillons ne contiennent aucune date :
// deux constructions donnent les mêmes octets.

export const CANARY_NAME = 'lockmaster-canary';
export const CANARY_VERSION = '1.0';
export const CANARY_RELEASE = '1';
/** Chemin installé du fichier de test, sans `/` initial (les tar le préfixent de `./` ou non selon le format). */
export const CANARY_FILE = 'usr/share/lockmaster-canary/eicar.com';
export const CANARY_SUMMARY = 'canari ClamAV de Lockmaster';
