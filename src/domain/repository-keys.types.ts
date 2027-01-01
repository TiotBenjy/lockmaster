// Types des noms de fichiers de clé (implémentation : repository-keys.ts).

/** Ce qui identifie une clé apk dans son nom de fichier. */
export interface ApkKeyIdentity {
  readonly repoName: string;
  /** Création de la clé (ms) : sa date UTC entre dans le nom. */
  readonly createdAt: number;
  /** SHA-256 de la clé publique en SPKI DER, en hexadécimal. */
  readonly fingerprint: string;
}
