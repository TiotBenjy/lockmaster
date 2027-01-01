import type { RepositoryDefinition } from './repository.js';
import type { ApkKeyIdentity } from './repository-keys.types.js';

// Types des instructions de configuration d'un client (implémentation : client-setup.ts).

export type SetupClient = 'apt' | 'dnf' | 'apk';

/** Clé publique active du dépôt ; `publicKey` en armure OpenPGP (apt, dnf) ou en PEM SPKI (apk). */
export interface SetupKeySource extends Pick<ApkKeyIdentity, 'createdAt' | 'fingerprint'> {
  readonly publicKey: string;
}

export interface ClientSetupInput {
  readonly repository: RepositoryDefinition;
  /** Canal suivi par le client, l'un de ceux du dépôt. */
  readonly channel: string;
  readonly key: SetupKeySource;
  /** `public_url` de la cible de publication, vue par les clients. */
  readonly publicUrl: string;
}

/** Fichier à écrire en entier sur le client, dans l'ordre de la liste. */
export interface ClientFile {
  readonly purpose: 'key' | 'credentials' | 'pinning' | 'repository';
  readonly path: string;
  /** Mode octal ; propriétaire root. */
  readonly mode: '0644' | '0600';
  readonly content: string;
}

/** Commande à lancer en root sur le client, dans l'ordre de la liste. */
export interface ClientCommand {
  readonly purpose: 'verify-key' | 'import-key' | 'refresh' | 'install';
  readonly command: string;
}

export type SetupWarningCode = 'KEY_OUT_OF_BAND' | 'CREDENTIALS_REQUIRED' | 'PLAIN_HTTP' | 'BROAD_NAME_PATTERN';

export interface SetupWarning {
  readonly code: SetupWarningCode;
  readonly message: string;
}

export interface ClientKey {
  /** Emplacement de la clé sur le client. */
  readonly path: string;
  /** Empreinte en hexadécimal minuscule, sans espace. */
  readonly fingerprint: string;
  /** Empreinte telle que l'affiche `verifyCommand`. */
  readonly displayedFingerprint: string;
  readonly verifyCommand: string;
}

export interface ClientSetup {
  readonly client: SetupClient;
  readonly channel: string;
  /** Architectures publiées par le dépôt ; le client choisit la sienne. */
  readonly architectures: readonly string[];
  readonly key: ClientKey;
  readonly files: readonly ClientFile[];
  readonly commands: readonly ClientCommand[];
  readonly warnings: readonly SetupWarning[];
}
