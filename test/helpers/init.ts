import { appendFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { KeyGenerators } from '#signer/operations.js';
import { testPassword } from './secrets.js';
import { startTestSigner, type TestSigner } from './test-signer.js';

// `lockmaster init` exige le signataire (clé d'audit) et un mot de passe pour l'admin de secours
// (ADR-0018, docs/06 §4) : signataire de test démarré, socket ajouté à la configuration de l'installation,
// fichier de mot de passe 0600, et arguments d'un `init --non-interactive` complet.

const TEST_ADMIN_PASSWORD = testPassword();

export interface InitReady {
  signer: TestSigner;
  passwordFile: string;
  /** `init --non-interactive --admin-password-file <f> --config <c>` */
  initArgs: string[];
  stop(): Promise<void>;
}

/** `generators` : par défaut des clés rapides (Ed25519) ; celles de production pour un dépôt rpm, qui exige RSA. */
export async function readyForInit(
  install: { root: string; config: string },
  generators?: KeyGenerators,
): Promise<InitReady> {
  const signer = await startTestSigner({ now: () => new Date() }, generators);
  appendFileSync(install.config, `\n[signer]\nsocket = "${signer.socket}"\ntimeout = "10s"\n`);
  const passwordFile = join(install.root, 'admin_password');
  writeFileSync(passwordFile, `${TEST_ADMIN_PASSWORD}\n`, { mode: 0o600 });
  return {
    signer,
    passwordFile,
    initArgs: ['init', '--non-interactive', '--admin-password-file', passwordFile, '--config', install.config],
    stop: () => signer.stop(),
  };
}
