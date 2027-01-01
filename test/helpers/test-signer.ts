import { generateKeyPairSync } from 'node:crypto';
import { apkKeyFingerprint } from '#crypto/apk-rsa.js';
import { generateOpenPgpKey } from '#crypto/openpgp.js';
import type { Clock } from '#domain/ports.js';
import { loadSignerConfig } from '#signer/config.js';
import type { KeyGenerators } from '#signer/operations.js';
import { startSigner } from '#signer/server.js';
import { createSignerClient, type SignerClient } from '#signer-client/client.js';
import { LogCapture } from './deps.js';
import { signerCli, signerInstallation } from './signer.js';

// Vrai signataire démarré dans le processus de test (socket Unix temporaire), avec des clés Ed25519 et RSA
// 2048 pour aller vite, et le client de l'application qui lui parle. `stop` arrête le signataire et efface
// son installation.

/** Générateurs rapides : Ed25519 pour OpenPGP, RSA 2048 pour APK. */
export const fastGenerators: KeyGenerators = {
  async openpgp({ name, date }) {
    const key = await generateOpenPgpKey({ name, type: 'ed25519', date, validityDays: 730 });
    return { ...key, expiresAt: date.getTime() + 730 * 86_400_000 };
  },
  async apk() {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    return {
      publicKey: publicKeyPem,
      privateKey: privateKeyPem,
      fingerprint: apkKeyFingerprint(publicKeyPem),
      expiresAt: null,
    };
  },
};

export interface TestSigner {
  client: SignerClient;
  /** Journaux JSON du signataire. */
  logs: LogCapture;
  socket: string;
  stop(): Promise<void>;
}

/** `generators` : ceux de production (RSA 4096) quand un vrai client vérifie les signatures. */
export async function startTestSigner(clock: Clock, generators: KeyGenerators = fastGenerators): Promise<TestSigner> {
  const install = signerInstallation();
  const init = await signerCli(['init', '--config', install.config]);
  if (init.code !== 0) {
    install.cleanup();
    throw new Error(`init du signataire de test : code ${init.code}`);
  }
  const logs = new LogCapture();
  const running = await startSigner(loadSignerConfig({ path: install.config, env: {} }), {
    logDestination: logs,
    clock,
    generators,
  });
  return {
    client: createSignerClient({ socketPath: install.socket, timeoutMs: 10_000 }),
    logs,
    socket: install.socket,
    async stop() {
      await running.stop();
      install.cleanup();
    },
  };
}
