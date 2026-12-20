import { OpenPgpCheckpointVerifier } from '../../../src/audit/checkpoint-verifier.js';
import { detachSign, generateOpenPgpKey } from '../../../src/crypto/openpgp.js';
import {
  type CheckpointTestKey,
  describeCheckpointVerifierContract,
} from '../../contracts/checkpoint-verifier.contract.js';

// Vérification OpenPGP des points de contrôle d'audit (SEC-21) : clés Ed25519 créées avant la date signée.

const KEY_DATE = new Date('2026-01-01T00:00:00Z');

async function auditKey(name: string): Promise<CheckpointTestKey> {
  const key = await generateOpenPgpKey({ name, type: 'ed25519', date: KEY_DATE, validityDays: 730 });
  return {
    publicKey: key.publicKey,
    fingerprint: key.fingerprint,
    sign: (payload, date) => detachSign(key.privateKey, new TextEncoder().encode(payload), date),
  };
}

describeCheckpointVerifierContract(async () => ({
  verifier: new OpenPgpCheckpointVerifier(),
  keys: [await auditKey('Audit A'), await auditKey('Audit B')],
}));
