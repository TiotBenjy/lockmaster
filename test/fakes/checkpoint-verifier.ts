import { createHash } from 'node:crypto';
import type { CheckpointSignatureInput, CheckpointVerifier } from '../../src/audit/checkpoint-verifier.js';

// Signatures de points de contrôle simulées, sans OpenPGP (tests rapides de la vérification de l'audit).
// Une « signature » porte sa date de création et une empreinte SHA-256 de (empreinte de clé, charge) :
// elle ne protège rien, mais suit les mêmes règles que la vraie (suite checkpoint-verifier.contract.ts).

const PREFIX = 'fake-checkpoint-signature';
const digest = (fingerprint: string, payload: string) =>
  createHash('sha256').update(`${fingerprint}\n${payload}`, 'utf8').digest('hex');

export class FakeCheckpointKey {
  readonly fingerprint: string;
  readonly publicKey: string;

  constructor(fingerprint: string) {
    this.fingerprint = fingerprint;
    this.publicKey = `fake-audit-key:${fingerprint}`;
  }

  signSync(payload: string, date: Date): string {
    return `${PREFIX}:${date.getTime()}:${digest(this.fingerprint, payload)}`;
  }

  async sign(payload: string, date: Date): Promise<string> {
    return this.signSync(payload, date);
  }
}

export class FakeCheckpointVerifier implements CheckpointVerifier {
  async signedAt(input: CheckpointSignatureInput): Promise<number | null> {
    if (input.publicKey !== `fake-audit-key:${input.fingerprint}`) return null;
    const [prefix, created, hash, ...rest] = input.signature.split(':');
    const at = Number(created);
    const valid =
      prefix === PREFIX &&
      rest.length === 0 &&
      Number.isSafeInteger(at) &&
      hash === digest(input.fingerprint, input.payload);
    return valid ? at : null;
  }
}
