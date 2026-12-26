import { beforeAll, describe, expect, it } from 'vitest';
import type { CheckpointVerifier } from '../../src/audit/checkpoint-verifier.js';

/** Clé d'audit de test : partie publique, empreinte, et signature détachée datée d'une charge. */
export interface CheckpointTestKey {
  publicKey: string;
  fingerprint: string;
  sign(payload: string, date: Date): Promise<string>;
}

export interface CheckpointVerifierHarness {
  verifier: CheckpointVerifier;
  /** Deux clés distinctes du même type. */
  keys: readonly [CheckpointTestKey, CheckpointTestKey];
}

const DATE = new Date('2026-12-20T10:00:00Z');
const PAYLOAD = `{"at":1800000000000,"hash":"${'a'.repeat(64)}","seq":1}`;

/** Suite de conformité de la vérification des points de contrôle : OpenPGP et faux. */
export function describeCheckpointVerifierContract(make: () => Promise<CheckpointVerifierHarness>): void {
  describe('contrat CheckpointVerifier', () => {
    let harness: CheckpointVerifierHarness;
    beforeAll(async () => {
      harness = await make();
    }, 60_000);

    const check = (key: CheckpointTestKey, payload: string, signature: string, fingerprint = key.fingerprint) =>
      harness.verifier.signedAt({ publicKey: key.publicKey, fingerprint, payload, signature });

    it("rend la date de création (ms) d'une signature valide, à la seconde près", async () => {
      const [key] = harness.keys;
      const later = new Date(DATE.getTime() + 90_000);
      expect(await check(key, PAYLOAD, await key.sign(PAYLOAD, DATE))).toBe(DATE.getTime());
      expect(await check(key, PAYLOAD, await key.sign(PAYLOAD, later))).toBe(later.getTime());
    });

    it('rend null pour une charge modifiée', async () => {
      const [key] = harness.keys;
      const signature = await key.sign(PAYLOAD, DATE);
      expect(await check(key, PAYLOAD.replace('"seq":1', '"seq":2'), signature)).toBeNull();
    });

    it("rend null pour la signature d'une autre clé", async () => {
      const [key, other] = harness.keys;
      expect(await check(key, PAYLOAD, await other.sign(PAYLOAD, DATE))).toBeNull();
    });

    it("rend null si l'empreinte attendue n'est pas celle de la clé publique", async () => {
      const [key, other] = harness.keys;
      expect(await check(key, PAYLOAD, await key.sign(PAYLOAD, DATE), other.fingerprint)).toBeNull();
    });

    it('rend null, sans lever, pour une signature ou une clé illisible', async () => {
      const [key] = harness.keys;
      const signature = await key.sign(PAYLOAD, DATE);
      expect(await check(key, PAYLOAD, 'pas une signature')).toBeNull();
      expect(await check(key, PAYLOAD, '')).toBeNull();
      expect(await check({ ...key, publicKey: 'pas une clé' }, PAYLOAD, signature)).toBeNull();
    });
  });
}
