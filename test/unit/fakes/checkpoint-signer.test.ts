import { beforeAll } from 'vitest';
import { describeCheckpointSignerContract } from '../../contracts/checkpoint-signer.contract.js';
import { FakeCheckpointSigner } from '../../fakes/checkpoint-signer.js';

const NOW = Date.parse('2026-11-22T10:00:00Z');
let fake: FakeCheckpointSigner;
beforeAll(async () => {
  fake = await FakeCheckpointSigner.create();
});

describeCheckpointSignerContract(async () => ({
  signer: fake,
  auditKey: { id: fake.keyId, publicKey: fake.publicKey },
  now: NOW,
}));
