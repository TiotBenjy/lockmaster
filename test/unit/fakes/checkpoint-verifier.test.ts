import { describeCheckpointVerifierContract } from '#test/contracts/checkpoint-verifier.contract.js';
import { FakeCheckpointKey, FakeCheckpointVerifier } from '#test/fakes/checkpoint-verifier.js';

describeCheckpointVerifierContract(async () => ({
  verifier: new FakeCheckpointVerifier(),
  keys: [new FakeCheckpointKey('a'.repeat(40)), new FakeCheckpointKey('b'.repeat(40))],
}));
