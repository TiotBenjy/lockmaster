import { describePublishTargetContract } from '#test/contracts/publish-target.contract.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';

describePublishTargetContract(() => new MemoryTarget());
