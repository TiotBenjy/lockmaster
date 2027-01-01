import {
  describePublishTargetContract,
  describePublishTargetDriftContract,
} from '#test/contracts/publish-target.contract.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';

describePublishTargetContract(() => new MemoryTarget());
describePublishTargetDriftContract(() => {
  const target = new MemoryTarget();
  return {
    target,
    linkState: () => target.linked.add('state'),
    linkInPrivate: () => target.linked.add('private'),
  };
});
