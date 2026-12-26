import { describeKeyStoreContract } from '#test/contracts/keystore.contract.js';
import { MemoryKeyStore } from '#test/fakes/keystore.js';

describeKeyStoreContract(() => new MemoryKeyStore());
