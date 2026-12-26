import { describeBlobStoreContract } from '#test/contracts/blob-store.contract.js';
import { MemoryBlobs } from '#test/fakes/blobs.js';

describeBlobStoreContract(() => {
  const blobs = new MemoryBlobs();
  return { store: blobs, writer: blobs };
});
