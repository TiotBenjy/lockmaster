import { describeBlobStoreContract } from '#test/contracts/blob-store.contract.js';
import { describeByteSourceContract } from '#test/contracts/byte-source.contract.js';
import { MemoryBlobs, SizedSource } from '#test/fakes/blobs.js';

describeBlobStoreContract(() => {
  const blobs = new MemoryBlobs();
  return { store: blobs, writer: blobs, remover: blobs, files: blobs };
});

describeByteSourceContract((content) => new SizedSource(content, content.length));
