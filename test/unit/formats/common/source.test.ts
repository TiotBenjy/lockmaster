import { BufferSource } from '#formats/common/source.js';
import { describeByteSourceContract } from '#test/contracts/byte-source.contract.js';

describeByteSourceContract((content) => new BufferSource(content));
describeByteSourceContract((content) => new BufferSource(content, 1000));
