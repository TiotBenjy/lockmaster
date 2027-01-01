import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { FormatError } from '#formats/common/errors.js';
import { readRepomd, writeRepomd } from '#formats/rpm/repomd.js';

const runs = Number(process.env['FC_NUM_RUNS'] ?? 300);

const sha256 = fc.stringMatching(/^[0-9a-f]{64}$/);
const count = fc.nat({ max: Number.MAX_SAFE_INTEGER });
const file = fc.record({ sha256, size: count, openSha256: sha256, openSize: count, timestamp: count });
const repomd = fc.record({
  revision: count,
  data: fc.record({ primary: file, filelists: file, other: file }),
});

describe('repomd.xml (propriétés)', () => {
  it('le lecteur rend exactement ce que le générateur a écrit', () => {
    fc.assert(
      fc.property(repomd, (value) => {
        expect(readRepomd(writeRepomd(value))).toEqual(value);
      }),
      { numRuns: runs },
    );
  });

  it('un texte modifié est refusé, ou il est lui-même la forme canonique de ce qui est lu', () => {
    const edit = fc.record({
      position: fc.nat(),
      removed: fc.integer({ min: 0, max: 3 }),
      added: fc.oneof(fc.string({ maxLength: 3 }), fc.constantFrom('0', '<!---->', '&#48;', '\n', '<x/>')),
    });
    fc.assert(
      fc.property(repomd, edit, (value, { position, removed, added }) => {
        const text = writeRepomd(value);
        const start = position % (text.length + 1);
        const modified = text.slice(0, start) + added + text.slice(start + removed);
        try {
          expect(writeRepomd(readRepomd(modified))).toBe(modified);
        } catch (error) {
          expect(error).toBeInstanceOf(FormatError);
        }
      }),
      { numRuns: runs },
    );
  });
});
