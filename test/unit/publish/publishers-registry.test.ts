import { describe, expect, it } from 'vitest';
import { publisherFor } from '#publish/publishers.js';

describe('registre des publieurs par défaut', () => {
  it.each(['deb', 'apk'] as const)('rend le publieur du format %s', (format) => {
    expect(publisherFor(undefined, format).format).toBe(format);
  });
});
