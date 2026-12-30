import { describe, expect, it } from 'vitest';
import {
  INSTREAM_CHUNK_BYTES,
  instreamFrame,
  parseClamdAddress,
  ReplyReader,
  scanVerdict,
  signatureVersionOf,
} from '#scan/clamd-protocol.js';

// Partie pure du protocole clamd (docs/04 §2.3) : toute réponse non prévue est une erreur, jamais un
// verdict « propre ».

function codeOf(action: () => unknown): string {
  try {
    action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? 'sans code';
  }
}

const bytes = (text: string) => new Uint8Array(Buffer.from(text, 'latin1'));

describe('adresse clamd', () => {
  it('lit un socket Unix, un hôte TCP et une IPv6 entre crochets', () => {
    expect(parseClamdAddress('unix:///run/clamav/clamd.sock')).toEqual({
      kind: 'unix',
      path: '/run/clamav/clamd.sock',
    });
    expect(parseClamdAddress('tcp://clamav:3310')).toEqual({ kind: 'tcp', host: 'clamav', port: 3310 });
    expect(parseClamdAddress('tcp://[::1]:3310')).toEqual({ kind: 'tcp', host: '::1', port: 3310 });
  });

  it.each(['unix://relatif.sock', 'tcp://clamav', 'tcp://clamav:0', 'tcp://clamav:70000', 'http://clamav:3310'])(
    'refuse %s',
    (address) => {
      expect(codeOf(() => parseClamdAddress(address))).toBe('CLAMAV_ADDRESS_INVALID');
    },
  );
});

describe('morceau zINSTREAM', () => {
  it('préfixe la longueur sur 4 octets gros-boutiste', () => {
    expect([...instreamFrame(bytes('abc'))]).toEqual([0, 0, 0, 3, 0x61, 0x62, 0x63]);
    expect(INSTREAM_CHUNK_BYTES).toBe(65_536);
  });
});

describe('lecture de la réponse', () => {
  it('assemble une réponse reçue en plusieurs morceaux jusqu à l octet nul', () => {
    const reader = new ReplyReader();
    expect(reader.push(bytes('stream: '))).toBeUndefined();
    expect(reader.push(bytes('OK\0'))).toBe('stream: OK');
  });

  it.each([
    ['des octets après la fin', 'stream: OK\0suite'],
    ['un caractère de contrôle', 'stream: OK\n\0'],
    ['un octet non ASCII', 'stream: \u00e9\0'],
    ['une réponse trop longue', `${'a'.repeat(1100)}\0`],
  ])('refuse %s (CLAMAV_BAD_RESPONSE)', (_case, reply) => {
    expect(codeOf(() => new ReplyReader().push(bytes(reply)))).toBe('CLAMAV_BAD_RESPONSE');
  });

  it('refuse une réponse trop longue même reçue par petits morceaux', () => {
    const reader = new ReplyReader();
    expect(
      codeOf(() => {
        for (let index = 0; index < 20; index += 1) reader.push(bytes('a'.repeat(100)));
      }),
    ).toBe('CLAMAV_BAD_RESPONSE');
  });
});

describe('verdict d analyse', () => {
  it('rend « propre » seulement pour « stream: OK »', () => {
    expect(scanVerdict('stream: OK')).toEqual({ status: 'clean' });
  });

  it('rend la signature trouvée', () => {
    expect(scanVerdict('stream: Win.Test.EICAR_HDB-1 FOUND')).toEqual({
      status: 'found',
      signature: 'Win.Test.EICAR_HDB-1',
    });
  });

  it.each([
    ['la limite de flux de clamd', 'INSTREAM size limit exceeded. ERROR', 'CLAMAV_STREAM_TOO_LARGE'],
    [
      'un fichier non analysé en entier',
      'stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND',
      'CLAMAV_LIMITS_EXCEEDED',
    ],
    ['une analyse non terminée', 'stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND', 'CLAMAV_LIMITS_EXCEEDED'],
    ['une erreur de clamd', 'stream: lstat() failed: No such file. ERROR', 'CLAMAV_ERROR'],
    ['une réponse inconnue', 'stream: PENDING', 'CLAMAV_BAD_RESPONSE'],
    ['« OK » sans préfixe', 'OK', 'CLAMAV_BAD_RESPONSE'],
    ['un nom de signature avec espace', 'stream: Nom Avec Espace FOUND', 'CLAMAV_BAD_RESPONSE'],
    ['un nom de signature vide', 'stream:  FOUND', 'CLAMAV_BAD_RESPONSE'],
    ['une réponse vide', '', 'CLAMAV_BAD_RESPONSE'],
  ])('refuse %s', (_case, reply, code) => {
    expect(codeOf(() => scanVerdict(reply))).toBe(code);
  });
});

describe('version de la base', () => {
  it('lit le moteur, la version et la date de la base (UTC)', () => {
    expect(signatureVersionOf('ClamAV 1.4.6/28157/Sun Oct 18 06:24:14 2026')).toEqual({
      engine: '1.4.6',
      databaseVersion: 28_157,
      databaseDate: new Date('2026-10-18T06:24:14Z'),
    });
    expect(signatureVersionOf('ClamAV 1.5.0/27001/Mon Jan  5 09:00:00 2026').databaseDate).toEqual(
      new Date('2026-01-05T09:00:00Z'),
    );
  });

  it.each([
    'ClamAV 1.4.6',
    'ClamAV 1.4.6/abc/Sun Oct 18 06:24:14 2026',
    'ClamAV 1.4.6/1/Sun Foo 18 06:24:14 2026',
    'ClamAV 1.4.6/1/Sun Feb 31 06:24:14 2026',
    'ClamAV 1.4.6/1/Sun Oct  0 06:24:14 2026',
    'ClamAV 1.4.6/1/Sun Oct 18 29:61:61 2026',
    'PONG',
  ])('refuse %s (CLAMAV_BAD_RESPONSE)', (reply) => {
    expect(codeOf(() => signatureVersionOf(reply))).toBe('CLAMAV_BAD_RESPONSE');
  });
});
