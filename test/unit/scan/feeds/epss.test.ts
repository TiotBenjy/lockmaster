import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import { EPSS_MAX_ENTRIES, parseEpss } from '#scan/feeds/epss.js';
import { EPSS_COMMENT, epssCsv, epssGzip } from '#test/helpers/feeds.js';

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    if (error instanceof LockmasterError) return error.code;
    throw error;
  }
  throw new Error('aucune erreur levée');
}

const gzip = (text: string) => new Uint8Array(gzipSync(text));

describe('parseEpss', () => {
  it('lit les métadonnées de la ligne de commentaire et les scores', () => {
    const scores = parseEpss(epssGzip(['CVE-2021-44228,0.94358,0.99962', 'CVE-2026-1000,4.3e-05,0']));
    expect(scores.modelVersion).toBe('v2025.03.14');
    expect(scores.scoreDate).toBe('2026-12-31T12:55:00Z');
    expect(scores.entries).toEqual([
      { cveId: 'CVE-2021-44228', score: 0.94358, percentile: 0.99962 },
      { cveId: 'CVE-2026-1000', score: 0.000043, percentile: 0 },
    ]);
  });

  it('accepte les fins de ligne CRLF, les bornes 0 et 1, une version de modèle inconnue', () => {
    const text = epssCsv(
      ['CVE-2026-1000,1,1.0', 'CVE-2026-1001,0.0,0'],
      '#model_version:v2031.01.01,score_date:2031-01-02',
    )
      .split('\n')
      .join('\r\n');
    const scores = parseEpss(gzip(text));
    expect(scores.modelVersion).toBe('v2031.01.01');
    expect(scores.entries.map(({ score }) => score)).toEqual([1, 0]);
  });

  it('garde une seule ligne par CVE', () => {
    expect(parseEpss(epssGzip(['CVE-2026-1000,0.1,0.2', 'CVE-2026-1000,0.1,0.2'])).entries).toHaveLength(1);
  });

  it('lit un fichier gzip en plusieurs membres', () => {
    const [head = '', ...rest] = epssCsv(['CVE-2026-1000,0.1,0.2', 'CVE-2026-1001,0.3,0.4']).split('\n');
    const bytes = Buffer.concat([gzipSync(`${head}\n`), gzipSync(rest.join('\n'))]);
    expect(parseEpss(new Uint8Array(bytes)).entries).toHaveLength(2);
  });

  it.each([
    ['score supérieur à 1', epssGzip(['CVE-2026-1000,1.5,0.2'])],
    ['centile négatif', epssGzip(['CVE-2026-1000,0.1,-0.2'])],
    ['score non numérique', epssGzip(['CVE-2026-1000,abc,0.2'])],
    ['score vide', epssGzip(['CVE-2026-1000,,0.2'])],
    ['NaN', epssGzip(['CVE-2026-1000,NaN,0.2'])],
    ['Infinity', epssGzip(['CVE-2026-1000,Infinity,0.2'])],
    ['colonne en trop', epssGzip(['CVE-2026-1000,0.1,0.2,x'])],
    ['identifiant hors motif', epssGzip(['GHSA-xxxx,0.1,0.2'])],
    ['ligne vide au milieu', epssGzip(['CVE-2026-1000,0.1,0.2', '', 'CVE-2026-1001,0.1,0.2'])],
    ['aucune ligne', epssGzip([])],
    [
      'en-tête inattendu',
      gzip('#model_version:v1,score_date:2026-12-31\ncve,score,percentile\nCVE-2026-1000,0.1,0.2\n'),
    ],
    ['sans ligne de commentaire', gzip('cve,epss,percentile\nCVE-2026-1000,0.1,0.2\n')],
    ['commentaire sans version', epssGzip(['CVE-2026-1000,0.1,0.2'], '#score_date:2026-12-31')],
    ['commentaire sans date', epssGzip(['CVE-2026-1000,0.1,0.2'], '#model_version:v1')],
    ['date illisible', epssGzip(['CVE-2026-1000,0.1,0.2'], '#model_version:v1,score_date:demain')],
    ['pas du gzip', new TextEncoder().encode(epssCsv(['CVE-2026-1000,0.1,0.2']))],
    ['gzip tronqué', epssGzip(['CVE-2026-1000,0.1,0.2']).subarray(0, 20)],
  ])('refuse : %s (FEED_INVALID)', (_label, bytes) => {
    expect(codeOf(() => parseEpss(bytes))).toBe('FEED_INVALID');
  });

  it('refuse une décompression au-delà du ratio maximal (bombe)', () => {
    const bomb = gzip(epssCsv(['CVE-2026-1000,0.1,0.2']) + '#'.repeat(5_000_000));
    expect(() => parseEpss(bomb)).toThrow(
      expect.objectContaining({ code: 'FEED_INVALID', message: expect.stringMatching(/décompression/) }),
    );
  });

  describe('nombre de lignes borné avant tout découpage', () => {
    /** gzip sans compression : le ratio de décompression ne protège de rien. */
    const stored = (text: string) => new Uint8Array(gzipSync(text, { level: 0 }));
    const header = `${EPSS_COMMENT}\ncve,epss,percentile\n`;

    it('admet au plus deux millions de scores', () => {
      expect(EPSS_MAX_ENTRIES).toBe(2_000_000);
    });

    it('refuse un CSV de lignes valides au-delà du maximum (FEED_INVALID)', () => {
      const rows = 'CVE-2026-1000,0.1,0.2\n'.repeat(EPSS_MAX_ENTRIES + 1);
      expect(() => parseEpss(stored(header + rows))).toThrow(
        expect.objectContaining({ code: 'FEED_INVALID', message: expect.stringMatching(/trop de lignes/) }),
      );
    });

    it('refuse un score de trop même sans saut de ligne final (FEED_INVALID)', () => {
      const rows = 'CVE-2026-1000,0.1,0.2\n'.repeat(EPSS_MAX_ENTRIES) + 'CVE-2026-1001,0.1,0.2';
      expect(() => parseEpss(stored(header + rows))).toThrow(expect.objectContaining({ code: 'FEED_INVALID' }));
    });

    it('refuse un fichier de lignes vides sans les découper (FEED_INVALID)', () => {
      expect(() => parseEpss(stored('\n'.repeat(EPSS_MAX_ENTRIES + 10)))).toThrow(
        expect.objectContaining({ code: 'FEED_INVALID', message: expect.stringMatching(/trop de lignes/) }),
      );
    });

    it('reste sous un budget mémoire : aucun tableau de lignes n est construit', () => {
      const bytes = stored(header + 'ab\n'.repeat(EPSS_MAX_ENTRIES + 100));
      const before = process.memoryUsage().heapUsed;
      expect(() => parseEpss(bytes)).toThrow(expect.objectContaining({ code: 'FEED_INVALID' }));
      expect(process.memoryUsage().heapUsed - before).toBeLessThan(32 * 1024 * 1024);
    });
  });
});
