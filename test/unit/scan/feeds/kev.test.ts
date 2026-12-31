import { describe, expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import { parseKev } from '#scan/feeds/kev.js';
import { kevJson } from '#test/helpers/feeds.js';

const encode = (text: string) => new TextEncoder().encode(text);

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    if (error instanceof LockmasterError) return error.code;
    throw error;
  }
  throw new Error('aucune erreur levée');
}

describe('parseKev', () => {
  it('lit le catalogue et traduit knownRansomwareCampaignUse', () => {
    const catalog = parseKev(
      kevJson([
        { cveID: 'CVE-2021-44228', knownRansomwareCampaignUse: 'Known' },
        { cveID: 'CVE-2023-12345678', knownRansomwareCampaignUse: 'Unknown' },
        { cveID: 'CVE-2024-0001' },
      ]),
    );
    expect(catalog.catalogVersion).toBe('2026.12.30');
    expect(catalog.entries).toEqual([
      { cveId: 'CVE-2021-44228', dateAdded: '2026-01-02', dueDate: '2026-01-23', ransomware: true },
      { cveId: 'CVE-2023-12345678', dateAdded: '2026-01-02', dueDate: '2026-01-23', ransomware: false },
      { cveId: 'CVE-2024-0001', dateAdded: '2026-01-02', dueDate: '2026-01-23', ransomware: false },
    ]);
  });

  it('tolère les champs inconnus, au premier niveau comme dans une entrée', () => {
    const json = JSON.stringify({
      title: 'CISA Catalog',
      catalogVersion: '2026.12.30',
      dateReleased: '2026-12-30T15:00:00.000Z',
      count: 1,
      futureField: { a: 1 },
      vulnerabilities: [
        {
          cveID: 'CVE-2024-0001',
          vendorProject: 'v',
          product: 'p',
          vulnerabilityName: 'n',
          dateAdded: '2026-01-02',
          shortDescription: 'd',
          requiredAction: 'r',
          dueDate: '2026-01-23',
          forensicTriage: 'Yes',
          cwes: ['CWE-79'],
        },
      ],
    });
    expect(parseKev(encode(json)).entries).toHaveLength(1);
  });

  it('garde une seule entrée par CVE', () => {
    const catalog = parseKev(kevJson([{ cveID: 'CVE-2024-0001' }, { cveID: 'CVE-2024-0001' }]));
    expect(catalog.entries).toHaveLength(1);
  });

  it.each([
    ['identifiant hors motif', kevJson([{ cveID: 'CVE-24-1' }])],
    ['identifiant en minuscules', kevJson([{ cveID: 'cve-2024-0001' }])],
    ['date mal formée', kevJson([{ cveID: 'CVE-2024-0001', dateAdded: '02/01/2026' }])],
    ['catalogue vide', kevJson([])],
    ['compte différent du nombre d entrées', kevJson([{ cveID: 'CVE-2024-0001' }], { count: 2 })],
    ['catalogVersion absent', kevJson([{ cveID: 'CVE-2024-0001' }], { catalogVersion: undefined })],
    ['catalogVersion avec caractère de contrôle', kevJson([{ cveID: 'CVE-2024-0001' }], { catalogVersion: 'a\nb' })],
    ['JSON illisible', encode('{"catalogVersion":')],
    ['UTF-8 invalide', new Uint8Array([0x7b, 0xff, 0x7d])],
    ['tableau au premier niveau', encode('[]')],
  ])('refuse : %s (FEED_INVALID)', (_label, bytes) => {
    expect(codeOf(() => parseKev(bytes))).toBe('FEED_INVALID');
  });
});
