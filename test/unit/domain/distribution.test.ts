import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { supportedDistro, supportedDistroNames } from '#domain/distribution.js';

// Distributions couvertes par l'analyse CVE (docs/04 §2.4) : liste fermée par format, partagée par la
// création de dépôt et le SBOM. Grype sort à 0 sans résultat pour une distribution qu'il ne connaît pas.

describe('supportedDistro', () => {
  it.each([
    ['deb', 'debian-12', 'debian', '12'],
    ['deb', 'ubuntu-24.04', 'ubuntu', '24.04'],
    ['rpm', 'rocky-9', 'rockylinux', '9'],
    ['rpm', 'almalinux-9.4', 'almalinux', '9.4'],
    ['rpm', 'rhel-9', 'redhat', '9'],
    ['rpm', 'amzn-2023', 'amazonlinux', '2023'],
    ['apk', 'alpine-3.20', 'alpine', '3.20'],
  ] as const)('accepte %s sur %s', (format, id, grypeName, version) => {
    expect(supportedDistro(format, id)).toEqual({ id, grypeName, version });
  });

  it.each([
    ['deb', 'debian-sid'],
    ['deb', 'debian'],
    ['deb', 'ubuntu-devel'],
    ['deb', 'rocky-9'],
    ['rpm', 'centos-stream-9'],
    ['rpm', 'opensuse-leap-15.6'],
    ['rpm', 'sles-15'],
    ['rpm', 'debian-12'],
    ['apk', 'alpine-edge'],
    ['apk', 'debian-12'],
    ['deb', 'constructor-1'],
    ['deb', 'debian-1.2.3.4'],
    ['deb', 'debian-012'],
    ['deb', 'debian-0'],
    ['deb', 'debian-12\n'],
    ['deb', ' debian-12'],
  ] as const)('refuse %s sur %s', (format, id) => {
    expect(supportedDistro(format, id)).toBeUndefined();
  });

  it('rend un identifiant recopiable tel quel dans le purl et dans --distro', () => {
    const formats = fc.constantFrom('deb' as const, 'rpm' as const, 'apk' as const);
    fc.assert(
      fc.property(formats, fc.string({ maxLength: 40 }), (format, id) => {
        const distro = supportedDistro(format, id);
        if (distro === undefined) return;
        expect(encodeURIComponent(distro.id)).toBe(distro.id);
        expect(distro.id.startsWith('-')).toBe(false);
      }),
    );
  });

  it('donne la liste des noms acceptés par format, pour les messages', () => {
    expect(supportedDistroNames('deb')).toEqual(['debian', 'ubuntu']);
    expect(supportedDistroNames('apk')).toEqual(['alpine']);
    expect(supportedDistroNames('rpm')).toContain('rocky');
  });
});
