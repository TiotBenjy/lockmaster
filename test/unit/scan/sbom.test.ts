import { describe, expect, it } from 'vitest';
import { buildSbom, sbomDistro } from '#scan/sbom.js';
import type { SbomPackage } from '#scan/sbom.types.js';

const DEB: SbomPackage = { format: 'deb', name: 'zlib1g', version: '1:1.2.13.dfsg-1', arch: 'amd64' };

const purlOf = (pkg: SbomPackage, distro: string) => buildSbom(pkg, distro).components[0].purl;

function codeOf(action: () => unknown): string {
  try {
    action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? (error as Error).message;
  }
}

describe('SBOM CycloneDX 1.5 (docs/04 §2.4)', () => {
  it('décrit un seul composant, sans date ni numéro aléatoire (déterministe)', () => {
    expect(buildSbom(DEB, 'debian-12')).toEqual({
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      version: 1,
      components: [
        {
          type: 'library',
          'bom-ref': 'package',
          name: 'zlib1g',
          version: '1:1.2.13.dfsg-1',
          purl: 'pkg:deb/debian/zlib1g@1%3A1.2.13.dfsg-1?arch=amd64&distro=debian-12',
        },
      ],
    });
  });

  it('nomme le paquet source Debian avec sa version', () => {
    const pkg = { ...DEB, name: 'libssl3', version: '3.0.9-1+b1', sourceName: 'openssl', sourceVersion: '3.0.9-1' };
    expect(purlOf(pkg, 'debian-12')).toBe(
      'pkg:deb/debian/libssl3@3.0.9-1%2Bb1?arch=amd64&distro=debian-12&upstream=openssl%403.0.9-1',
    );
  });

  it('sépare l epoch d un RPM et nomme son SOURCERPM', () => {
    const pkg: SbomPackage = {
      format: 'rpm',
      name: 'openssl-libs',
      version: '1:3.0.1-43.el9_0',
      arch: 'x86_64',
      sourceName: 'openssl',
      sourceVersion: '3.0.1-43.el9_0',
    };
    const [component] = buildSbom(pkg, 'rocky-9').components;
    expect(component.version).toBe('1:3.0.1-43.el9_0');
    expect(component.purl).toBe(
      'pkg:rpm/rocky/openssl-libs@3.0.1-43.el9_0?arch=x86_64&distro=rocky-9&epoch=1' +
        '&upstream=openssl-3.0.1-43.el9_0.src.rpm',
    );
  });

  it('n ajoute pas d epoch à un RPM qui n en a pas', () => {
    const pkg: SbomPackage = { format: 'rpm', name: 'sudo', version: '1.9.5p2-7.el9', arch: 'x86_64' };
    expect(purlOf(pkg, 'rocky-9')).toBe('pkg:rpm/rocky/sudo@1.9.5p2-7.el9?arch=x86_64&distro=rocky-9');
  });

  it('nomme l origine d un APK, sans version', () => {
    const pkg: SbomPackage = {
      format: 'apk',
      name: 'libcrypto3',
      version: '3.3.0-r1',
      arch: 'x86_64',
      sourceName: 'openssl',
      sourceVersion: '3.3.0-r1',
    };
    expect(purlOf(pkg, 'alpine-3.20')).toBe(
      'pkg:apk/alpine/libcrypto3@3.3.0-r1?arch=x86_64&distro=alpine-3.20&upstream=openssl',
    );
  });

  it('n indique pas de paquet source quand il porte le même nom', () => {
    const pkg = { ...DEB, sourceName: 'zlib1g', sourceVersion: '1:1.2.13.dfsg-1' };
    expect(purlOf(pkg, 'debian-12')).not.toContain('upstream');
  });

  it('échappe un champ qui voudrait ajouter un qualificatif ou changer de distribution', () => {
    const hostile = { ...DEB, name: 'a&distro=alpine-3.20', version: '1?distro=x#y', arch: 'amd64&distro=z' };
    expect(purlOf(hostile, 'debian-12')).toBe(
      'pkg:deb/debian/a%26distro%3Dalpine-3.20@1%3Fdistro%3Dx%23y?arch=amd64%26distro%3Dz&distro=debian-12',
    );
  });
});

describe('distribution du SBOM', () => {
  it.each([
    ['deb', 'debian-12', 'debian'],
    ['deb', 'debian-12.5', 'debian'],
    ['deb', 'ubuntu-22.04', 'ubuntu'],
    ['rpm', 'rocky-9', 'rockylinux'],
    ['rpm', 'almalinux-9', 'almalinux'],
    ['rpm', 'rhel-9', 'redhat'],
    ['rpm', 'centos-9', 'centos'],
    ['rpm', 'fedora-44', 'fedora'],
    ['rpm', 'ol-9', 'oraclelinux'],
    ['rpm', 'amzn-2023', 'amazonlinux'],
    ['apk', 'alpine-3.20', 'alpine'],
  ] as const)('accepte %s sur %s et la relit', (format, id, grypeName) => {
    const sbom = buildSbom({ ...DEB, format, version: '1.0-r1' }, id);
    expect(sbomDistro(sbom)).toEqual({ id, grypeName, version: id.slice(id.indexOf('-') + 1) });
  });

  // Vérifié avec Grype 0.120.1 : une distribution inconnue ou sans version sort à 0 sans résultat fiable.
  it.each([
    ['deb', 'foo-1'],
    ['deb', 'debian'],
    ['deb', 'debian-sid'],
    ['deb', 'debian-12-1'],
    ['deb', 'debian-12&x'],
    ['deb', 'constructor-1'],
    ['deb', 'rocky-9'],
    ['rpm', 'debian-12'],
    ['rpm', 'centos-stream-9'],
    ['apk', 'alpine-edge'],
  ] as const)('refuse %s sur %s (SBOM_DISTRO_UNSUPPORTED)', (format, distro) => {
    expect(codeOf(() => buildSbom({ ...DEB, format }, distro))).toBe('SBOM_DISTRO_UNSUPPORTED');
  });

  it.each([
    ['absente', 'pkg:deb/debian/zlib1g@1?arch=amd64'],
    ['double', 'pkg:deb/debian/zlib1g@1?distro=debian-12&distro=debian-99'],
    ['inconnue', 'pkg:deb/debian/zlib1g@1?distro=foo-1'],
    ['d un autre format', 'pkg:rpm/debian/zlib1g@1?distro=debian-12'],
    ['hors d un purl', 'zlib1g'],
  ])('refuse un SBOM relu dont la distribution est %s (SBOM_INVALID)', (_label, purl) => {
    const sbom = buildSbom(DEB, 'debian-12');
    expect(codeOf(() => sbomDistro({ ...sbom, components: [{ ...sbom.components[0], purl }] }))).toBe('SBOM_INVALID');
  });
});
