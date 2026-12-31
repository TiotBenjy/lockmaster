import { describe, expect, it } from 'vitest';
import { parseDbStatus, parseScanOutput } from '#scan/grype-output.js';
import { grypeOutput } from '#test/helpers/fake-grype.js';

// Lecture de sorties réelles de Grype 0.120.1 (test/fixtures/scan/README.md), puis de sorties altérées.

const DEBIAN = { id: 'debian-12', grypeName: 'debian', version: '12' };
const ROCKY = { id: 'rocky-9', grypeName: 'rockylinux', version: '9' };
const DEBIAN_9 = { id: 'debian-9', grypeName: 'debian', version: '9' };
const AMAZON_2 = { id: 'amzn-2', grypeName: 'amazonlinux', version: '2' };
const ALPINE = { id: 'alpine-3.20', grypeName: 'alpine', version: '3.20' };

interface Vulnerability {
  id?: unknown;
  severity?: unknown;
  cvss?: unknown;
  fix?: unknown;
}
interface Match {
  vulnerability: Vulnerability;
  relatedVulnerabilities: unknown[];
}
interface Output {
  alertsByPackage?: unknown;
  ignoredMatches?: unknown;
  matches?: Match[] | null;
  descriptor: { name: string; db: { status: { built?: string; valid: boolean } } };
}

/** Sortie réelle modifiée par le test. */
function altered(change: (output: Output, vulnerability: Vulnerability, match: Match) => void): string {
  const output = JSON.parse(grypeOutput('deb')) as Output;
  const match = output.matches![0]!;
  change(output, match.vulnerability, match);
  return JSON.stringify(output);
}

function codeOf(action: () => unknown): string {
  try {
    action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? (error as Error).message;
  }
}

const scanCode = (output: string, distro = DEBIAN) => codeOf(() => parseScanOutput(output, distro));
const firstFinding = (output: string) => parseScanOutput(output, DEBIAN).findings[0];

describe('sortie d analyse réelle', () => {
  it('lit un paquet Debian', () => {
    const fixed = { fixState: 'fixed' };
    expect(parseScanOutput(grypeOutput('deb'), DEBIAN)).toEqual({
      scannerVersion: '0.120.1',
      database: { schemaVersion: 'v6.1.11', builtAt: new Date('2026-12-30T06:20:26Z') },
      distroEndOfLife: false,
      findings: [
        { vulnId: 'CVE-2023-3446', severity: 'medium', cvss: 5.3, ...fixed, fixVersions: ['3.0.10-1~deb12u1'] },
        { vulnId: 'CVE-2023-5363', severity: 'high', cvss: 7.5, ...fixed, fixVersions: ['3.0.11-1~deb12u2'] },
      ],
    });
  });

  it('garde la sévérité de la distribution et le CVSS le plus haut, NVD compris (RPM)', () => {
    const { findings } = parseScanOutput(grypeOutput('rpm'), ROCKY);
    expect(findings.find(({ vulnId }) => vulnId === 'CVE-2024-5535')).toMatchObject({ severity: 'low', cvss: 9.1 });
  });

  it('lit un paquet Alpine et une analyse sans résultat', () => {
    const { findings } = parseScanOutput(grypeOutput('apk'), ALPINE);
    expect(findings.map(({ vulnId }) => vulnId)).toEqual(['CVE-2024-4741']);
    expect(parseScanOutput(grypeOutput('empty'), DEBIAN).findings).toEqual([]);
  });
});

describe('distribution en fin de vie', () => {
  it.each([
    ['alpine-3.20', 'apk', ALPINE, 1],
    ['amzn-2', 'eol-rpm', AMAZON_2, 1],
    ['debian-9, sans correspondance', 'eol-empty', DEBIAN_9, 0],
  ] as const)('est signalée (%s)', (_label, name, distro, count) => {
    const report = parseScanOutput(grypeOutput(name), distro);
    expect(report.distroEndOfLife).toBe(true);
    expect(report.findings).toHaveLength(count);
  });

  it('n est pas signalée sans alerte', () => {
    expect(parseScanOutput(grypeOutput('empty'), DEBIAN).distroEndOfLife).toBe(false);
  });
});

describe('sortie d analyse refusée (fail closed)', () => {
  it('refuse des correspondances écartées par Grype : jamais une liste vide (GRYPE_MATCHES_IGNORED)', () => {
    expect(scanCode(grypeOutput('ignored'))).toBe('GRYPE_MATCHES_IGNORED');
  });

  it('refuse une analyse sans distribution : Grype n a rien pu chercher (GRYPE_DISTRO_MISMATCH)', () => {
    expect(scanCode(grypeOutput('no-distro'))).toBe('GRYPE_DISTRO_MISMATCH');
  });

  it('refuse une autre distribution ou une autre version', () => {
    expect(scanCode(grypeOutput('empty'), { ...DEBIAN, version: '13' })).toBe('GRYPE_DISTRO_MISMATCH');
    expect(scanCode(grypeOutput('empty'), { ...DEBIAN, grypeName: 'ubuntu' })).toBe('GRYPE_DISTRO_MISMATCH');
  });

  const cvss = [{ version: '3.1', metrics: { baseScore: 11 } }];
  it.each([
    ['vide', ''],
    ['tronquée', grypeOutput('deb').slice(0, 500)],
    ['d un autre JSON', '{}'],
    ['sans liste', altered((output) => delete output.matches)],
    ['à liste nulle', altered((output) => Object.assign(output, { matches: null }))],
    ['sans identifiant', altered((_output, vulnerability) => delete vulnerability.id)],
    ['à identifiant illisible', altered((_output, vulnerability) => Object.assign(vulnerability, { id: 'CVE 1\n' }))],
    ['à sévérité inconnue', altered((_output, vulnerability) => Object.assign(vulnerability, { severity: 'Urgent' }))],
    ['à correctif inconnu', altered((_output, vulnerability) => Object.assign(vulnerability, { fix: { state: 'x' } }))],
    ['à CVSS hors échelle', altered((_output, vulnerability) => Object.assign(vulnerability, { cvss }))],
    ['d un autre outil', altered((output) => Object.assign(output.descriptor, { name: 'autre' }))],
    [
      'à alerte inconnue',
      altered((output) => Object.assign(output, { alertsByPackage: [{ alerts: [{ type: 'x' }] }] })),
    ],
    ['à alertes illisibles', altered((output) => Object.assign(output, { alertsByPackage: [{}] }))],
    ['à exclusions illisibles', altered((output) => Object.assign(output, { ignoredMatches: 'x' }))],
    ['à base non valide', altered((output) => Object.assign(output.descriptor.db.status, { valid: false }))],
    ['à base sans date', altered((output) => delete output.descriptor.db.status.built)],
  ])('refuse une sortie %s (GRYPE_BAD_OUTPUT)', (_label, output) => {
    expect(scanCode(output)).toBe('GRYPE_BAD_OUTPUT');
  });
});

describe('valeurs dérivées', () => {
  it('prend « unknown » pour une sévérité ou un état de correctif absents', () => {
    const output = altered((_output, vulnerability) => {
      delete vulnerability.severity;
      vulnerability.fix = { versions: null, state: '' };
    });
    expect(firstFinding(output)).toMatchObject({ severity: 'unknown', fixState: 'unknown', fixVersions: [] });
  });

  it('n utilise un score CVSS 2 qu en l absence de score plus récent', () => {
    const withScores = (...scores: [string, number][]) =>
      altered((_output, vulnerability, match) => {
        vulnerability.cvss = scores.map(([version, baseScore]) => ({ version, metrics: { baseScore } }));
        match.relatedVulnerabilities = [];
      });
    expect(firstFinding(withScores(['2.0', 10], ['3.1', 7.3], ['4.0', 6.9]))?.cvss).toBe(7.3);
    expect(firstFinding(withScores(['2.0', 10]))?.cvss).toBe(10);
    expect(firstFinding(withScores())?.cvss).toBeNull();
  });

  it('fusionne deux lignes de la même vulnérabilité en gardant le plus sévère', () => {
    const output = altered((document, _vulnerability, match) => {
      const other = structuredClone(match);
      Object.assign(other.vulnerability, { severity: 'Critical', fix: { versions: ['9.9'], state: 'not-fixed' } });
      document.matches = [match, other];
    });
    expect(parseScanOutput(output, DEBIAN).findings).toEqual([
      {
        vulnId: 'CVE-2023-3446',
        severity: 'critical',
        cvss: 5.3,
        fixState: 'fixed',
        fixVersions: ['3.0.10-1~deb12u1', '9.9'],
      },
    ]);
  });
});

describe('état de la base', () => {
  it('lit la sortie réelle de « db status »', () => {
    expect(parseDbStatus(grypeOutput('db-status'))).toEqual({
      schemaVersion: 'v6.1.11',
      builtAt: new Date('2026-12-30T06:20:26Z'),
    });
  });

  it.each(['', '{}', '{"schemaVersion":"","path":"/db","valid":false,"error":"database does not exist"}'])(
    'refuse %j (GRYPE_BAD_OUTPUT)',
    (output) => {
      expect(codeOf(() => parseDbStatus(output))).toBe('GRYPE_BAD_OUTPUT');
    },
  );
});
