import { z } from 'zod';
import { LockmasterError } from '#domain/errors.js';
import type { SbomDistro } from './sbom.types.js';
import type { VulnDatabase, VulnFinding, VulnFixState, VulnReport, VulnSeverity } from './types.js';

// Lecture des sorties JSON de Grype (docs/04 §2.4), relevées sur la version épinglée. Seuls les champs
// utilisés sont décrits, et ils le sont strictement : une valeur inconnue fait échouer l'analyse au lieu
// d'être ignorée, car une vulnérabilité mal lue serait une vulnérabilité perdue.

/** Du moins grave au plus grave ; `unknown` en tête, une sévérité connue l'emporte. */
const SEVERITIES = ['unknown', 'negligible', 'low', 'medium', 'high', 'critical'] as const;

const badOutput = (reason: string) => new LockmasterError('GRYPE_BAD_OUTPUT', `sortie de Grype illisible (${reason})`);

const lowerCase = (value: string): string => value.toLowerCase();

const cvssSchema = z.object({
  version: z.string().regex(/^\d\.\d$/),
  metrics: z.object({ baseScore: z.number().min(0).max(10) }),
});
/** Go écrit `null` pour une liste vide. */
const cvssList = z.array(cvssSchema).nullish();

const matchSchema = z.object({
  vulnerability: z.object({
    id: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/),
    severity: z.string().default('unknown').transform(lowerCase).pipe(z.enum(SEVERITIES)),
    cvss: cvssList,
    fix: z.object({
      versions: z.array(z.string().min(1).max(256)).nullish(),
      state: z.enum(['fixed', 'not-fixed', 'wont-fix', 'unknown', '']),
    }),
  }),
  relatedVulnerabilities: z.array(z.object({ cvss: cvssList })).nullish(),
});

/**
 * Version du schéma de la base (`v6.1.11`) : chiffres et points seulement, pour qu'elle ne puisse pas
 * imiter la date de construction enregistrée à côté d'elle dans `feed_state`.
 */
const SCHEMA_VERSION = /^v?[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}$/;

const databaseSchema = z.object({
  schemaVersion: z.string().regex(SCHEMA_VERSION),
  built: z.iso.datetime({ offset: true }),
  valid: z.literal(true),
});

/** Seul type d'alerte de la version épinglée ; un autre fait échouer l'analyse au lieu d'être perdu. */
const packageAlertsSchema = z.object({ alerts: z.array(z.object({ type: z.literal('distro-eol') })) });

const scanSchema = z.object({
  matches: z.array(matchSchema),
  ignoredMatches: z.array(z.unknown()).nullish(),
  alertsByPackage: z.array(packageAlertsSchema).nullish(),
  distro: z.object({ name: z.string(), version: z.string() }),
  descriptor: z.object({
    name: z.literal('grype'),
    version: z.string().min(1).max(64),
    db: z.object({ status: databaseSchema }),
  }),
});

type Match = z.output<typeof matchSchema>;
type CvssScore = z.output<typeof cvssSchema>;

/** Lit une analyse et vérifie qu'elle porte bien sur la distribution attendue. */
export function parseScanOutput(output: string, expected: SbomDistro): VulnReport {
  const { matches, ignoredMatches, alertsByPackage, distro, descriptor } = parseWith(scanSchema, output);
  // Grype rend ici la distribution du paquet qu'il a lu : vide si le paquet ou son purl a été ignoré,
  // auquel cas il sort à 0 sans aucun résultat.
  if (distro.name !== expected.grypeName || distro.version !== expected.version) {
    throw new LockmasterError('GRYPE_DISTRO_MISMATCH', "Grype n'a pas analysé le paquet pour sa distribution");
  }
  // Les règles d'exclusion intégrées sont coupées (grype-process.ts) : une exclusion vient d'une configuration
  // étrangère ou d'un changement de version, et cacherait des vulnérabilités.
  const ignoredCount = ignoredMatches?.length ?? 0;
  if (ignoredCount > 0) {
    throw new LockmasterError('GRYPE_MATCHES_IGNORED', `Grype a écarté ${ignoredCount} correspondance(s)`);
  }
  return {
    scannerVersion: descriptor.version,
    database: toDatabase(descriptor.db.status),
    distroEndOfLife: (alertsByPackage ?? []).some(({ alerts }) => alerts.length > 0),
    findings: mergeById(matches.map(toFinding)),
  };
}

/** Lit l'état de la base (`grype db status -o json`). */
export function parseDbStatus(output: string): VulnDatabase {
  return toDatabase(parseWith(databaseSchema, output));
}

/** Le détail de zod n'est pas repris : il citerait des valeurs de la sortie, pas seulement leur emplacement. */
function parseWith<T>(schema: z.ZodType<T>, output: string): T {
  let json: unknown;
  try {
    json = JSON.parse(output);
  } catch {
    throw badOutput('JSON invalide');
  }
  const result = schema.safeParse(json);
  if (result.success) return result.data;
  throw badOutput(`champ inattendu : ${result.error.issues[0]?.path.join('.') || 'racine'}`);
}

function toDatabase(status: z.output<typeof databaseSchema>): VulnDatabase {
  return { schemaVersion: status.schemaVersion, builtAt: new Date(status.built) };
}

function toFinding({ vulnerability, relatedVulnerabilities }: Match): VulnFinding {
  const related = (relatedVulnerabilities ?? []).flatMap(({ cvss }) => cvss ?? []);
  return {
    vulnId: vulnerability.id,
    severity: vulnerability.severity,
    cvss: highestScore([...(vulnerability.cvss ?? []), ...related]),
    fixState: vulnerability.fix.state === '' ? 'unknown' : vulnerability.fix.state,
    fixVersions: vulnerability.fix.versions ?? [],
  };
}

/** Score le plus haut ; CVSS 2, dont l'échelle diffère, ne compte qu'en l'absence de score plus récent. */
function highestScore(scores: readonly CvssScore[]): number | null {
  const recent = scores.filter(({ version }) => !version.startsWith('2.'));
  const usable = recent.length > 0 ? recent : scores;
  if (usable.length === 0) return null;
  return usable.reduce((highest, { metrics }) => Math.max(highest, metrics.baseScore), 0);
}

/** Une ligne par vulnérabilité : plusieurs avis peuvent citer la même CVE. */
function mergeById(findings: readonly VulnFinding[]): VulnFinding[] {
  const merged = new Map<string, VulnFinding>();
  for (const finding of findings) {
    const known = merged.get(finding.vulnId);
    merged.set(finding.vulnId, known === undefined ? finding : mergeFindings(known, finding));
  }
  return [...merged.values()];
}

function mergeFindings(a: VulnFinding, b: VulnFinding): VulnFinding {
  return {
    vulnId: a.vulnId,
    severity: mostSevere(a.severity, b.severity),
    cvss: highestOrNull(a.cvss, b.cvss),
    fixState: mergeFixStates(a.fixState, b.fixState),
    fixVersions: [...new Set([...a.fixVersions, ...b.fixVersions])],
  };
}

function mostSevere(a: VulnSeverity, b: VulnSeverity): VulnSeverity {
  return SEVERITIES.indexOf(a) >= SEVERITIES.indexOf(b) ? a : b;
}

function highestOrNull(a: number | null, b: number | null): number | null {
  if (a === null) return b;
  if (b === null) return a;
  return Math.max(a, b);
}

/** Un correctif connu l'emporte : c'est lui qui rend la politique plus sévère (`fix_available`). */
function mergeFixStates(a: VulnFixState, b: VulnFixState): VulnFixState {
  if (a === 'fixed' || b === 'fixed') return 'fixed';
  return a === 'unknown' ? b : a;
}
