import { createReadStream } from 'node:fs';
import type { Db } from '#db/connection.js';
import { vulnEnrichment } from '#db/repos/policy-inputs.js';
import type { VulnEnrichment } from '#db/repos/policy-inputs.types.js';
import { LockmasterError } from '#domain/errors.js';
import type { ParsedPackage } from '#domain/package.js';
import type { PolicyFinding } from '#domain/policy.types.js';
import { buildSbom } from '#scan/sbom.js';
import type { MalwareScanner, VulnFinding, VulnScanner } from '#scan/types.js';
import type { AnalysisTarget, PackageAnalyzer } from './sandbox/types.js';
import type { ClamavOutcome, EnrichedFinding, GrypeOutcome, StreamVerdict } from './scan-steps.types.js';

// Étapes d'analyse du pipeline (docs/04 §2.3, §2.4). ClamAV n'ouvre ni les .deb ni les .rpm (SEC-01) : le
// fichier reçu PUIS chaque flux interne décompressé par l'analyseur passent chacun dans leur propre session
// clamd. Un seul FOUND suffit ; « propre » exige que tous les flux aient été lus en entier et déclarés propres.
// Toute autre issue lève une erreur : le paquet passe en `error`, jamais en « propre » (invariant 1).

export const RAW_STREAM = 'raw';

export interface ClamavStepDeps {
  readonly analyzer: PackageAnalyzer;
  readonly malware: MalwareScanner;
  /** Vrai une fois la sonde de limites de clamd réussie (docs/04 §2.3) ; sinon aucun paquet n'est analysé. */
  readonly clamavReady: () => boolean;
}

async function signatureVersionOf(malware: MalwareScanner, signal?: AbortSignal): Promise<string | null> {
  try {
    const version = await malware.signatureVersion(signal);
    return `${version.engine}/${version.databaseVersion}`;
  } catch {
    // Version illisible (base de test sans version) : notée absente ; l'âge de la base relève de la santé.
    return null;
  }
}

export async function clamavStep(
  deps: ClamavStepDeps,
  target: AnalysisTarget,
  signal?: AbortSignal,
): Promise<ClamavOutcome> {
  if (!deps.clamavReady()) {
    throw new LockmasterError('CLAMAV_LIMITS_UNVERIFIED', 'limites de clamd non vérifiées : analyse refusée');
  }
  const signatureVersion = await signatureVersionOf(deps.malware, signal);
  const streams: StreamVerdict[] = [];
  const raw = await deps.malware.scan(createReadStream(target.path), signal);
  if (raw.status === 'found') {
    streams.push({ stream: RAW_STREAM, signature: raw.signature });
    return { kind: 'malware', streams, signature: raw.signature, stream: RAW_STREAM, signatureVersion };
  }
  streams.push({ stream: RAW_STREAM, signature: null });

  let found: StreamVerdict | undefined;
  const consume = async (name: string, data: AsyncIterable<Uint8Array>) => {
    const verdict = await deps.malware.scan(data, signal);
    const signature = verdict.status === 'found' ? verdict.signature : null;
    streams.push({ stream: name, signature });
    if (signature !== null) found ??= { stream: name, signature };
  };
  try {
    const options = signal === undefined ? {} : { signal };
    const inspection = await deps.analyzer.inspect(target, consume, options);
    if (found !== undefined) return malware(streams, found, signatureVersion);
    return { kind: 'clean', streams, inventory: inspection.inventory, signatureVersion };
  } catch (error) {
    // clamd a pu répondre FOUND avant la fin d'un flux et cesser de le lire : l'analyseur signale alors un
    // flux abandonné. Le verdict trouvé prime ; sans lui, l'erreur remonte (fail closed).
    if (found !== undefined) return malware(streams, found, signatureVersion);
    throw error;
  }
}

function malware(streams: StreamVerdict[], found: StreamVerdict, signatureVersion: string | null): ClamavOutcome {
  const signature = found.signature ?? 'inconnue';
  return { kind: 'malware', streams, signature, stream: found.stream, signatureVersion };
}

function fixAvailable(finding: VulnFinding): boolean | null {
  if (finding.fixState === 'fixed') return true;
  if (finding.fixState === 'unknown') return null;
  return false;
}

/** Faits de la politique : un flux non chargé ou un score absent restent inconnus (jamais « non »). */
export function enrichFinding(finding: VulnFinding, enrichment: VulnEnrichment | undefined): EnrichedFinding {
  const policy: PolicyFinding = {
    vulnId: finding.vulnId,
    severity: finding.severity,
    cvss: finding.cvss,
    epss: enrichment?.epss ?? null,
    epssPercentile: enrichment?.epssPercentile ?? null,
    inKev: enrichment === undefined ? null : enrichment.inKev,
    fixAvailable: fixAvailable(finding),
    publishedAt: null,
  };
  return { finding, policy };
}

export interface GrypeStepDeps {
  readonly db: Db;
  readonly vulns: VulnScanner;
}

/** Analyse CVE du SBOM construit depuis le paquet relu (jamais depuis le binaire), puis enrichissement. */
export async function grypeStep(
  deps: GrypeStepDeps,
  parsed: ParsedPackage,
  distro: string,
  signal?: AbortSignal,
): Promise<GrypeOutcome> {
  const report = await deps.vulns.scan(buildSbom(parsed, distro), signal);
  const enrichment = vulnEnrichment(
    deps.db,
    report.findings.map((finding) => finding.vulnId),
  );
  const findings = report.findings.map((finding) => enrichFinding(finding, enrichment.get(finding.vulnId)));
  return { report, findings };
}
