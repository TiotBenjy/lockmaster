// Pipeline de sécurité de bout en bout (docs/09 M4) : `serve` avec le vrai clamd et le vrai Grype, paquets
// envoyés par l'API. Un paquet dont un flux interne contient le fichier EICAR est rejeté pour malware et
// n'atteint jamais la cible. Un paquet dont le SBOM porte une CVE connue passe en revue ; son déposant ne
// peut pas l'approuver (4 yeux), un second compte l'approuve avec justification, il est publié, nginx le sert
// et apt l'installe. La CVE est ancienne et close, et la source choisie n'a aucune CVE critique
// (REVIEW_SAMPLE, test/helpers/vuln-samples.ts) : revue et non blocage, quelle que soit la base du jour tant
// qu'aucune CVE critique corrigeable n'y apparaît pour elle (le message d'échec montre alors la décision).

import { readdirSync, readFileSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { readKey } from 'openpgp';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildDeb } from '#test/fixtures/builders/deb.js';
import { eicar } from '#test/helpers/malware-samples.js';
import { waitFor } from '#test/helpers/upload-install.js';
import { REVIEW_SAMPLE } from '#test/helpers/vuln-samples.js';
import { startAptClient } from '../support/apt-client.js';
import type { AptClient } from '../support/apt-client.types.js';
import { startLockmasterInstance } from '../support/lockmaster-instance.js';
import type { LockmasterInstance } from '../support/lockmaster-instance.types.js';
import { startRepoServer } from '../support/repo-server.js';
import type { RepoServer } from '../support/repo-server.types.js';

const SETUP_TIMEOUT = 540_000;
const REPO = 'interne';
const REASON = 'CVE relue : paquet de test interne, risque accepté pour ce parcours';
const { vulnId, sourceName, version: VULNERABLE_VERSION } = REVIEW_SAMPLE;
const VULNERABLE_NAME = 'acme-pager';

let lockmaster: LockmasterInstance;
let server: RepoServer;
let client: AptClient | undefined;

function control(name: string, version: string, source: string) {
  return {
    Package: name,
    Source: source,
    Version: version,
    Architecture: 'all',
    Maintainer: 'Equipe Test <test@example.org>',
    'Installed-Size': '1',
    Description: 'paquet de test du pipeline de sécurité',
  };
}

/** Fichier EICAR dans le data.tar compressé : seule l'analyse du flux décompressé le voit (SEC-01). */
function eicarDeb(): Uint8Array {
  return buildDeb({
    control: control('acme-eicar', '1.0-1', 'acme-eicar'),
    dataFiles: [{ path: './usr/share/acme-eicar/eicar.com', data: eicar() }],
    dataCompression: 'gzip',
  });
}

/** Paquet binaire interne construit depuis la source vulnérable : Grype le rapproche par sa source. */
function vulnerableDeb(): Uint8Array {
  const source = `${sourceName} (${VULNERABLE_VERSION})`;
  return buildDeb({ control: control(VULNERABLE_NAME, VULNERABLE_VERSION, source) });
}

/** Tous les fichiers de la cible, chemins relatifs, liens de génération compris. */
function targetFiles(): string[] {
  const entries = readdirSync(lockmaster.targetRoot, { recursive: true, withFileTypes: true });
  return entries.map((entry) => join(entry.parentPath, entry.name));
}

/** Index Packages de la génération servie du canal stable, concaténés ; vide si rien n'est publié. */
function servedPackagesIndexes(): string {
  const suite = join(lockmaster.targetRoot, 'public', 'apt', REPO, 'dists', 'stable');
  let generation: string;
  try {
    generation = realpathSync(suite);
  } catch {
    return '';
  }
  const entries = readdirSync(generation, { recursive: true, withFileTypes: true });
  const indexes = entries.filter((entry) => entry.isFile() && entry.name === 'Packages');
  return indexes.map((entry) => readFileSync(join(entry.parentPath, entry.name), 'utf8')).join('\n');
}

async function errorCode(response: Response): Promise<string | undefined> {
  const body = (await response.json()) as { error?: { code?: string } };
  return body.error?.code;
}

beforeAll(async () => {
  lockmaster = await startLockmasterInstance(REPO);
  server = await startRepoServer({ root: lockmaster.targetRoot });
  lockmaster.serveTargetThrough(server.url);
  await lockmaster.startServe();
}, SETUP_TIMEOUT);

afterAll(async () => {
  await client?.stop();
  await lockmaster?.stopServe();
  await server?.stop();
  await lockmaster?.close();
}, SETUP_TIMEOUT);

describe('fichier EICAR dans un flux interne', () => {
  let packageId: string;

  it(
    'rejette le paquet pour malware, sans recours possible',
    async () => {
      const bytes = eicarDeb();
      expect(Buffer.from(bytes).includes(Buffer.from(eicar()))).toBe(false);
      const uploaded = await lockmaster.upload(bytes);
      packageId = uploaded.id;
      expect(uploaded.state).toBe('received');
      expect(await lockmaster.waitForDecision(packageId)).toBe('rejected');
      expect(lockmaster.packageRecord(packageId)).toMatchObject({ state: 'rejected', rejection: 'malware' });
      const clamav = lockmaster.scanRunsOf(packageId).filter((run) => run.scanner === 'clamav');
      expect(clamav.map((run) => run.status)).toEqual(['fail']);
      // Un rejet pour malware ne se lève pas, même par un relecteur.
      const lift = await lockmaster.decide(lockmaster.reviewerToken, packageId, 'allow', REASON);
      expect(lift.status).toBe(409);
      expect(await errorCode(lift)).toBe('REVIEW_NOT_DECIDABLE');
    },
    SETUP_TIMEOUT,
  );

  it('audite la réception et le rejet', () => {
    const audit = lockmaster.auditOf(packageId);
    expect(audit[0]).toMatchObject({ action: 'pkg.upload', details: { name: 'acme-eicar', state: 'received' } });
    const last = audit.at(-1);
    expect(last).toMatchObject({
      action: 'pkg.state',
      actor: 'system',
      details: { event: 'malware_found', to: 'rejected', rejection: 'malware' },
    });
  });

  it('ne publie jamais le paquet rejeté', () => {
    expect(targetFiles().filter((path) => path.includes('acme-eicar'))).toEqual([]);
    expect(servedPackagesIndexes()).not.toContain('acme-eicar');
  });
});

describe('paquet vulnérable : revue, 4 yeux, publication', () => {
  let packageId: string;

  it(
    'met en revue le paquet dont Grype trouve la CVE connue',
    async () => {
      const uploaded = await lockmaster.upload(vulnerableDeb());
      packageId = uploaded.id;
      const state = await lockmaster.waitForDecision(packageId);
      const diagnostic = JSON.stringify({
        decisions: lockmaster.decisionsOf(packageId),
        runs: lockmaster.scanRunsOf(packageId),
      });
      expect(state, diagnostic).toBe('pending_review');
      const queue = await lockmaster.reviewQueue(lockmaster.reviewerToken);
      const item = queue.find((candidate) => candidate.id === packageId);
      expect(item?.findings.map((finding) => finding.vulnId)).toContain(vulnId);
      const rulesOnVuln = (item?.rules ?? []).filter((rule) => rule.vulnIds.includes(vulnId));
      expect(rulesOnVuln.length, JSON.stringify(item?.rules)).toBeGreaterThan(0);
    },
    SETUP_TIMEOUT,
  );

  it('refuse l approbation du déposant (REVIEW_FOUR_EYES)', async () => {
    const response = await lockmaster.decide(lockmaster.uploaderToken, packageId, 'allow', REASON);
    expect(response.status).toBe(403);
    expect(await errorCode(response)).toBe('REVIEW_FOUR_EYES');
    expect(lockmaster.packageRecord(packageId)?.state).toBe('pending_review');
    expect(lockmaster.decisionsOf(packageId).filter((decision) => decision.source === 'human')).toEqual([]);
    expect(servedPackagesIndexes()).not.toContain(VULNERABLE_NAME);
  });

  it(
    'publie le paquet approuvé par un second compte ; nginx le sert et apt l installe',
    async () => {
      const response = await lockmaster.decide(lockmaster.reviewerToken, packageId, 'allow', REASON);
      expect(response.status, await response.clone().text()).toBe(200);
      expect(await response.json()).toMatchObject({ state: 'approved', channel: 'stable' });
      await waitFor(() => servedPackagesIndexes().includes(`Package: ${VULNERABLE_NAME}\n`), 60_000);
      expect(servedPackagesIndexes()).toContain(`Version: ${VULNERABLE_VERSION}\n`);
      // La génération qui publie le paquet approuvé n'entraîne pas le paquet rejeté pour malware.
      expect(targetFiles().filter((path) => path.includes('acme-eicar'))).toEqual([]);
      expect(servedPackagesIndexes()).not.toContain('acme-eicar');

      const keyring = (await readKey({ armoredKey: lockmaster.publicKey })).write();
      client = await startAptClient({
        distribution: 'DEBIAN_12',
        network: server.network,
        repositoryUrl: `${server.url}/apt/${REPO}`,
        suite: 'stable',
        keyring,
        caPath: server.caPath,
      });
      const update = await client.update();
      expect(update.exitCode, update.output).toBe(0);
      const install = await client.install(VULNERABLE_NAME);
      expect(install.exitCode, install.output).toBe(0);
      expect(await client.installedVersion(VULNERABLE_NAME)).toBe(VULNERABLE_VERSION);
    },
    SETUP_TIMEOUT,
  );

  it('enregistre et audite les deux décisions : politique puis relecteur', () => {
    const uploadedBy = lockmaster.packageRecord(packageId)?.uploadedBy;
    const decisions = lockmaster.decisionsOf(packageId);
    expect(decisions.map(({ source, verdict }) => ({ source, verdict }))).toEqual([
      { source: 'policy', verdict: 'review' },
      { source: 'human', verdict: 'allow' },
    ]);
    const human = decisions[1];
    expect(human?.reason).toBe(REASON);
    expect(human?.actor).toEqual(expect.any(String));
    expect(human?.actor).not.toBe(uploadedBy);

    const audit = lockmaster.auditOf(packageId);
    const uploadActor = audit.find((entry) => entry.action === 'pkg.upload')?.actor;
    const review = audit.find((entry) => entry.details['event'] === 'policy_review');
    expect(review).toMatchObject({ actor: 'system', details: { to: 'pending_review', verdict: 'review' } });
    const approval = audit.find((entry) => entry.details['event'] === 'human_allow');
    expect(approval).toMatchObject({ details: { to: 'approved', verdict: 'allow', channel: 'stable' } });
    expect(approval?.actor).toMatch(/^token:/);
    expect(approval?.actor).not.toBe(uploadActor);
  });
});
