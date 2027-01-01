import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { GeneratedOpenPgpKey } from '#crypto/openpgp.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { saveEscalation } from '#db/repos/rematch.js';
import { requestResignature } from '#db/repos/resignature.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { FormatError } from '#formats/common/errors.js';
import type { ResignDeps } from '#pipeline/resign.types.js';
import { MAX_ANALYSIS_FAILURES } from '#pipeline/resign-failures.js';
import { RESIGN_JOB_KIND } from '#pipeline/resign-request.js';
import { decidePackage } from '#pipeline/review.js';
import { transitionPackage } from '#pipeline/transition.js';
import { PUBLISH_JOB_KIND } from '#publish/job.js';
import { retirePackage } from '#publish/retire.js';
import { FakeMalwareScanner } from '#test/fakes/malware-scanner.js';
import { InProcessAnalyzer } from '#test/fakes/package-analyzer.js';
import { generateRpmKey, ResignFixture } from '#test/helpers/resign.js';

// Job package.resign (docs/03 §3.4, docs/04 §2.5) : un RPM approuvé d'un dépôt en mode `resign` n'entre dans son canal
// qu'une fois re-signé, contrôlé et analysé. Pannes rejouées hors du canal, échecs définitifs en état final.

const REVIEWER = '01KDH0000000000000000000RV';

let key: GeneratedOpenPgpKey;
let fx: ResignFixture;
beforeAll(async () => {
  key = await generateRpmKey();
});
beforeEach(() => {
  fx = new ResignFixture(key);
});
afterEach(() => fx.close());

const unavailable = () => {
  throw new LockmasterError('SIGNER_UNAVAILABLE', 'panne');
};

/** Nouvelle aggravation vue par la ré-analyse après l'approbation, sans retrait (conduite `notify`). */
function escalate(id: string, at = fx.package(id).updatedAt + 1): void {
  const unaccepted = JSON.stringify([{ rule: 'critical', vulnId: 'CVE-2027-0001', verdict: 'block' }]);
  tx(fx.db, (t) => saveEscalation(t, { packageId: id, verdict: 'block', unaccepted, escalatedAt: at }));
}

function decide(id: string, verdict: 'allow' | 'block'): void {
  if (fx.db.prepare("SELECT 1 FROM account WHERE username = 'relecteur'").get() === undefined) {
    createLocalAccount(fx.db, {
      id: REVIEWER,
      username: 'relecteur',
      passwordHash: 'scrypt$x' as PasswordHash,
      now: 0,
    });
  }
  decidePackage(fx.deps(), {
    packageId: id,
    verdict,
    reason: 'relu en connaissance de la vulnérabilité',
    author: { accountId: REVIEWER, actor: REVIEWER, ip: null },
    now: Date.now() + 10,
  });
}

const reapprove = (id: string) => decide(id, 'allow');

const retire = (id: string) =>
  tx(fx.db, (t) =>
    retirePackage(t, fx.deps(), {
      packageId: id,
      cause: 'cve',
      actor: 'system',
      now: Date.now() + 5,
      decision: { verdict: 'block', reason: 'nouvelle CVE bloquante' },
    }),
  );

describe('admission d un RPM approuvé', () => {
  it('demande sa re-signature au lieu de l ajouter au canal', async () => {
    const { id, original } = await fx.approve();
    expect(fx.package(id).state).toBe('approved');
    expect(fx.published()).toEqual([]);
    expect(fx.jobs(PUBLISH_JOB_KIND)).toEqual([]);
    expect(fx.jobs(RESIGN_JOB_KIND)).toMatchObject([{ payload: { packageId: id }, dedupeKey: `resign:${id}` }]);
    expect(fx.resignature(id)).toMatchObject({ original, resigned: null, completedAt: null, lastError: null });
  });
});

describe('re-signature réussie', () => {
  it('publie l artefact re-signé, garde l original et son lien', async () => {
    const { id, original } = await fx.approve({ epoch: 1 });
    const before = fx.package(id);

    expect(await fx.runJob(id)).toBeNull();

    const after = fx.package(id);
    expect(after.artifact).not.toBe(original);
    expect(after).toEqual({ ...before, artifact: after.artifact });
    expect(fx.published()).toEqual([after.artifact]);
    expect(fx.jobs(PUBLISH_JOB_KIND)).toHaveLength(1);
    const artifact = fx.db.prepare('SELECT derived_from FROM artifact WHERE sha256 = ?').get(after.artifact);
    expect(artifact).toEqual({ derived_from: original });
    expect(await fx.blobs.has(original)).toBe(true);
    expect(await fx.blobs.has(after.artifact)).toBe(true);
    expect(fx.resignature(id)).toMatchObject({
      original,
      resigned: after.artifact,
      candidate: null,
      keyFingerprint: key.fingerprint,
      lastError: null,
    });
    expect(fx.audits('pkg.resign')).toEqual([
      { repo: 'interne', original, artifact: after.artifact, key: key.fingerprint },
    ]);
  });

  it('remplace la position de l en-tête, seule donnée d index qui change', async () => {
    const { id } = await fx.approve();
    const before = fx.metadata(id);
    await fx.runJob(id);
    const after = fx.metadata(id);
    const { headerRange: oldRange, archiveSize: _old, ...oldIndex } = before.index;
    const { headerRange: newRange, archiveSize: _new, ...newIndex } = after.index;
    expect(newIndex).toEqual(oldIndex);
    expect(after.control).toEqual(before.control);
    expect(newRange.end - newRange.start).toBe(oldRange.end - oldRange.start);
    const bytes = fx.blobs.source(fx.package(id).artifact, newRange.end);
    const magic = Buffer.from(await bytes.read(newRange.start, 3)).toString('hex');
    expect(magic).toBe('8eade8');
  });

  it('analyse l artefact lui-même, fichier entier et flux internes', async () => {
    const { id } = await fx.approve();
    await fx.runJob(id);
    const artifact = fx.package(id).artifact;
    const content: Buffer[] = [];
    for await (const chunk of fx.blobs.read(artifact)) content.push(Buffer.from(chunk));
    expect(fx.malware.scanned.some((stream) => Buffer.from(stream).equals(Buffer.concat(content)))).toBe(true);
    expect(fx.malware.scanned.length).toBeGreaterThan(1);
    const scan = fx.db.prepare("SELECT status, summary FROM scan_run WHERE scanner = 'clamav'").get();
    expect(scan).toMatchObject({ status: 'pass' });
    expect(JSON.parse((scan as { summary: string }).summary)).toMatchObject({ artifact });
  });

  it('un second passage ne refait rien', async () => {
    const { id } = await fx.approve();
    await fx.runJob(id);
    const { artifact } = fx.package(id);
    expect(await fx.runJob(id)).toBeNull();
    expect(fx.package(id).artifact).toBe(artifact);
    expect(fx.signer.signatures).toBe(1);
  });
});

describe('panne passagère', () => {
  it('garde le paquet hors du canal, visible, et le rejeu aboutit', async () => {
    const { id } = await fx.approve();
    fx.signer.before = unavailable;
    expect(await fx.runJob(id)).toBe('SIGNER_UNAVAILABLE');
    expect(await fx.runJob(id)).toBe('SIGNER_UNAVAILABLE');
    expect(fx.package(id).state).toBe('approved');
    expect(fx.published()).toEqual([]);
    expect(fx.resignature(id)).toMatchObject({ lastError: 'SIGNER_UNAVAILABLE', completedAt: null });
    const waiting = { event: 'resign.waiting', packageId: id, code: 'SIGNER_UNAVAILABLE' };
    expect(fx.logs.lines.filter((line) => line['event'] === 'resign.waiting')).toMatchObject([waiting, waiting]);
    // Audité une fois par panne, pas à chaque essai : les essais n'ont pas de plafond.
    expect(fx.audits('pkg.resign.failed')).toEqual([{ code: 'SIGNER_UNAVAILABLE', final: false }]);

    fx.signer.before = () => {};
    expect(await fx.runJob(id)).toBeNull();
    expect(fx.published()).toEqual([fx.package(id).artifact]);
    expect(fx.resignature(id)?.lastError).toBeNull();
  });

  it.each([
    ['antivirus non prêt', { clamavReady: () => false }, 'CLAMAV_LIMITS_UNVERIFIED'],
    ['disque plein', { disk: { freeBytes: async () => 0 } }, 'STORAGE_FULL'],
  ])('%s : rejoué, sans blob laissé', async (_case, patch, code) => {
    const { id, original } = await fx.approve();
    expect(await fx.runJob(id, patch)).toBe(code);
    expect(fx.package(id)).toMatchObject({ state: 'approved', artifact: original });
    expect(fx.published()).toEqual([]);
    expect(fx.resignature(id)?.candidate).toBeNull();
    expect(fx.blobs.count()).toBe(1);
  });

  it('disque plein ou signataire absent : ni inspection, ni signature, à chaque essai', async () => {
    const { id } = await fx.approve();
    let inspections = 0;
    const honest = new InProcessAnalyzer();
    const inspector: ResignDeps['inspector'] = {
      inspectRpm: (target) => {
        inspections++;
        return honest.inspectRpm(target);
      },
    };
    const disk = { freeBytes: async () => 0 };
    for (let attempt = 0; attempt < 3; attempt++) {
      expect(await fx.runJob(id, { inspector, disk })).toBe('STORAGE_FULL');
    }
    fx.signer.isReachable = false;
    expect(await fx.runJob(id, { inspector })).toBe('SIGNER_UNAVAILABLE');
    expect({ inspections, signatures: fx.signer.signatures }).toEqual({ inspections: 0, signatures: 0 });
  });

  it('disque rempli pendant l inspection : rien n est signé', async () => {
    const { id } = await fx.approve();
    const honest = new InProcessAnalyzer();
    let free = Number.MAX_SAFE_INTEGER;
    const inspector: ResignDeps['inspector'] = {
      inspectRpm: (target) => {
        free = 0;
        return honest.inspectRpm(target);
      },
    };
    expect(await fx.runJob(id, { inspector, disk: { freeBytes: async () => free } })).toBe('STORAGE_FULL');
    expect(fx.signer.signatures).toBe(0);
  });

  it.each([
    'SIGNER_KEY_PURPOSE',
    'SIGNER_CHECK_IDENTITY',
    'SIGNER_CHECK_DATE',
    'SIGNER_CHECK_INCONNU',
    'SIGNER_REQUEST_INVALID',
    'BLOB_TOO_LARGE',
    'FORMAT_ABORTED',
    'CODE_INCONNU',
  ])('%s n est pas dû au paquet : rejoué, puis publié', async (code) => {
    const { id } = await fx.approve();
    fx.signer.before = () => {
      if (code === 'FORMAT_ABORTED') throw new FormatError(code, 'interrompu');
      throw new LockmasterError(code, 'refus');
    };
    for (let attempt = 0; attempt < MAX_ANALYSIS_FAILURES + 1; attempt++) expect(await fx.runJob(id)).toBe(code);
    expect(fx.package(id).state).toBe('approved');
    fx.signer.before = () => {};
    expect(await fx.runJob(id)).toBeNull();
    expect(fx.published()).toHaveLength(1);
  });

  it('réponse du signataire qui n est pas une signature : rejouée', async () => {
    const { id } = await fx.approve();
    const signer = { ping: async () => true, signRpmHeader: async () => Buffer.alloc(0) };
    expect(await fx.runJob(id, { signer })).toBe('RESIGN_SIGNATURE_UNUSABLE');
    expect(fx.package(id).state).toBe('approved');
  });

  it('horloge reculée depuis la signature : rejouée, avec un code propre', async () => {
    const { id } = await fx.approve();
    const late = { now: () => new Date(Date.now() - 3_600_000) };
    expect(await fx.runJob(id, { clock: late })).toBe('RESIGN_CLOCK_SKEW');
    expect(fx.package(id).state).toBe('approved');
    expect(fx.blobs.count()).toBe(1);
    expect(await fx.runJob(id)).toBeNull();
    expect(fx.published()).toHaveLength(1);
  });

  it('une clé remplacée pendant le job ne publie pas l ancienne signature', async () => {
    const { id } = await fx.approve();
    const replacement = await generateRpmKey();
    fx.signer.before = () => {
      const columns = [replacement.fingerprint, replacement.publicKey, 'cle-interne'];
      fx.db.prepare('UPDATE signing_key SET fingerprint = ?, public_key = ? WHERE id = ?').run(...columns);
      fx.signer.before = () => {};
    };
    expect(await fx.runJob(id)).toBe('RESIGN_KEY_CHANGED');
    expect(fx.published()).toEqual([]);
    fx.signer.key = replacement;
    expect(await fx.runJob(id)).toBeNull();
    expect(fx.resignature(id)?.keyFingerprint).toBe(replacement.fingerprint);
  });
});

describe('analyse qui n aboutit pas', () => {
  const failing = (code: string): Pick<ResignDeps, 'inspector'> => ({
    inspector: {
      inspectRpm: async () => {
        throw new LockmasterError(code, 'analyse');
      },
    },
  });

  it.each(['ANALYSIS_TIMEOUT', 'ANALYSIS_CRASHED', 'ANALYSIS_FAILED', 'ANALYSIS_PROTOCOL'])(
    '%s : rejouée, puis définitive si elle se répète à l identique',
    async (code) => {
      const { id } = await fx.approve();
      for (let attempt = 1; attempt < MAX_ANALYSIS_FAILURES; attempt++) {
        expect(await fx.runJob(id, failing(code))).toBe(code);
      }
      expect(fx.package(id).state).toBe('approved');
      expect(await fx.runJob(id, failing(code))).toBeNull();
      expect(fx.package(id).state).toBe('error');
      expect(fx.audits('pkg.resign.failed')).toEqual([
        { code, final: false },
        { code, final: true },
      ]);
    },
  );

  it.each(['CLAMAV_STREAM_TOO_LARGE', 'CLAMAV_LIMITS_EXCEEDED'])(
    '%s : définitive au dixième échec, sans signer sans fin',
    async (code) => {
      const { id } = await fx.approve();
      const scan = async () => {
        throw new LockmasterError(code, 'limite');
      };
      const malware = Object.assign(new FakeMalwareScanner(), { scan });
      for (let attempt = 1; attempt < MAX_ANALYSIS_FAILURES; attempt++) {
        expect(await fx.runJob(id, { malware })).toBe(code);
      }
      expect(await fx.runJob(id, { malware })).toBeNull();
      expect(fx.package(id).state).toBe('error');
      expect(fx.blobs.count()).toBe(1);
      await fx.runJob(id, { malware });
      expect(fx.signer.signatures).toBe(MAX_ANALYSIS_FAILURES);
    },
  );

  it('des codes d analyse qui alternent comptent ensemble, chaque changement étant audité', async () => {
    const { id } = await fx.approve();
    const codes = ['ANALYSIS_TIMEOUT', 'ANALYSIS_CRASHED'] as const;
    for (let attempt = 1; attempt < MAX_ANALYSIS_FAILURES; attempt++) {
      const code = codes[attempt % 2] ?? codes[0];
      expect(await fx.runJob(id, failing(code))).toBe(code);
    }
    expect(fx.package(id).state).toBe('approved');
    expect(await fx.runJob(id, failing(codes[0]))).toBeNull();
    expect(fx.package(id).state).toBe('error');
    expect(fx.audits('pkg.resign.failed')).toHaveLength(MAX_ANALYSIS_FAILURES);
  });

  it('une autre panne entre-temps remet le compte à zéro', async () => {
    const { id } = await fx.approve();
    const timeout = failing('ANALYSIS_TIMEOUT');
    for (let attempt = 1; attempt < MAX_ANALYSIS_FAILURES; attempt++) await fx.runJob(id, timeout);
    await fx.runJob(id, { disk: { freeBytes: async () => 0 } });
    expect(await fx.runJob(id, timeout)).toBe('ANALYSIS_TIMEOUT');
    expect(fx.package(id).state).toBe('approved');
  });
});

describe('clé du dépôt expirée', () => {
  const DAY_MS = 86_400_000;
  /** La clé de test vaut 30 jours ; la base de l'application en garde l'échéance, comme à la création du dépôt. */
  const setExpiry = (at: number) => fx.db.prepare('UPDATE signing_key SET expires_at = ?').run(at);

  it.each([
    ['refusée par le signataire', 'KEY_EXPIRED'],
    ['retirée du signataire', 'KEY_RETIRED'],
  ])('%s : le paquet attend la rotation, jamais en error', async (_case, code) => {
    const { id } = await fx.approve();
    fx.signer.before = () => {
      throw new LockmasterError(code, 'refus');
    };
    expect(await fx.runJob(id)).toBe(code);
    expect(fx.package(id).state).toBe('approved');
    expect(fx.published()).toEqual([]);
    expect(fx.resignature(id)).toMatchObject({ lastError: code, completedAt: null });
    fx.signer.before = () => {};
    expect(await fx.runJob(id)).toBeNull();
    expect(fx.published()).toHaveLength(1);
  });

  it('expirée entre la signature et sa vérification : attend aussi, sans blob laissé', async () => {
    const { id } = await fx.approve();
    setExpiry(Date.now() + 30 * DAY_MS);
    let now = Date.now();
    fx.signer.before = () => {
      now += 31 * DAY_MS;
    };
    expect(await fx.runJob(id, { clock: { now: () => new Date(now) } })).toBe('RESIGN_KEY_UNAVAILABLE');
    expect(fx.package(id).state).toBe('approved');
    expect(fx.published()).toEqual([]);
    expect(fx.blobs.count()).toBe(1);
  });

  it('déjà expirée au début du job : aucune signature demandée', async () => {
    const { id } = await fx.approve();
    setExpiry(Date.now() - 1);
    expect(await fx.runJob(id)).toBe('RESIGN_KEY_UNAVAILABLE');
    expect(fx.package(id).state).toBe('approved');
    expect(fx.signer.signatures).toBe(0);
  });
});

describe('nouvelle re-signature après une rotation de clé', () => {
  it('repart de l original ; l ancien artefact reste servi jusqu au nouveau', async () => {
    const { id, original } = await fx.approve();
    await fx.runJob(id);
    const first = fx.package(id).artifact;
    const replacement = await generateRpmKey();
    fx.db
      .prepare('UPDATE signing_key SET fingerprint = ?, public_key = ?')
      .run(replacement.fingerprint, replacement.publicKey);
    fx.signer.key = replacement;

    // Même si l'horloge a reculé depuis la première, la demande est en attente.
    const now = Date.now() - 3_600_000;
    tx(fx.db, (t) => requestResignature(t, { packageId: id, requestedBy: null, now }));
    expect(fx.published()).toEqual([first]);
    expect(await fx.runJob(id)).toBeNull();

    const second = fx.package(id).artifact;
    expect(second).not.toBe(first);
    expect(fx.published()).toEqual([second]);
    expect(fx.resignature(id)).toMatchObject({ original, resigned: second, keyFingerprint: replacement.fingerprint });
    const derived = fx.db.prepare('SELECT sha256 FROM artifact WHERE derived_from = ? ORDER BY sha256').all(original);
    expect(derived).toEqual([first, second].sort().map((sha256) => ({ sha256 })));
    // L'ancien blob peut encore être servi par une génération : il est gardé.
    expect(await fx.blobs.has(first)).toBe(true);
  });
});

describe('arrêt du service', () => {
  it('ne conclut rien et laisse le paquet à reprendre', async () => {
    const { id, original } = await fx.approve();
    const controller = new AbortController();
    fx.signer.before = () => controller.abort();
    expect(await fx.runJob(id, {}, controller.signal)).not.toBeNull();
    expect(fx.package(id)).toMatchObject({ state: 'approved', artifact: original });
    expect(fx.audits('pkg.resign.failed')).toEqual([]);
    fx.signer.before = () => {};
    expect(await fx.runJob(id)).toBeNull();
    expect(fx.published()).toHaveLength(1);
  });

  it('supprime le blob d un essai interrompu par un arrêt brutal', async () => {
    const { id } = await fx.approve();
    const orphan = await fx.store(Buffer.from('artefact d un essai interrompu'));
    fx.db.prepare('UPDATE package_resignature SET candidate = ? WHERE package_id = ?').run(orphan, id);
    expect(await fx.runJob(id)).toBeNull();
    expect(await fx.blobs.has(orphan)).toBe(false);
  });

  it('ne supprime jamais un contenu enregistré par ailleurs', async () => {
    const { id } = await fx.approve();
    const other = await fx.approve({ name: 'acme-autre' });
    fx.db.prepare('UPDATE package_resignature SET candidate = ? WHERE package_id = ?').run(other.original, id);
    expect(await fx.runJob(id)).toBeNull();
    expect(await fx.blobs.has(other.original)).toBe(true);
  });
});

describe('paquet qui change d état pendant l attente', () => {
  it('retiré pendant le job : il n entre pas dans le canal', async () => {
    const { id, original } = await fx.approve();
    fx.signer.before = () => void retire(id);
    expect(await fx.runJob(id)).toBeNull();
    expect(fx.package(id)).toMatchObject({ state: 'pending_review', artifact: original });
    expect(fx.published()).toEqual([]);
    expect(fx.blobs.count()).toBe(1);
  });

  it('malware trouvé dans l artefact pendant un retrait : scan gardé, journal, rejet définitif', async () => {
    const { id, original } = await fx.approve();
    fx.signer.before = () => void retire(id);
    const found = { status: 'found' as const, signature: 'Test.Artefact' };
    const malware = Object.assign(new FakeMalwareScanner(), { scan: async () => found });
    expect(await fx.runJob(id, { malware })).toBeNull();
    expect(fx.package(id)).toMatchObject({ state: 'rejected', rejection: 'malware', artifact: original });
    const scans = fx.db.prepare("SELECT status FROM scan_run WHERE scanner = 'clamav' AND package_id = ?").all(id);
    expect(scans).toEqual([{ status: 'fail' }]);
    expect(fx.logs.lines).toContainEqual(
      expect.objectContaining({ event: 'resign.malware', packageId: id, state: 'pending_review' }),
    );
  });

  it('malware trouvé alors qu un humain vient de rejeter le paquet : audité, état inchangé', async () => {
    const { id, original } = await fx.approve();
    let artifact = '';
    fx.signer.before = () => {
      retire(id);
      decide(id, 'block');
    };
    const malware = Object.assign(new FakeMalwareScanner(), {
      scan: async () => {
        artifact = fx.resignature(id)?.candidate ?? '';
        return { status: 'found' as const, signature: 'Test.Artefact' };
      },
    });
    expect(await fx.runJob(id, { malware })).toBeNull();
    expect(fx.package(id)).toMatchObject({ state: 'rejected', artifact: original });
    expect(fx.package(id).rejection).not.toBe('malware');
    expect(artifact).toHaveLength(64);
    expect(fx.audits('pkg.resign.malware')).toEqual([{ artifact, state: 'rejected' }]);
  });

  it('CVE bloquante découverte avant le job : revue, sans signature demandée', async () => {
    const { id } = await fx.approve();
    escalate(id);
    expect(await fx.runJob(id)).toBeNull();
    expect(fx.package(id).state).toBe('pending_review');
    expect(fx.signer.signatures).toBe(0);
    expect(fx.published()).toEqual([]);
    const decision = fx.db.prepare('SELECT verdict, source FROM decision ORDER BY rowid DESC LIMIT 1').get();
    expect(decision).toEqual({ verdict: 'block', source: 'policy' });
  });

  it('CVE bloquante découverte pendant le job : revue, rien dans le canal', async () => {
    const { id, original } = await fx.approve();
    fx.signer.before = () => escalate(id);
    expect(await fx.runJob(id)).toBeNull();
    expect(fx.package(id)).toMatchObject({ state: 'pending_review', artifact: original });
    expect(fx.published()).toEqual([]);
    expect(fx.jobs(PUBLISH_JOB_KIND)).toEqual([]);
  });

  it('réapprouvé par un humain : re-signé, l aggravation déjà acceptée ne le renvoie pas en revue', async () => {
    const { id } = await fx.approve();
    escalate(id);
    await fx.runJob(id);
    reapprove(id);
    expect(fx.published()).toEqual([]);
    expect(await fx.runJob(id)).toBeNull();
    expect(fx.package(id).state).toBe('approved');
    expect(fx.published()).toEqual([fx.package(id).artifact]);
  });

  it('publié, retiré puis réapprouvé : l artefact déjà signé rentre dans le canal sans nouvelle signature', async () => {
    const { id } = await fx.approve();
    await fx.runJob(id);
    const { artifact } = fx.package(id);
    retire(id);
    expect(fx.published()).toEqual([]);
    reapprove(id);
    expect(fx.published()).toEqual([artifact]);
    expect(fx.signer.signatures).toBe(1);
  });
});

describe('échec définitif', () => {
  it.each(['SIGNER_CHECK_NAME', 'SIGNER_CHECK_FORMAT', 'SIGNER_CONTENT_TOO_LARGE'])(
    'refus du signataire (%s) : état error, jamais rejoué, rien dans le canal',
    async (code) => {
      const { id } = await fx.approve();
      fx.signer.before = () => {
        throw new LockmasterError(code, 'refus');
      };
      expect(await fx.runJob(id)).toBeNull();
      expect(fx.package(id).state).toBe('error');
      expect(fx.published()).toEqual([]);
      expect(fx.resignature(id)).toMatchObject({ lastError: code, completedAt: null });
      expect(fx.audits('pkg.resign.failed')).toEqual([{ code, final: true }]);
      expect(fx.logs.lines).toContainEqual(expect.objectContaining({ event: 'resign.failed', packageId: id, code }));
      // Un job resté en file n'y revient pas.
      fx.signer.before = () => {};
      expect(await fx.runJob(id)).toBeNull();
      expect(fx.package(id).state).toBe('error');
      expect(fx.signer.signatures).toBe(0);
    },
  );

  it('n empêche pas un autre paquet d être publié', async () => {
    const failing = await fx.approve();
    const other = await fx.approve({ name: 'acme-autre' });
    fx.signer.before = () => {
      fx.signer.before = () => {};
      throw new LockmasterError('SIGNER_CHECK_NAME', 'refus');
    };
    await fx.runJob(failing.id);
    await fx.runJob(other.id);
    expect(fx.published()).toEqual([fx.package(other.id).artifact]);
  });

  it('une demande illisible est abandonnée, pas rejouée sans fin', async () => {
    expect(await fx.runJob('')).toBeNull();
    expect(fx.logs.lines).toContainEqual(expect.objectContaining({ event: 'resign.invalid_job' }));
  });

  it('un paquet supprimé entre-temps est ignoré', async () => {
    const { id } = await fx.approve();
    tx(fx.db, (t) =>
      transitionPackage(t, fx.deps(), { packageId: id, event: 'delete', actor: 'system', now: Date.now() }),
    );
    expect(await fx.runJob(id)).toBeNull();
    expect(fx.package(id).state).toBe('deleted');
  });
});
