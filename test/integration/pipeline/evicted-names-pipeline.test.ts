import { describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { findPackageById } from '#db/repos/packages.js';
import { ingestPackage } from '#pipeline/ingest.js';
import { runRematch } from '#pipeline/rematch.js';
import { decidePackage } from '#pipeline/review.js';
import { runPipeline } from '#pipeline/run.js';
import { buildDeb } from '#test/fixtures/builders/deb.js';
import { ingestDeps } from '#test/helpers/ingest.js';
import { pipelineDeps } from '#test/helpers/pipeline.js';
import {
  control,
  decisions,
  deletePackage,
  fx,
  REASON,
  REVIEWER,
  rematchDeps,
  systemIds,
  TransitionRetirer,
  UPLOADER,
  useRematchFixture,
  vulns,
} from '#test/helpers/rematch.js';

// Nom étranger remplacé, cassé ou exclu par un .deb (règle `shadowing`, docs/04 §3, SEC-02) : de la réception à la
// décision, puis au re-matching, qui ne doit pas retirer un paquet déjà approuvé.

useRematchFixture();

/** Version déjà approuvée, écrite sans passer par le pipeline : à retirer avant un re-matching. */
let previousVersion = '';

/** Mise à jour d'un paquet déjà approuvé : la règle `new-name` ne se déclenche pas. */
async function receiveUpdate(relations: Record<string, string>): Promise<string> {
  previousVersion = await fx.addPackage('acme-app', '0.9');
  const bytes = buildDeb({ control: { ...control('acme-app'), ...relations } });
  async function* body(): AsyncIterable<Uint8Array> {
    yield bytes;
  }
  const result = await ingestPackage(ingestDeps(fx), { repoName: fx.repoName, body: body(), uploader: UPLOADER });
  return result.packageId;
}

const run = (id: string) => runPipeline(pipelineDeps(fx, { vulns }), id);

function allowNames(names: readonly string[]): void {
  fx.db.prepare('UPDATE repository SET allowed_names = ? WHERE name = ?').run(JSON.stringify(names), fx.repoName);
}

/** Option `on_rematch: retire` : toute aggravation retirerait le paquet, seul approuvé restant. */
async function rematchOrRetire() {
  deletePackage(previousVersion);
  return runRematch(rematchDeps({ retirement: { actionFor: () => 'retire', retirer: new TransitionRetirer() } }));
}

describe('mise à jour d un paquet connu', () => {
  it.each(['Replaces', 'Conflicts', 'Breaks'])('part en revue si %s vise openssl, sans index amont', async (field) => {
    const id = await receiveUpdate({ [field]: 'openssl (<< 99)' });
    expect(await run(id)).toEqual({ status: 'pending_review' });
    expect(decisions(id)).toEqual([{ verdict: 'review', source: 'policy', rule_id: 'shadowing' }]);
  });

  it('est approuvée si elle ne remplace qu un paquet couvert par les motifs, même inconnu du dépôt', async () => {
    const id = await receiveUpdate({ Replaces: 'acme-old (<< 2.0)', Breaks: 'acme-old (<< 2.0)' });
    expect(await run(id)).toMatchObject({ status: 'approved' });
  });
});

describe('re-matching d un paquet déjà approuvé', () => {
  it('garde publié un paquet approuvé avant que la règle ne vise son Replaces', async () => {
    // À l'admission, openssl est un nom du dépôt ; il ne l'est plus ensuite, comme si la règle venait d'apparaître.
    allowNames(['acme-*', 'openssl']);
    const id = await receiveUpdate({ Replaces: 'openssl' });
    expect(await run(id)).toMatchObject({ status: 'approved' });
    allowNames(['acme-*']);

    expect(await rematchOrRetire()).toMatchObject({ checked: 1, escalated: 0, retired: 0, failed: 0 });
    expect(findPackageById(fx.db, id)?.state).toBe('approved');
  });

  it('garde publié un paquet que la règle a mis en revue et qu un humain a approuvé', async () => {
    const id = await receiveUpdate({ Replaces: 'openssl' });
    expect(await run(id)).toEqual({ status: 'pending_review' });
    const author = { accountId: REVIEWER, actor: REVIEWER, ip: null };
    const deps = { db: fx.db, recorder: new SqliteAuditLog(fx.db), newId: systemIds() };
    decidePackage(deps, { packageId: id, verdict: 'allow', reason: REASON, author, now: Date.now() });

    expect(await rematchOrRetire()).toMatchObject({ checked: 1, escalated: 0, retired: 0, failed: 0 });
    expect(findPackageById(fx.db, id)?.state).toBe('approved');
  });
});
