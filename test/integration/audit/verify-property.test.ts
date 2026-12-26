import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { AuditEventInput } from '../../../src/audit/types.js';
import { verifyAudit } from '../../../src/audit/verify.js';
import { tx } from '../../../src/db/tx.js';
import { FakeCheckpointVerifier } from '../../fakes/checkpoint-verifier.js';
import { AuditFixture, NOW } from './helpers.js';

// Propriétés de la chaîne d'audit (SEC-21) : toute suite d'événements enregistrée se vérifie, avec ou sans
// points de contrôle ; toute altération d'une colonne d'une entrée (triggers retirés) est détectée.

const ACCOUNT = '01J0000000000000000000000A';

const eventArbitrary: fc.Arbitrary<AuditEventInput> = fc.record({
  at: fc.integer({ min: 0, max: 2 * NOW }),
  actor: fc.constantFrom('system', 'cli:root', ACCOUNT, `token:${ACCOUNT}`),
  ip: fc.option(fc.constantFrom('192.0.2.7', '2001:db8::1'), { nil: null }),
  action: fc.constantFrom('package.upload', 'key.rotate', 'decision.human'),
  target: fc.option(fc.string({ maxLength: 40 }), { nil: null }),
  details: fc.dictionary(
    fc.constantFrom('repo', 'name', 'count', 'path', 'b', 'a'),
    fc.oneof(fc.string({ maxLength: 20 }), fc.integer(), fc.boolean(), fc.constant(null)),
  ),
});

/** Chaîne enregistrée par lots (une transaction par lot), points de contrôle aux numéros choisis. */
function build(batches: AuditEventInput[][], checkpointEvery: number): AuditFixture {
  const audit = new AuditFixture();
  for (const batch of batches) tx(audit.db, (t) => batch.map((event) => audit.log.record(t, event)));
  const count = batches.flat().length;
  for (let seq = checkpointEvery; seq <= count; seq += checkpointEvery) audit.checkpoint(seq);
  return audit;
}

const batchesArbitrary = fc.array(fc.array(eventArbitrary, { minLength: 1, maxLength: 4 }), {
  minLength: 1,
  maxLength: 6,
});

const verify = (audit: AuditFixture, pageSize: number) =>
  verifyAudit(audit.db, { verifier: new FakeCheckpointVerifier(), pageSize });

describe("propriétés de la chaîne d'audit", () => {
  it('enregistrer puis vérifier : OK, toutes les entrées comptées', async () => {
    await fc.assert(
      fc.asyncProperty(
        batchesArbitrary,
        fc.integer({ min: 1, max: 5 }),
        fc.integer({ min: 1, max: 4 }),
        async (batches, every, page) => {
          const audit = build(batches, every);
          try {
            const result = await verify(audit, page);
            expect(result).toMatchObject({ ok: true, count: batches.flat().length });
          } finally {
            audit.close();
          }
        },
      ),
      { numRuns: 60 },
    );
  });

  const COLUMNS = ['seq', 'at', 'actor', 'ip', 'action', 'target', 'details', 'prev_hash', 'hash'] as const;
  /** Nouvelle valeur, toujours différente de l'ancienne, de même type SQL autant que possible. */
  const ALTERATIONS: Record<(typeof COLUMNS)[number], string> = {
    seq: 'seq + 1000',
    at: 'at + 1',
    actor: "actor || 'x'",
    ip: "coalesce(ip || 'x', '192.0.2.99')",
    action: "action || 'x'",
    target: "coalesce(target || 'x', 'x')",
    details: `json_set(details, '$.altered', 1)`,
    prev_hash: "(CASE substr(prev_hash, 1, 1) WHEN 'a' THEN 'b' ELSE 'a' END) || substr(prev_hash, 2)",
    hash: "(CASE substr(hash, 1, 1) WHEN 'a' THEN 'b' ELSE 'a' END) || substr(hash, 2)",
  };

  it("toute altération d'une colonne d'une entrée est détectée", async () => {
    await fc.assert(
      fc.asyncProperty(
        batchesArbitrary,
        fc.boolean(),
        fc.constantFrom(...COLUMNS),
        fc.nat(),
        async (batches, withCheckpoints, column, pick) => {
          const count = batches.flat().length;
          const audit = build(batches, withCheckpoints ? 2 : count + 1);
          try {
            audit.dropTriggers();
            const seq = (pick % count) + 1;
            audit.sql(`UPDATE audit_event SET ${column} = ${ALTERATIONS[column]} WHERE seq = ?`, seq);
            expect((await verify(audit, 3)).ok).toBe(false);
          } finally {
            audit.close();
          }
        },
      ),
      { numRuns: 120 },
    );
  });
});
