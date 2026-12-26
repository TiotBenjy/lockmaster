import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { type CheckpointDeps, checkpointIfDue, createCheckpoint } from '../../../src/audit/checkpoint.js';
import type { CheckpointSigner } from '../../../src/audit/types.js';
import { LockmasterError } from '../../../src/domain/errors.js';
import { createLogger } from '../../../src/log.js';
import { MemoryAudit } from '../../fakes/audit.js';
import { FakeCheckpointSigner } from '../../fakes/checkpoint-signer.js';
import { FakeClock } from '../../fakes/clock.js';
import { LogCapture, testConfig } from '../../helpers/deps.js';

// Service des points de contrôle (SEC-21) : signature demandée hors transaction, vérifiée avec la clé
// publique d'audit, puis point de contrôle et entrée `audit.checkpoint` écrits dans la même transaction.

const START = new Date('2026-11-22T10:00:00Z');
const HOUR = 3_600_000;
let fake: FakeCheckpointSigner;
beforeAll(async () => {
  fake = await FakeCheckpointSigner.create();
});

let audit: MemoryAudit;
let clock: FakeClock;
let logs: LogCapture;
let deps: CheckpointDeps;
beforeEach(() => {
  fake.requests.length = 0;
  audit = new MemoryAudit([fake.keyId]);
  clock = new FakeClock(START);
  logs = new LogCapture();
  deps = withSigner(fake);
});

const fakeKey = () => ({ id: fake.keyId, publicKey: fake.publicKey });

function withSigner(signer: CheckpointSigner, auditKey: CheckpointDeps['auditKey'] = fakeKey): CheckpointDeps {
  return {
    reader: audit,
    writer: audit,
    recorder: audit,
    signer,
    transaction: (fn) => audit.transaction(fn),
    clock,
    auditKey,
    logger: createLogger(testConfig().log, logs),
  };
}

const record = (action = 'package.upload') =>
  audit.transaction((t) =>
    audit.record(t, { at: clock.now().getTime(), actor: 'system', ip: null, action, target: null, details: {} }),
  );

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${(error as Error).message}`;
  }
}

const actions = () => audit.list({}, { afterSeq: 0, limit: 100 }).map((entry) => entry.action);

describe('createCheckpoint', () => {
  it("chaîne vide : aucun point de contrôle, rien n'est demandé au signataire", async () => {
    expect(await createCheckpoint(deps)).toBeNull();
    expect(fake.requests).toEqual([]);
  });

  it('couvre la tête, signée et vérifiée, et enregistre audit.checkpoint dans la même transaction', async () => {
    record();
    const head = record();
    const checkpoint = await createCheckpoint(deps);
    expect(fake.requests).toEqual([{ seq: 2, hash: head.hash, at: START.getTime() }]);
    expect(checkpoint).toMatchObject({ seq: 2, hash: head.hash, at: START.getTime(), keyId: fake.keyId });
    expect(audit.lastCheckpoint()).toEqual(checkpoint);
    const [entry] = audit.list({ action: 'audit.checkpoint' }, { afterSeq: 0, limit: 10 });
    expect(entry).toMatchObject({ seq: 3, actor: 'system', details: { seq: 2, hash: head.hash, keyId: fake.keyId } });
    expect(logs.lines.some((line) => line['event'] === 'audit.checkpoint.created' && line['seq'] === 2)).toBe(true);
  });

  it('rien de nouveau depuis le dernier point (hors sa propre entrée) : ne fait rien', async () => {
    record();
    await createCheckpoint(deps);
    clock.advance(HOUR);
    expect(await createCheckpoint(deps)).toBeNull();
    expect(fake.requests).toHaveLength(1);
    expect(actions()).toEqual(['package.upload', 'audit.checkpoint']);
  });

  it('une nouvelle entrée après le dernier point : nouveau point qui la couvre', async () => {
    record();
    await createCheckpoint(deps);
    const latest = record();
    expect(await createCheckpoint(deps)).toMatchObject({ seq: latest.seq, hash: latest.hash });
  });

  it('la tête avance pendant la signature : le point couvre la tête lue, toujours valable', async () => {
    const head = record();
    const busy: CheckpointSigner = {
      sign: async (fields) => {
        record('package.delete');
        return fake.sign(fields);
      },
    };
    expect(await createCheckpoint(withSigner(busy))).toMatchObject({ seq: head.seq, hash: head.hash });
    expect(actions()).toEqual(['package.upload', 'package.delete', 'audit.checkpoint']);
  });

  it("un point de même numéro écrit entre-temps : rien n'est écrit en double", async () => {
    record();
    const racing: CheckpointSigner = {
      sign: async (fields) => {
        const signed = await fake.sign(fields);
        audit.transaction((t) => audit.append(t, { ...fields, signature: signed.signature, keyId: fake.keyId }));
        return signed;
      },
    };
    expect(await createCheckpoint(withSigner(racing))).toMatchObject({ seq: 1 });
    expect(actions()).toEqual(['package.upload']);
    const events = logs.lines.map((line) => line['event']);
    expect(events).not.toContain('audit.checkpoint.created');
    expect(logs.lines.find((line) => line['event'] === 'audit.checkpoint.skipped')).toMatchObject({ seq: 1 });
  });

  it("sans clé d'audit active : AUDIT_KEY_MISSING journalisé, sans appel au signataire", async () => {
    record();
    expect(await codeOf(() => createCheckpoint(withSigner(fake, () => null)))).toBe('AUDIT_KEY_MISSING');
    expect(fake.requests).toEqual([]);
    expect(logs.lines.find((line) => line['event'] === 'audit.checkpoint.failed')?.['code']).toBe('AUDIT_KEY_MISSING');
  });

  it.each([
    ['SIGNER_CHECK_DATE', 'horloge hors fenêtre'],
    ['SIGNER_CHECK_SEQUENCE', 'seq qui recule'],
    ['SIGNER_UNAVAILABLE', 'signataire injoignable'],
    // Code d'apparence locale venu d'ailleurs que du service : enveloppé, jamais transmis tel quel.
    ['AUDIT_EVENT_INVALID', 'imitation'],
    ['AUDIT_CHECKPOINT_POLICY', 'imitation'],
  ])('refus du signataire (%s) : erreur typée journalisée, rien écrit', async (code, message) => {
    record();
    const refusing: CheckpointSigner = { sign: () => Promise.reject(new LockmasterError(code, message)) };
    expect(await codeOf(() => createCheckpoint(withSigner(refusing)))).toBe('AUDIT_CHECKPOINT_SIGN_FAILED');
    expect(audit.lastCheckpoint()).toBeNull();
    expect(actions()).toEqual(['package.upload']);
    const failed = logs.lines.find((line) => line['event'] === 'audit.checkpoint.failed');
    expect(failed).toMatchObject({ code: 'AUDIT_CHECKPOINT_SIGN_FAILED', cause: code, seq: 1 });
  });
});

describe('checkpointIfDue', () => {
  const policy = { everyEvents: 3, everyMs: HOUR };

  it('premier point dès la première entrée, puis tous les N événements ou après le délai', async () => {
    expect(await checkpointIfDue(deps, policy)).toBeNull();
    record();
    expect(await checkpointIfDue(deps, policy)).toMatchObject({ seq: 1 });
    record();
    expect(await checkpointIfDue(deps, policy)).toBeNull();
    record();
    expect(await checkpointIfDue(deps, policy)).toMatchObject({ seq: 4 });
    record();
    clock.advance(HOUR);
    expect(await checkpointIfDue(deps, policy)).toMatchObject({ seq: 6 });
  });

  it("délai écoulé sans nouvelle entrée (hors sa propre entrée) : rien n'est signé", async () => {
    record();
    await checkpointIfDue(deps, policy);
    clock.advance(2 * HOUR);
    expect(await checkpointIfDue(deps, policy)).toBeNull();
    expect(fake.requests).toHaveLength(1);
  });

  it('refuse une politique invalide (AUDIT_CHECKPOINT_POLICY)', async () => {
    expect(await codeOf(() => checkpointIfDue(deps, { everyEvents: 0, everyMs: HOUR }))).toBe(
      'AUDIT_CHECKPOINT_POLICY',
    );
  });
});
