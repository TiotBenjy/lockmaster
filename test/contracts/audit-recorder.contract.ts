import { describe, expect, it } from 'vitest';
import type {
  AuditEventInput,
  AuditReader,
  AuditRecorder,
  CheckpointRecord,
  CheckpointWriter,
} from '../../src/audit/types.js';
import type { Tx } from '../../src/db/tx.js';
import { AUDIT_GENESIS, auditHash, canonicalDetails } from '../../src/domain/audit.js';

/** Identifiant de la clé d'audit que la fabrique doit rendre connue (point de contrôle accepté). */
export const CONTRACT_AUDIT_KEY_ID = 'KAUDITCONTRACT';

/** Ce que fournit la fabrique : les trois rôles sur la même chaîne, et sa transaction. */
export interface AuditHarness {
  recorder: AuditRecorder;
  reader: AuditReader;
  checkpoints: CheckpointWriter;
  transaction<T>(fn: (t: Tx) => T): T;
}

const NOW = 1_800_000_000_000;
const ACCOUNT = '01J0000000000000000000000A';

const event = (overrides: Partial<AuditEventInput> = {}): AuditEventInput => ({
  at: NOW,
  actor: 'system',
  ip: null,
  action: 'system.init',
  target: null,
  details: {},
  ...overrides,
});

function codeOf(fn: () => unknown): string {
  try {
    fn();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${(error as Error).message}`;
  }
}

/** Recalcul par un tiers, depuis l'entrée telle que lue (export). */
const recomputed = (record: {
  seq: number;
  at: number;
  actor: string;
  ip: string | null;
  action: string;
  target: string | null;
  details: Record<string, unknown>;
  prevHash: string;
}) => auditHash({ ...record, details: canonicalDetails(record.details) });

const signed = (seq: number, hash: string, keyId = CONTRACT_AUDIT_KEY_ID): CheckpointRecord & { keyId: string } => ({
  seq,
  hash,
  at: NOW + seq,
  signature: '-----BEGIN PGP SIGNATURE-----\nx\n-----END PGP SIGNATURE-----\n',
  keyId,
});

/** Suite de conformité de l'audit chaîné : implémentation SQLite et faux en mémoire. */
export function describeAuditRecorderContract(make: () => AuditHarness): void {
  describe('contrat AuditRecorder / AuditReader / CheckpointWriter', () => {
    it('une chaîne vide : ni tête, ni entrée, ni point de contrôle', () => {
      const { reader } = make();
      expect(reader.head()).toBeNull();
      expect(reader.list({}, { afterSeq: 0, limit: 10 })).toEqual([]);
      expect(reader.lastCheckpoint()).toBeNull();
    });

    it('chaîne chaque entrée à la précédente, depuis la genèse, de façon recalculable', () => {
      const { recorder, reader, transaction } = make();
      const records = transaction((t) => [
        recorder.record(t, event()),
        recorder.record(t, event({ actor: 'cli:root', action: 'key.generate', target: 'K1', details: { b: 1, a: 2 } })),
        recorder.record(t, event({ actor: ACCOUNT, ip: '192.0.2.7', action: 'package.upload', at: NOW + 5 })),
      ]);
      expect(records.map((record) => record.seq)).toEqual([1, 2, 3]);
      expect(records[0]?.prevHash).toBe(AUDIT_GENESIS);
      expect(records[1]?.prevHash).toBe(records[0]?.hash);
      expect(records[2]?.prevHash).toBe(records[1]?.hash);
      for (const record of records) expect(record.hash).toBe(recomputed(record));
      expect(records[1]?.details).toEqual({ a: 2, b: 1 });
      expect(reader.list({}, { afterSeq: 0, limit: 10 })).toEqual(records);
      expect(reader.head()).toEqual({ seq: 3, hash: records[2]?.hash });
    });

    it("une transaction annulée n'enregistre rien et ne consomme aucun numéro", () => {
      const { recorder, reader, transaction } = make();
      expect(() =>
        transaction((t) => {
          recorder.record(t, event());
          throw new Error('changement audité en échec');
        }),
      ).toThrow('changement audité en échec');
      expect(reader.head()).toBeNull();
      expect(transaction((t) => recorder.record(t, event())).seq).toBe(1);
    });

    it('refuse un événement invalide sans consommer de numéro', () => {
      const { recorder, transaction } = make();
      const kept = transaction((t) => {
        expect(codeOf(() => recorder.record(t, event({ action: 'Invalide' })))).toBe('AUDIT_EVENT_INVALID');
        expect(codeOf(() => recorder.record(t, event({ actor: 'admin' })))).toBe('AUDIT_EVENT_INVALID');
        expect(codeOf(() => recorder.record(t, event({ details: { password: 'x' } })))).toBe('AUDIT_DETAILS_INVALID');
        return recorder.record(t, event());
      });
      expect(kept.seq).toBe(1);
    });

    it("refuse d'écrire avec le Tx d'une transaction déjà close (AUDIT_NO_TX)", () => {
      const { recorder, reader, transaction } = make();
      const escaped = transaction((t) => t);
      expect(codeOf(() => recorder.record(escaped, event()))).toBe('AUDIT_NO_TX');
      expect(reader.head()).toBeNull();
    });

    it('rend des copies : modifier une entrée lue ne change pas la chaîne', () => {
      const { recorder, reader, transaction } = make();
      const record = transaction((t) => recorder.record(t, event({ details: { n: 1 } })));
      record.details['n'] = 2;
      const [listed] = reader.list({}, { afterSeq: 0, limit: 1 });
      expect(listed?.details).toEqual({ n: 1 });
      if (listed) listed.details['n'] = 3;
      expect(reader.list({}, { afterSeq: 0, limit: 1 })[0]?.details).toEqual({ n: 1 });
    });

    it('lit par tranches et filtre par acteur, action, cible et période', () => {
      const { recorder, reader, transaction } = make();
      transaction((t) => {
        recorder.record(t, event({ action: 'package.upload', target: 'p1', at: NOW }));
        recorder.record(t, event({ action: 'package.delete', target: 'p1', at: NOW + 10, actor: 'cli:root' }));
        recorder.record(t, event({ action: 'package.upload', target: 'p2', at: NOW + 20 }));
      });
      const seqs = (filter: Parameters<AuditReader['list']>[0], afterSeq = 0, limit = 10) =>
        reader.list(filter, { afterSeq, limit }).map((record) => record.seq);
      expect(seqs({}, 1, 1)).toEqual([2]);
      expect(seqs({}, 3)).toEqual([]);
      expect(seqs({ action: 'package.upload' })).toEqual([1, 3]);
      expect(seqs({ actor: 'cli:root' })).toEqual([2]);
      expect(seqs({ target: 'p1' })).toEqual([1, 2]);
      expect(seqs({ from: NOW + 10, to: NOW + 20 })).toEqual([2, 3]);
      expect(seqs({ action: 'package.upload', from: NOW + 1 })).toEqual([3]);
    });

    it.each([
      { afterSeq: -1, limit: 10 },
      { afterSeq: 0, limit: 0 },
      { afterSeq: 0, limit: 1001 },
      { afterSeq: 0.5, limit: 10 },
    ])('refuse une tranche invalide %o (AUDIT_PAGE_INVALID)', (page) => {
      const { reader } = make();
      expect(codeOf(() => reader.list({}, page))).toBe('AUDIT_PAGE_INVALID');
    });

    it('enregistre les points de contrôle signés et rend celui de plus grand numéro', () => {
      const { recorder, reader, checkpoints, transaction } = make();
      const [first, , third] = transaction((t) => [1, 2, 3].map(() => recorder.record(t, event())));
      if (!first || !third) throw new Error('chaîne attendue');
      transaction((t) => checkpoints.append(t, signed(1, first.hash)));
      expect(reader.lastCheckpoint()).toEqual(signed(1, first.hash));
      transaction((t) => checkpoints.append(t, signed(3, third.hash)));
      expect(reader.lastCheckpoint()).toEqual(signed(3, third.hash));
    });

    it("refuse un point de contrôle étranger à la chaîne, en double ou sans clé d'audit", () => {
      const { recorder, reader, checkpoints, transaction } = make();
      const first = transaction((t) => recorder.record(t, event()));
      const append = (checkpoint: CheckpointRecord & { keyId: string }) =>
        codeOf(() => transaction((t) => checkpoints.append(t, checkpoint)));
      expect(append(signed(1, first.prevHash))).toBe('AUDIT_CHECKPOINT_MISMATCH');
      expect(append(signed(2, first.hash))).toBe('AUDIT_CHECKPOINT_MISMATCH');
      expect(append(signed(1, first.hash, 'INCONNUE'))).toBe('AUDIT_CHECKPOINT_MISMATCH');
      expect(append({ ...signed(1, first.hash), signature: '' })).toBe('AUDIT_CHECKPOINT_INVALID');
      expect(append({ ...signed(1, first.hash), hash: 'abc' })).toBe('AUDIT_CHECKPOINT_INVALID');
      expect(reader.lastCheckpoint()).toBeNull();
      expect(append(signed(1, first.hash))).toBe('aucune erreur');
      expect(append(signed(1, first.hash))).toBe('AUDIT_CHECKPOINT_MISMATCH');
      const escaped = transaction((t) => t);
      expect(codeOf(() => checkpoints.append(escaped, signed(1, first.hash)))).toBe('AUDIT_NO_TX');
    });
  });
}
