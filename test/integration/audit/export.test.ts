import { createHash } from 'node:crypto';
import { Writable } from 'node:stream';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { exportAuditJsonl } from '../../../src/audit/export.js';
import { AuditFixture } from './helpers.js';

// Export JSONL de l'audit (docs/05 §Export de l'audit, SEC-21) : une ligne par entrée telle que stockée,
// puis une ligne par point de contrôle ; un tiers recalcule chaque hachage avec la seule formule publiée.

let audit: AuditFixture;
beforeEach(() => {
  audit = new AuditFixture();
});
afterEach(() => audit.close());

/** Destination lente (une écriture à la fois, tampon minimal) : impose l'attente de `drain`. */
class Collector extends Writable {
  readonly chunks: string[] = [];
  constructor() {
    super({ highWaterMark: 1 });
  }
  override _write(chunk: Buffer, _encoding: BufferEncoding, done: (error?: Error) => void): void {
    this.chunks.push(chunk.toString('utf8'));
    setImmediate(done);
  }
  lines(): Record<string, unknown>[] {
    return this.chunks
      .join('')
      .split('\n')
      .filter((line) => line.length > 0)
      .map((line) => JSON.parse(line) as Record<string, unknown>);
  }
}

/** Recalcul indépendant, d'après docs/05 seulement. */
function thirdPartyHash(line: Record<string, unknown>): string {
  const fields = [line['seq'], line['at'], line['actor'], line['ip'], line['action'], line['target'], line['details']];
  return createHash('sha256')
    .update(`${String(line['prev_hash'])}\n${JSON.stringify(fields)}`, 'utf8')
    .digest('hex');
}

describe('export JSONL', () => {
  it('écrit les entrées puis les points de contrôle, chaque ligne recalculable par un tiers', async () => {
    audit.record(5, { details: { b: 'é', a: [1, 2] }, target: 'p1', ip: '192.0.2.7' });
    audit.checkpoint(2);
    audit.checkpoint(5);
    const out = new Collector();
    expect(await exportAuditJsonl(audit.db, out, { pageSize: 2 })).toEqual({ events: 5, checkpoints: 2 });
    const lines = out.lines();
    expect(lines.map((line) => [line['type'], line['seq']])).toEqual([
      ['event', 1],
      ['event', 2],
      ['event', 3],
      ['event', 4],
      ['event', 5],
      ['checkpoint', 2],
      ['checkpoint', 5],
    ]);
    const events = lines.slice(0, 5);
    expect(events[0]).toEqual({
      type: 'event',
      seq: 1,
      at: expect.any(Number),
      actor: 'system',
      ip: '192.0.2.7',
      action: 'test.event',
      target: 'p1',
      details: '{"a":[1,2],"b":"é"}',
      prev_hash: '0'.repeat(64),
      hash: audit.hashOf(1),
    });
    for (const [index, line] of events.entries()) {
      expect(thirdPartyHash(line)).toBe(line['hash']);
      if (index > 0) expect(line['prev_hash']).toBe(events[index - 1]?.['hash']);
    }
    expect(lines[6]).toEqual({
      type: 'checkpoint',
      seq: 5,
      hash: audit.hashOf(5),
      at: expect.any(Number),
      key_id: 'KAUDITTEST',
      signature: expect.stringMatching(/^fake-checkpoint-signature:/),
    });
  });

  it("exporte une chaîne vide et une chaîne purgée telles qu'elles sont", async () => {
    const empty = new Collector();
    expect(await exportAuditJsonl(audit.db, empty)).toEqual({ events: 0, checkpoints: 0 });
    expect(empty.lines()).toEqual([]);
    audit.record(4);
    audit.checkpoint(2);
    audit.purge(2);
    const out = new Collector();
    await exportAuditJsonl(audit.db, out);
    expect(out.lines().map((line) => [line['type'], line['seq']])).toEqual([
      ['event', 3],
      ['event', 4],
      ['checkpoint', 2],
    ]);
    expect(out.lines()[0]?.['prev_hash']).toBe(out.lines()[2]?.['hash']);
  });

  it("exporte les colonnes stockées, même altérées (l'export sert à constater)", async () => {
    audit.record(1);
    audit.dropTriggers();
    audit.sql('UPDATE audit_event SET details = \'{ "n": 1 }\'');
    const out = new Collector();
    await exportAuditJsonl(audit.db, out);
    const [line] = out.lines();
    expect(line?.['details']).toBe('{ "n": 1 }');
    expect(line && thirdPartyHash(line)).not.toBe(line?.['hash']);
  });

  it("s'interrompt sur signal d'annulation, refuse une tranche invalide", async () => {
    audit.record(3);
    const controller = new AbortController();
    controller.abort(new Error('annulé'));
    await expect(exportAuditJsonl(audit.db, new Collector(), { signal: controller.signal })).rejects.toThrow('annulé');
    await expect(exportAuditJsonl(audit.db, new Collector(), { pageSize: 0 })).rejects.toMatchObject({
      code: 'AUDIT_EXPORT_OPTIONS',
    });
  });

  it("propage l'erreur de la destination", async () => {
    audit.record(3);
    const broken = new Writable({
      highWaterMark: 1,
      write: (_chunk, _encoding, done) => done(new Error('disque plein')),
    });
    broken.on('error', () => {});
    await expect(exportAuditJsonl(audit.db, broken, { pageSize: 1 })).rejects.toThrow('disque plein');
  });
});
