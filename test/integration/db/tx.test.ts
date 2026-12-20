import Database from 'better-sqlite3';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Tx, tx } from '../../../src/db/tx.js';

// docs/01 §4 : une transaction est courte et synchrone ; une fonction async (ou qui rend une
// promesse) est refusée, car ses écritures après un `await` échapperaient à la transaction.

let db: Database.Database;
beforeEach(() => {
  db = new Database(':memory:');
  db.prepare('CREATE TABLE t (v TEXT NOT NULL)').run();
});
afterEach(() => db.close());

const count = () => (db.prepare('SELECT count(*) AS n FROM t').get() as { n: number }).n;
const insert = (value: string) => db.prepare('INSERT INTO t (v) VALUES (?)').run(value);

describe('tx', () => {
  it('valide et rend le résultat de la fonction', () => {
    expect(
      tx(db, () => {
        insert('a');
        return 42;
      }),
    ).toBe(42);
    expect(count()).toBe(1);
  });

  it('annule tout si la fonction lève', () => {
    expect(() =>
      tx(db, () => {
        insert('a');
        throw new Error('boom');
      }),
    ).toThrow('boom');
    expect(count()).toBe(0);
  });

  it('passe au rappel la base marquée Tx, dans la transaction ouverte', () => {
    tx(db, (t: Tx) => {
      expect(t).toBe(db);
      expect(t.inTransaction).toBe(true);
      t.prepare('INSERT INTO t (v) VALUES (?)').run('par Tx');
    });
    expect(count()).toBe(1);
  });

  it('seule tx fabrique un Tx : une base ordinaire ne passe pas pour une transaction', () => {
    const needsTx = (t: Tx) => t.inTransaction;
    // @ts-expect-error invariant 9 tenu par le compilateur : une Db n'est pas un Tx.
    expect(() => needsTx(db)).not.toThrow();
    expect(tx(db, needsTx)).toBe(true);
  });

  it("refuse une fonction async sans même l'exécuter", () => {
    let ran = false;
    const fn = async (_t: Tx) => {
      ran = true;
    };
    expect(() => tx(db, fn as unknown as (t: Tx) => void)).toThrow(expect.objectContaining({ code: 'DB_TX_ASYNC' }));
    expect(ran).toBe(false);
  });

  it('refuse une fonction async sans rien écrire', () => {
    const fn = async () => {
      insert('a');
    };
    expect(() => tx(db, fn as unknown as () => void)).toThrow(expect.objectContaining({ code: 'DB_TX_ASYNC' }));
    expect(count()).toBe(0);
  });

  it('annule une fonction qui rend une promesse', () => {
    const fn = () => {
      insert('a');
      return Promise.resolve();
    };
    expect(() => tx(db, fn)).toThrow(expect.objectContaining({ code: 'DB_TX_ASYNC' }));
    expect(count()).toBe(0);
  });

  it('une transaction imbriquée annulée ne défait que sa partie', () => {
    tx(db, () => {
      insert('externe');
      expect(() =>
        tx(db, () => {
          insert('interne');
          throw new Error('non');
        }),
      ).toThrow('non');
    });
    expect(db.prepare('SELECT v FROM t').all()).toEqual([{ v: 'externe' }]);
  });
});
