import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { APP_MIGRATIONS, migrateDatabase } from '#db/migrations.js';
import { findIndexCosts, packagesWithoutCosts, recordIndexCosts } from '#db/repos/index-costs.js';
import { addChannelEntry } from '#db/repos/packages.js';
import type { PackageState } from '#db/repos/packages.types.js';
import { requestResignature } from '#db/repos/resignature.js';
import { tx } from '#db/tx.js';
import type { IndexCosts } from '#domain/index-budget.types.js';
import { ChannelCostUsage } from '#pipeline/channel-cost-usage.js';
import type { IndexCandidate } from '#pipeline/index-budget.types.js';
import { applyMigrations } from '#system/sqlite-migrations.js';
import { describeChannelIndexUsageContract } from '#test/contracts/channel-index-usage.contract.js';
import { advancePackage } from '#test/helpers/publish.js';

// 0010_package_index_cost (docs/05, docs/04 §3.1) : coûts d'index des paquets, et leurs totaux par canal.

let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
});
afterEach(() => db.close());

const run = (sql: string, ...params: unknown[]) => db.prepare(sql).run(...params);

function insertRepository(id: string, format: string): void {
  run(
    `INSERT INTO repository (id, name, format, distro, sign_mode, origin_label, created_at)
     VALUES (?, ?, ?, 'd', ?, ?, 0)`,
    id,
    id,
    format,
    format === 'apk' ? 'preserve' : 'resign',
    id,
  );
  for (const channel of ['a', 'b']) {
    run('INSERT INTO channel (id, repo_id, name) VALUES (?, ?, ?)', `${id}-${channel}`, id, channel);
  }
}

let counter = 0;
function insertPackage(repoId: string, pkg: Omit<IndexCandidate, 'costs'>, state: PackageState = 'approved'): void {
  counter++;
  const sha256 = String(counter).padStart(64, '0');
  run(
    `INSERT INTO artifact (sha256, sha512, sha1, md5, size, format, created_at)
     VALUES (?, 'a', 'b', 'c', 1, (SELECT format FROM repository WHERE id = ?), 0)`,
    sha256,
    repoId,
  );
  run(
    `INSERT INTO package_version (id, repo_id, artifact, name, version, arch, metadata, state, origin, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, '{}', 'received', 'upload', 0, 0)`,
    pkg.packageId,
    repoId,
    sha256,
    pkg.name,
    String(counter),
    pkg.arch,
  );
  tx(db, (t) => advancePackage(t, pkg.packageId, state, 1));
}

const record = (packageId: string, costs: IndexCosts) => tx(db, (t) => recordIndexCosts(t, packageId, costs));
const enter = (channelId: string, packageId: string) =>
  tx(db, (t) => addChannelEntry(t, channelId, packageId, null, 1));

describeChannelIndexUsageContract(() => {
  migrateDatabase(db, 1);
  insertRepository('canal', 'apk');
  return {
    usage: new ChannelCostUsage(db, 'listed'),
    list(channelId, pkg) {
      insertPackage('canal', pkg);
      record(pkg.packageId, pkg.costs);
      enter(channelId, pkg.packageId);
    },
  };
});

describe('table package_index_cost', () => {
  beforeEach(() => {
    migrateDatabase(db, 1);
    insertRepository('apk', 'apk');
    insertPackage('apk', { packageId: 'p', name: 'acme-a', arch: 'x86_64' });
  });

  it('relit les coûts enregistrés, remplacés par une nouvelle analyse', () => {
    expect(findIndexCosts(db, 'p')).toEqual({});
    record('p', { 'apk-resolution': 6, 'apk-directoryless': 0 });
    record('p', { 'apk-resolution': 7, 'apk-directoryless': 1 });
    expect(findIndexCosts(db, 'p')).toEqual({ 'apk-resolution': 7, 'apk-directoryless': 1 });
  });

  it.each([-1, 1.5, 'x', null, 2 ** 53])('la base refuse un coût de %s', (cost) => {
    const insert = () =>
      run("INSERT INTO package_index_cost (package_id, kind, cost) VALUES ('p', 'apk-resolution', ?)", cost);
    expect(insert).toThrow(/constraint failed/);
  });

  it('la base refuse un coût de nature inconnue, ou d un paquet absent', () => {
    const insert = (id: string, kind: string) => () =>
      run('INSERT INTO package_index_cost (package_id, kind, cost) VALUES (?, ?, 1)', id, kind);
    expect(insert('p', 'deb-poids')).toThrow(/CHECK/);
    expect(insert('absent', 'apk-resolution')).toThrow(/FOREIGN KEY/);
  });

  it('liste les paquets à publier ou en revue dont un coût manque', () => {
    insertPackage('apk', { packageId: 'partiel', name: 'acme-b', arch: 'x86_64' }, 'pending_review');
    insertPackage('apk', { packageId: 'complet', name: 'acme-c', arch: 'x86_64' });
    insertPackage('apk', { packageId: 'en-analyse', name: 'acme-d', arch: 'x86_64' }, 'scanning');
    record('partiel', { 'apk-resolution': 1 });
    record('complet', { 'apk-resolution': 1, 'apk-directoryless': 0 });
    expect(packagesWithoutCosts(db, 'apk', ['apk-resolution', 'apk-directoryless'])).toEqual(['p', 'partiel']);
  });
});

describe('totaux d un canal', () => {
  const query = {
    channelId: 'rpm-a',
    packageArchs: ['x86_64', 'noarch'],
    budget: { kind: 'rpm-index-bytes', counting: 'sum' },
    candidate: { packageId: 'candidat', name: 'acme-candidat' },
  } as const;
  const rpm = (packageId: string, cost: number) => {
    insertPackage('rpm', { packageId, name: packageId, arch: 'x86_64' });
    record(packageId, { 'rpm-index-bytes': cost });
  };
  const request = (packageId: string) => tx(db, (t) => requestResignature(t, { packageId, requestedBy: null, now: 2 }));
  beforeEach(() => {
    migrateDatabase(db, 1);
    insertRepository('rpm', 'rpm');
  });

  it('ajoute sur demande les paquets approuvés qui attendent leur re-signature', () => {
    rpm('attente-1', 10);
    rpm('attente-2', 200);
    rpm('sans-demande', 4000);
    request('attente-1');
    request('attente-2');
    expect(new ChannelCostUsage(db, 'listed').usage(query)).toBe(0);
    expect(new ChannelCostUsage(db, 'listed-and-awaiting').usage(query)).toBe(210);
  });

  it('ne compte pas un paquet en attente qui n est plus approuvé, ni celui d un autre dépôt', () => {
    insertRepository('autre', 'rpm');
    insertPackage('autre', { packageId: 'ailleurs', name: 'acme-x', arch: 'x86_64' });
    record('ailleurs', { 'rpm-index-bytes': 1 });
    rpm('retire', 10);
    request('ailleurs');
    request('retire');
    run("UPDATE package_version SET state = 'deleted' WHERE id = 'retire'");
    expect(new ChannelCostUsage(db, 'listed-and-awaiting').usage(query)).toBe(0);
  });

  it('lit un total sans parcourir les lignes de paquets, chargées de leurs métadonnées', () => {
    const columns = db.prepare("SELECT name FROM pragma_index_info('package_version_budget')").pluck().all();
    expect(columns).toEqual(['repo_id', 'state', 'arch', 'name', 'id']);
    const statements: string[] = [];
    const traced = openDatabase(':memory:', { create: true });
    try {
      migrateDatabase(traced, 1);
      const prepare = traced.prepare.bind(traced);
      traced.prepare = ((sql: string) => {
        statements.push(sql);
        return prepare(sql);
      }) as typeof traced.prepare;
      new ChannelCostUsage(traced, 'listed-and-awaiting').usage(query);
      const [sql = ''] = statements;
      const parameters = Array.from({ length: sql.split('?').length - 1 }, () => 'x');
      const plan = prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...parameters) as { detail: string }[];
      const onPackages = plan.map((step) => step.detail).filter((detail) => /\bp\b/.test(detail));
      expect(onPackages).toEqual([expect.stringContaining('USING COVERING INDEX package_version_budget')]);
    } finally {
      traced.close();
    }
  });
});

describe('migration d une base remplie', () => {
  it('garde les paquets, sans coût, et une base intègre', () => {
    applyMigrations(db, APP_MIGRATIONS.slice(0, 9), 1);
    insertRepository('apk', 'apk');
    insertPackage('apk', { packageId: 'ancien', name: 'acme-a', arch: 'x86_64' });
    enter('apk-a', 'ancien');
    expect(applyMigrations(db, APP_MIGRATIONS.slice(0, 10), 2)).toEqual(['0010_package_index_cost']);
    expect(packagesWithoutCosts(db, 'apk', ['apk-resolution'])).toEqual(['ancien']);
    expect(db.pragma('integrity_check', { simple: true })).toBe('ok');
    expect(db.pragma('foreign_key_check')).toEqual([]);
  });
});
