import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { all, qb } from '#db/query.js';
import { countEpss, countKev, feedState } from '#db/repos/feeds.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { enrichVulnerabilities, FEED_MAX_AGE_MS } from '#scan/feeds/enrichment.js';
import { enqueueFeedsRefresh, feedsRefreshJobHandler } from '#scan/feeds/job.js';
import { refreshEpss, refreshKev } from '#scan/feeds/refresh.js';
import { createFeedsRefresh } from '#scan/feeds/service.js';
import type { FeedFailureObserver, FeedRefreshDeps, FeedsJobDeps, VulnDatabaseSchedule } from '#scan/feeds/types.js';
import { FakeClock } from '#test/fakes/clock.js';
import { FAKE_HOSTNAMES, FakeOutboundHttp } from '#test/fakes/outbound-http.js';
import { testDeps } from '#test/helpers/deps.js';
import { epssGzip, epssOf, kevJson, kevOf } from '#test/helpers/feeds.js';
import type { SiteRoute, SiteScript } from '#test/helpers/http-site.types.js';

const NOW = new Date('2026-12-31T03:00:00Z');
const KEV_PATH = '/kev.json';
const EPSS_PATH = '/epss.csv.gz';
const SOURCES = {
  kevUrl: `https://${FAKE_HOSTNAMES.main}${KEV_PATH}`,
  epssUrl: `https://${FAKE_HOSTNAMES.main}${EPSS_PATH}`,
  redirectHosts: [],
  timeoutMs: 5_000,
};

const body = (bytes: Uint8Array): SiteRoute => ({ kind: 'body', body: bytes });
const site = (routes: Record<string, SiteRoute>): SiteScript => ({ main: routes, other: {} });

async function codeOf(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof LockmasterError) return error.code;
    throw error;
  }
  throw new Error('aucune erreur levée');
}

/** Mise en file de la mise à jour de la base Grype, comptée. */
function scheduleSpy(installed: boolean): VulnDatabaseSchedule & { enqueued: () => number } {
  let enqueued = 0;
  return {
    enqueue: () => {
      enqueued++;
    },
    isInstalled: () => installed,
    enqueued: () => enqueued,
  };
}

let db: Db;
let http: FakeOutboundHttp;
let clock: FakeClock;
let deps: FeedRefreshDeps;

function auditActions(): string[] {
  return all(db, qb.selectFrom('audit_event').select(['action', 'target'])).map(
    ({ action, target }) => `${action} ${target ?? ''}`,
  );
}

beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, NOW.getTime());
  http = new FakeOutboundHttp(site({ [KEV_PATH]: body(kevOf(10)), [EPSS_PATH]: body(epssOf(10)) }));
  clock = new FakeClock(NOW);
  const { logger } = testDeps();
  deps = { db, http, recorder: new SqliteAuditLog(db), clock, logger, sources: SOURCES };
});

afterEach(() => db.close());

describe('rafraîchissement du catalogue KEV', () => {
  it('remplace la table, enregistre l état du flux et audite, dans la même transaction', async () => {
    const result = await refreshKev(deps);
    expect(result).toEqual({ feed: 'kev', status: 'updated', version: '2026.12.30', count: 10 });
    expect(countKev(db)).toBe(10);
    expect(feedState(db, 'kev')).toMatchObject({ version: '2026.12.30', fetchedAt: NOW.getTime() });
    expect(feedState(db, 'kev')?.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(auditActions().filter((entry) => entry.startsWith('feeds.'))).toEqual(['feeds.refresh kev']);
  });

  it('un contenu identique n est pas réécrit : seule la date de lecture avance, sans audit', async () => {
    await refreshKev(deps);
    clock.advance(86_400_000);
    const result = await refreshKev(deps);
    expect(result.status).toBe('unchanged');
    expect(feedState(db, 'kev')?.fetchedAt).toBe(NOW.getTime() + 86_400_000);
    expect(auditActions().filter((entry) => entry.startsWith('feeds.'))).toHaveLength(1);
  });

  it('une nouvelle version remplace l ancienne en entier', async () => {
    await refreshKev(deps);
    http.serve(
      site({ [KEV_PATH]: body(kevJson(Array.from({ length: 8 }, (_, i) => ({ cveID: `CVE-2027-${5000 + i}` })))) }),
    );
    await refreshKev(deps);
    expect(enrichVulnerabilities(db, ['CVE-2026-1000', 'CVE-2027-5000'], clock.now().getTime())).toEqual(
      new Map([
        ['CVE-2026-1000', { inKev: false, epss: null, epssPercentile: null }],
        ['CVE-2027-5000', { inKev: true, epss: null, epssPercentile: null }],
      ]),
    );
  });

  it.each([
    ['format invalide', body(new TextEncoder().encode('{"catalogVersion":1}')), 'FEED_INVALID'],
    ['réponse HTTP en erreur', { kind: 'body', status: 503, body: '' } as const, 'NET_HTTP_STATUS'],
    ['flux réduit de plus de moitié', body(kevOf(4)), 'FEED_SHRUNK'],
  ])('%s : échec, et les données en place sont gardées', async (_label, route, code) => {
    await refreshKev(deps);
    const before = feedState(db, 'kev');
    http.serve(site({ [KEV_PATH]: route }));
    clock.advance(60_000);
    expect(await codeOf(refreshKev(deps))).toBe(code);
    expect(countKev(db)).toBe(10);
    expect(feedState(db, 'kev')).toEqual(before);
    expect(auditActions().filter((entry) => entry.startsWith('feeds.'))).toHaveLength(1);
  });

  it('accepte une réduction modérée', async () => {
    await refreshKev(deps);
    http.serve(site({ [KEV_PATH]: body(kevOf(6)) }));
    expect((await refreshKev(deps)).count).toBe(6);
  });

  it('suit une redirection vers un hôte de redirect_hosts, et seulement celui-là', async () => {
    const redirected: SiteScript = {
      main: { [KEV_PATH]: { kind: 'redirect', host: 'other', path: '/mirror/kev.json' } },
      other: { '/mirror/kev.json': body(kevOf(3)) },
    };
    http.serve(redirected);
    expect(await codeOf(refreshKev(deps))).toBe('NET_REDIRECT_REFUSED');
    const allowed = { ...deps, sources: { ...SOURCES, redirectHosts: [FAKE_HOSTNAMES.other] } };
    expect((await refreshKev(allowed)).count).toBe(3);
  });

  it('enrichissement : KEV inconnu (null) tant que le catalogue n a jamais été chargé', async () => {
    expect(enrichVulnerabilities(db, ['CVE-2026-1000'], clock.now().getTime()).get('CVE-2026-1000')?.inKev).toBeNull();
    await refreshKev(deps);
    expect(enrichVulnerabilities(db, ['CVE-2026-1000'], clock.now().getTime()).get('CVE-2026-1000')?.inKev).toBe(true);
  });
});

describe('constats sans CVE', () => {
  it('KEV et EPSS restent inconnus (null) sur un avis sans CVE, même flux frais (docs/04 §2.4)', async () => {
    await refreshKev(deps);
    await refreshEpss(deps);
    const ids = ['TEMP-0000000-ABCDEF', 'ALAS-2026-1234', 'FEDORA-2026-0123456789'];
    const enrichment = enrichVulnerabilities(db, ids, clock.now().getTime());
    for (const id of ids) expect(enrichment.get(id)).toEqual({ inKev: null, epss: null, epssPercentile: null });
  });
});

describe('âge des flux', () => {
  it('un flux non relu depuis plus de FEED_MAX_AGE_MS redevient inconnu (null), KEV comme EPSS', async () => {
    expect(FEED_MAX_AGE_MS).toBe(7 * 86_400_000);
    await refreshKev(deps);
    await refreshEpss(deps);
    const known = { inKev: true, epss: 0.00043, epssPercentile: 0.12 };
    clock.advance(FEED_MAX_AGE_MS);
    expect(enrichVulnerabilities(db, ['CVE-2026-1000'], clock.now().getTime()).get('CVE-2026-1000')).toEqual(known);
    clock.advance(1);
    expect(enrichVulnerabilities(db, ['CVE-2026-1000'], clock.now().getTime()).get('CVE-2026-1000')).toEqual({
      inKev: null,
      epss: null,
      epssPercentile: null,
    });
  });

  it('une relecture au contenu inchangé compte comme un chargement réussi', async () => {
    await refreshKev(deps);
    clock.advance(FEED_MAX_AGE_MS);
    await refreshKev(deps);
    clock.advance(1);
    expect(enrichVulnerabilities(db, ['CVE-2026-1000'], clock.now().getTime()).get('CVE-2026-1000')?.inKev).toBe(true);
  });
});

describe('rafraîchissement des scores EPSS', () => {
  it('insère toutes les lignes par lots et garde la version du modèle et la date', async () => {
    http.serve(site({ [EPSS_PATH]: body(epssOf(1_234)) }));
    const result = await refreshEpss(deps);
    expect(result).toMatchObject({ status: 'updated', count: 1_234 });
    expect(result.version).toBe('v2025.03.14 2026-12-31T12:55:00Z');
    expect(countEpss(db)).toBe(1_234);
    expect(enrichVulnerabilities(db, ['CVE-2026-2233'], clock.now().getTime()).get('CVE-2026-2233')).toEqual({
      inKev: null,
      epss: 0.00043,
      epssPercentile: 0.12,
    });
  });

  it('remplace un fichier complet de taille réelle (440 000 lignes) en quelques secondes', async () => {
    const rows = Array.from({ length: 440_000 }, (_, index) => `CVE-2026-${100_000 + index},0.5,0.5`);
    http.serve(site({ [EPSS_PATH]: body(epssGzip(rows)) }));
    const started = Date.now();
    expect((await refreshEpss(deps)).count).toBe(440_000);
    expect(Date.now() - started).toBeLessThan(15_000);
    expect(countEpss(db)).toBe(440_000);
  }, 30_000);

  it('un fichier invalide laisse les scores en place', async () => {
    await refreshEpss(deps);
    http.serve(site({ [EPSS_PATH]: body(epssGzip(['CVE-2026-1000,2,0.5'])) }));
    expect(await codeOf(refreshEpss(deps))).toBe('FEED_INVALID');
    expect(countEpss(db)).toBe(10);
  });
});

describe('job feeds.refresh', () => {
  const job = { id: 'job', kind: 'feeds.refresh', payload: {}, state: 'running', attempts: 1, runAfter: 0 } as const;
  const run = (jobDeps: FeedsJobDeps) =>
    feedsRefreshJobHandler(jobDeps)({ ...job, error: null, dedupeKey: null }, new AbortController().signal);

  it('rafraîchit KEV puis EPSS', async () => {
    await run({ ...deps, offline: false });
    expect(countKev(db)).toBe(10);
    expect(countEpss(db)).toBe(10);
  });

  it('l échec d un flux n empêche pas les autres ; le job échoue à la fin et prévient l observateur', async () => {
    http.serve(site({ [EPSS_PATH]: body(epssOf(5)) }));
    const failures: string[] = [];
    const observer: FeedFailureObserver = { feedFailed: (feed, code) => failures.push(`${feed} ${code}`) };
    const vulnDatabase = scheduleSpy(true);
    expect(await codeOf(run({ ...deps, offline: false, observer, vulnDatabase }))).toBe('FEEDS_REFRESH_FAILED');
    expect(failures).toEqual(['kev NET_HTTP_STATUS']);
    expect(countEpss(db)).toBe(5);
    expect(vulnDatabase.enqueued()).toBe(1);
  });

  it('met la mise à jour de la base Grype en file au lieu de l exécuter : le job ne l attend pas', async () => {
    const vulnDatabase = scheduleSpy(true);
    await run({ ...deps, offline: false, vulnDatabase });
    expect(vulnDatabase.enqueued()).toBe(1);
  });

  it('hors ligne : aucun téléchargement', async () => {
    await run({ ...deps, offline: true });
    expect(http.requested).toEqual([]);
    expect(countKev(db)).toBe(0);
  });

  describe('suite de la chaîne (re-matching, docs/04 §5)', () => {
    function follower(): { databasesUpdated: () => void; count: () => number } {
      let followed = 0;
      return {
        databasesUpdated: () => {
          followed++;
        },
        count: () => followed,
      };
    }

    it('sans mise à jour en ligne de la base Grype, prévenue à la fin d un rafraîchissement réussi', async () => {
      const spy = follower();
      await run({ ...deps, offline: false, databasesUpdated: spy.databasesUpdated });
      expect(spy.count()).toBe(1);
    });

    it('hors ligne, prévenue aussi : les bases importées servent au re-matching', async () => {
      const spy = follower();
      await run({ ...deps, offline: true, databasesUpdated: spy.databasesUpdated });
      expect(spy.count()).toBe(1);
    });

    it('avec la base Grype en ligne, c est grype.db_update qui la prévient', async () => {
      const spy = follower();
      await run({ ...deps, offline: false, vulnDatabase: scheduleSpy(true), databasesUpdated: spy.databasesUpdated });
      expect(spy.count()).toBe(0);
    });

    it('un flux en échec la prévient quand même : le re-matching ne dépend pas de KEV ni d EPSS', async () => {
      http.serve(site({ [EPSS_PATH]: body(epssOf(5)) }));
      const spy = follower();
      expect(await codeOf(run({ ...deps, offline: false, databasesUpdated: spy.databasesUpdated }))).toBe(
        'FEEDS_REFRESH_FAILED',
      );
      expect(spy.count()).toBe(1);
    });

    it('base Grype en ligne mais sa mise en file échoue : prévenue par ce job', async () => {
      const spy = follower();
      const vulnDatabase = {
        enqueue: () => {
          throw new LockmasterError('DB_BUSY', 'base occupée');
        },
        isInstalled: () => true,
      };
      await codeOf(run({ ...deps, offline: false, vulnDatabase, databasesUpdated: spy.databasesUpdated }));
      expect(spy.count()).toBe(1);
    });
  });

  it('un seul rafraîchissement attend à la fois', () => {
    const now = NOW.getTime();
    expect(tx(db, (t) => enqueueFeedsRefresh(t, { id: 'a', now, createdBy: null }))).toBe(true);
    expect(tx(db, (t) => enqueueFeedsRefresh(t, { id: 'b', now, createdBy: null }))).toBe(false);
  });
});

describe('planification de feeds.refresh', () => {
  const queued = () => all(db, qb.selectFrom('job').select('kind').where('kind', '=', 'feeds.refresh')).length;
  const service = (offline: boolean, vulnDatabase?: VulnDatabaseSchedule) => {
    let notified = 0;
    let ids = 0;
    const jobDeps: FeedsJobDeps = { ...deps, offline };
    const feeds = createFeedsRefresh({
      jobDeps: vulnDatabase === undefined ? jobDeps : { ...jobDeps, vulnDatabase },
      newId: () => `job-${ids++}`,
      refreshAt: { hour: 3, minute: 0 },
      notifyJobs: () => {
        notified++;
      },
    });
    return { feeds, notified: () => notified };
  };

  it('met un rafraîchissement en file au démarrage si un flux n a jamais été lu', () => {
    const { feeds, notified } = service(false);
    feeds.start();
    feeds.stop();
    expect(queued()).toBe(1);
    expect(notified()).toBe(1);
  });

  it('n en met pas quand les deux flux ont déjà été lus', async () => {
    await refreshKev(deps);
    await refreshEpss(deps);
    const { feeds } = service(false);
    feeds.start();
    feeds.stop();
    expect(queued()).toBe(0);
  });

  it('hors ligne : rien au démarrage', () => {
    const vulnDatabase = scheduleSpy(false);
    const { feeds } = service(true, vulnDatabase);
    feeds.start();
    feeds.stop();
    expect(queued()).toBe(0);
    expect(vulnDatabase.enqueued()).toBe(0);
  });

  it('met la mise à jour de la base Grype en file au démarrage si aucune base n est installée', async () => {
    await refreshKev(deps);
    await refreshEpss(deps);
    const missing = scheduleSpy(false);
    const { feeds } = service(false, missing);
    feeds.start();
    feeds.stop();
    expect(missing.enqueued()).toBe(1);
    const installed = scheduleSpy(true);
    const second = service(false, installed);
    second.feeds.start();
    second.feeds.stop();
    expect(installed.enqueued()).toBe(0);
  });
});
