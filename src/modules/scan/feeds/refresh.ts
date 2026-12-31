import { createHash } from 'node:crypto';
import type { Db } from '#db/connection.js';
import { countEpss, countKev, feedState, putFeedState, replaceEpss, replaceKev } from '#db/repos/feeds.js';
import { type Tx, tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { parseEpss } from './epss.js';
import { parseKev } from './kev.js';
import type { FeedName, FeedRefreshDeps, FeedRefreshResult } from './types.js';

// Rafraîchissement d'un flux (docs/04 §6) : téléchargement par le client sortant, validation complète, puis
// remplacement de la table, état du flux et audit dans une seule transaction. Tout échec (réseau, format,
// fichier anormalement réduit) laisse en place la version précédente. Un contenu identique (même sha256)
// n'est ni relu ni réécrit : seule la date de lecture avance.

/** Taille maximale téléchargée : le catalogue KEV fait environ 1,5 Mo, le fichier EPSS environ 3 Mo. */
const MAX_KEV_BYTES = 32 * 1024 * 1024;
const MAX_EPSS_BYTES = 64 * 1024 * 1024;
/**
 * Un flux qui perd plus de la moitié de ses entrées d'un coup est tenu pour tronqué ou anormal : KEV ne
 * retire presque jamais d'entrée, EPSS en ajoute chaque jour.
 */
const MIN_KEPT_RATIO = 0.5;

interface ParsedFeed<Row> {
  readonly version: string;
  readonly rows: readonly Row[];
}

interface FeedSpec<Row> {
  readonly name: FeedName;
  readonly url: string;
  readonly maxBytes: number;
  readonly parse: (bytes: Uint8Array) => ParsedFeed<Row>;
  readonly count: (db: Db) => number;
  readonly replace: (t: Tx, rows: readonly Row[]) => void;
}

function sha256Of(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function assertNotShrunk(name: FeedName, before: number, after: number): void {
  const isShrunk = before > 0 && after < before * MIN_KEPT_RATIO;
  if (isShrunk) {
    throw new LockmasterError('FEED_SHRUNK', `${name} : ${after} entrées contre ${before} en place, flux refusé`);
  }
}

async function refreshFeed<Row>(
  deps: FeedRefreshDeps,
  spec: FeedSpec<Row>,
  signal: AbortSignal | undefined,
): Promise<FeedRefreshResult> {
  const { db, clock, logger, sources } = deps;
  const request = { maxBytes: spec.maxBytes, timeoutMs: sources.timeoutMs, redirectHosts: sources.redirectHosts };
  const { body } = await deps.http.get(spec.url, signal === undefined ? request : { ...request, signal });
  const sha256 = sha256Of(body);
  const now = clock.now().getTime();
  const previous = feedState(db, spec.name);

  if (previous !== undefined && previous.sha256 === sha256) {
    tx(db, (t) => putFeedState(t, { ...previous, fetchedAt: now }));
    logger.info({ event: 'feeds.unchanged', feed: spec.name });
    return { feed: spec.name, status: 'unchanged', version: previous.version ?? '', count: spec.count(db) };
  }

  const { version, rows } = spec.parse(body);
  assertNotShrunk(spec.name, spec.count(db), rows.length);
  tx(db, (t) => {
    spec.replace(t, rows);
    putFeedState(t, { name: spec.name, version, fetchedAt: now, sha256 });
    deps.recorder.record(t, {
      at: now,
      actor: 'system',
      ip: null,
      action: 'feeds.refresh',
      target: spec.name,
      details: { version, count: rows.length, sha256 },
    });
  });
  logger.info({ event: 'feeds.updated', feed: spec.name, version, count: rows.length });
  return { feed: spec.name, status: 'updated', version, count: rows.length };
}

export function refreshKev(deps: FeedRefreshDeps, signal?: AbortSignal): Promise<FeedRefreshResult> {
  return refreshFeed(
    deps,
    {
      name: 'kev',
      url: deps.sources.kevUrl,
      maxBytes: MAX_KEV_BYTES,
      parse: (bytes) => {
        const catalog = parseKev(bytes);
        return { version: catalog.catalogVersion, rows: catalog.entries };
      },
      count: countKev,
      replace: replaceKev,
    },
    signal,
  );
}

export function refreshEpss(deps: FeedRefreshDeps, signal?: AbortSignal): Promise<FeedRefreshResult> {
  return refreshFeed(
    deps,
    {
      name: 'epss',
      url: deps.sources.epssUrl,
      maxBytes: MAX_EPSS_BYTES,
      parse: (bytes) => {
        const scores = parseEpss(bytes);
        return { version: `${scores.modelVersion} ${scores.scoreDate}`, rows: scores.entries };
      },
      count: countEpss,
      replace: replaceEpss,
    },
    signal,
  );
}
