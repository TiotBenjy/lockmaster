import { gunzipSync } from 'node:zlib';
import { CVE_ID, decodeUtf8, feedInvalid } from './feed-format.js';
import type { EpssEntry, EpssScores } from './types.js';

// Scores EPSS de FIRST (docs/04 §6) : CSV gzip d'environ 440 000 lignes (20 Mo décompressés), précédé d'une ligne de
// commentaire `#model_version:...,score_date:...` puis de l'en-tête `cve,epss,percentile`. La version du
// modèle change (v2025.03.14 pour EPSS v4) : elle n'est gardée que comme métadonnée, jamais comparée.

/** Taille maximale du CSV décompressé : environ 20 Mo aujourd'hui. */
const MAX_CSV_BYTES = 64 * 1024 * 1024;
/** Ratio de décompression maximal (docs/02 §3.2) : un CSV se compresse autour de 5. */
const MAX_RATIO = 100;
/** Scores admis : environ 440 000 aujourd'hui. */
export const EPSS_MAX_ENTRIES = 2_000_000;
/** Lignes admises : commentaire, en-tête, scores, et la ligne vide après le dernier saut de ligne. */
const MAX_LINES = EPSS_MAX_ENTRIES + 3;
const NEWLINE = 0x0a;
const HEADER = 'cve,epss,percentile';
/** Valeur de métadonnée : ASCII imprimable court, sans virgule ni deux-points. */
const META_VALUE = /^[\x21-\x2b\x2d-\x39\x3b-\x7e]{1,64}$/;
const SCORE_DATE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}/;
/** Décimal ou notation scientifique, sans signe ni valeur spéciale (NaN, Infinity). */
const NUMBER = /^[0-9]+(?:\.[0-9]+)?(?:[eE]-?[0-9]{1,3})?$/;

function gunzipBounded(bytes: Uint8Array): Uint8Array {
  const maxOutputLength = Math.min(MAX_CSV_BYTES, bytes.length * MAX_RATIO);
  try {
    return gunzipSync(bytes, { maxOutputLength });
  } catch (error) {
    const isTooLarge = (error as NodeJS.ErrnoException).code === 'ERR_BUFFER_TOO_LARGE';
    if (isTooLarge) throw feedInvalid('EPSS : décompression au-delà de la taille permise', error);
    throw feedInvalid('EPSS : gzip illisible', error);
  }
}

/**
 * Refuse un fichier de trop de lignes avant de le décoder et de le découper : un CSV de 64 Mio de sauts
 * de ligne donnerait 64 millions de chaînes et épuiserait la mémoire du processus.
 */
function assertLineCount(csv: Uint8Array): void {
  let lines = 1;
  for (let offset = csv.indexOf(NEWLINE); offset !== -1; offset = csv.indexOf(NEWLINE, offset + 1)) {
    lines++;
    if (lines > MAX_LINES) throw feedInvalid('EPSS : trop de lignes');
  }
}

/** Métadonnées de la ligne de commentaire : paires `clé:valeur` séparées par des virgules. */
function parseComment(line: string): { modelVersion: string; scoreDate: string } {
  if (!line.startsWith('#')) throw feedInvalid('EPSS : ligne de commentaire absente');
  const fields = new Map<string, string>();
  for (const pair of line.slice(1).split(',')) {
    const separator = pair.indexOf(':');
    if (separator > 0) fields.set(pair.slice(0, separator), pair.slice(separator + 1));
  }
  const modelVersion = fields.get('model_version') ?? '';
  const scoreDate = fields.get('score_date') ?? '';
  if (!META_VALUE.test(modelVersion)) throw feedInvalid('EPSS : version du modèle absente ou illisible');
  const isReadableDate = /^[\x21-\x7e]{1,64}$/.test(scoreDate) && SCORE_DATE.test(scoreDate);
  if (!isReadableDate) throw feedInvalid('EPSS : date des scores absente ou illisible');
  return { modelVersion, scoreDate };
}

/** Probabilité ou centile : nombre entre 0 et 1 inclus. */
function unitValue(text: string | undefined, lineNumber: number): number {
  const value = Number(text);
  const isUnit = text !== undefined && NUMBER.test(text) && value >= 0 && value <= 1;
  if (!isUnit) throw feedInvalid(`EPSS : valeur hors de [0, 1] ligne ${lineNumber}`);
  return value;
}

function parseRow(line: string, lineNumber: number): EpssEntry {
  const columns = line.split(',');
  if (columns.length !== 3) throw feedInvalid(`EPSS : trois colonnes attendues ligne ${lineNumber}`);
  const [cveId = '', score, percentile] = columns;
  if (!CVE_ID.test(cveId)) throw feedInvalid(`EPSS : identifiant invalide ligne ${lineNumber}`);
  return { cveId, score: unitValue(score, lineNumber), percentile: unitValue(percentile, lineNumber) };
}

/** Valide le fichier gzip ; une entrée par CVE (la dernière l'emporte). */
export function parseEpss(bytes: Uint8Array): EpssScores {
  const csv = gunzipBounded(bytes);
  assertLineCount(csv);
  const lines = decodeUtf8(csv).split('\n');
  // Une seule fin de fichier tolérée : la ligne vide après le dernier saut de ligne.
  if (lines.at(-1) === '') lines.pop();
  const [comment = '', header = '', ...rows] = lines.map((line) => line.replace(/\r$/, ''));
  const { modelVersion, scoreDate } = parseComment(comment);
  if (header !== HEADER) throw feedInvalid('EPSS : en-tête inattendu');
  if (rows.length === 0) throw feedInvalid('EPSS : aucun score');
  // Le comptage des sauts de ligne laisse passer un score de plus quand le fichier ne finit pas par un saut de ligne.
  if (rows.length > EPSS_MAX_ENTRIES) throw feedInvalid('EPSS : trop de scores');
  const entries = new Map<string, EpssEntry>();
  rows.forEach((row, index) => {
    const entry = parseRow(row, index + 3);
    entries.set(entry.cveId, entry);
  });
  return { modelVersion, scoreDate, entries: [...entries.values()] };
}
