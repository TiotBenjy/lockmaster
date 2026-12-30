import { LockmasterError } from '#domain/errors.js';
import type { MalwareVerdict, SignatureVersion } from './types.js';

// Partie pure du protocole clamd (docs/04 §2.3) : adresse, découpage `zINSTREAM`, lecture des réponses.
// Commandes préfixées par `z` : chaque réponse se termine par un octet nul. Toute réponse qui n'est pas
// exactement l'une de celles attendues est une erreur (fail closed) : jamais un verdict « propre » par
// défaut.

export type ClamdEndpoint =
  | { readonly kind: 'unix'; readonly path: string }
  | { readonly kind: 'tcp'; readonly host: string; readonly port: number };

/** Taille d'un morceau `zINSTREAM` : bien en dessous de StreamMaxLength de clamd. */
export const INSTREAM_CHUNK_BYTES = 64 * 1024;
/** Une réponse de clamd tient en une ligne courte : au-delà, c'est une réponse inattendue. */
export const MAX_REPLY_BYTES = 1024;
/** Fin d'un flux `zINSTREAM` : un morceau de longueur nulle. */
export const END_OF_STREAM = new Uint8Array(4);

export const badResponse = (detail: string) =>
  new LockmasterError('CLAMAV_BAD_RESPONSE', `réponse inattendue de clamd (${detail})`);

/** `unix:///chemin` ou `tcp://hôte:port` (hôte IPv6 entre crochets), forme déjà validée par la config. */
export function parseClamdAddress(address: string): ClamdEndpoint {
  if (address.startsWith('unix://')) {
    const path = address.slice('unix://'.length);
    if (!path.startsWith('/') || path.includes('\0'))
      throw new LockmasterError('CLAMAV_ADDRESS_INVALID', 'adresse clamd invalide');
    return { kind: 'unix', path };
  }
  // tcp://hôte:port, l'hôte étant un nom, une IPv4 ou une IPv6 entre crochets.
  const tcp = /^tcp:\/\/(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):([0-9]{1,5})$/.exec(address);
  const port = Number(tcp?.[2]);
  if (tcp === null || tcp[1] === undefined || port < 1 || port > 65_535) {
    throw new LockmasterError('CLAMAV_ADDRESS_INVALID', 'adresse clamd invalide');
  }
  return { kind: 'tcp', host: tcp[1].replace(/^\[|\]$/g, ''), port };
}

/** Morceau `zINSTREAM` : longueur sur 4 octets gros-boutiste, puis les données. */
export function instreamFrame(data: Uint8Array): Uint8Array {
  const frame = new Uint8Array(4 + data.length);
  new DataView(frame.buffer).setUint32(0, data.length, false);
  frame.set(data, 4);
  return frame;
}

/** Accumule les octets reçus jusqu'à l'octet nul final ; refuse une réponse trop longue ou suivie d'octets. */
export class ReplyReader {
  readonly #parts: Uint8Array[] = [];
  #size = 0;

  /** Rend la réponse complète, ou `undefined` tant que l'octet nul n'est pas arrivé. */
  push(chunk: Uint8Array): string | undefined {
    const end = chunk.indexOf(0);
    if (end >= 0 && end !== chunk.length - 1) throw badResponse('octets après la fin de la réponse');
    this.#size += chunk.length;
    if (this.#size > MAX_REPLY_BYTES) throw badResponse('réponse trop longue');
    this.#parts.push(end >= 0 ? chunk.subarray(0, end) : chunk);
    if (end < 0) return undefined;
    return printableText(Buffer.concat(this.#parts));
  }
}

/** Texte ASCII imprimable seulement : un octet de contrôle ou non ASCII est une réponse inattendue. */
function printableText(bytes: Uint8Array): string {
  const isPrintable = bytes.every((byte) => byte >= 0x20 && byte <= 0x7e);
  if (!isPrintable) throw badResponse('caractères non imprimables');
  return Buffer.from(bytes).toString('latin1');
}

/** Nom de signature : sans espace ni caractère de contrôle, borné. */
const SIGNATURE = /^[\x21-\x7e]{1,256}$/;
/** Signatures que clamd rend quand il n'a pas tout analysé (AlertExceedsMax) : ce n'est pas un verdict. */
const LIMITS_EXCEEDED = 'Heuristics.Limits.Exceeded';

/** Verdict d'une réponse à `zINSTREAM`. */
export function scanVerdict(reply: string): MalwareVerdict {
  if (reply === 'stream: OK') return { status: 'clean' };
  if (reply === 'INSTREAM size limit exceeded. ERROR') {
    throw new LockmasterError('CLAMAV_STREAM_TOO_LARGE', 'flux plus grand que la limite de clamd (StreamMaxLength)');
  }
  const found = /^stream: (.+) FOUND$/.exec(reply);
  if (found?.[1] !== undefined && SIGNATURE.test(found[1])) {
    if (found[1].startsWith(LIMITS_EXCEEDED)) {
      throw new LockmasterError('CLAMAV_LIMITS_EXCEEDED', 'flux non analysé en entier par clamd (limites de taille)');
    }
    return { status: 'found', signature: found[1] };
  }
  if (reply.endsWith(' ERROR')) throw new LockmasterError('CLAMAV_ERROR', 'clamd a signalé une erreur');
  throw badResponse('verdict illisible');
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
/** `ClamAV <moteur>/<version de la base>/<date ctime de la base>`, ex. `ClamAV 1.4.6/28157/Sun Oct 18 06:24:14 2026`. */
const VERSION =
  /^ClamAV ([0-9][0-9A-Za-z.+~-]{0,63})\/([0-9]{1,10})\/[A-Z][a-z]{2} ([A-Z][a-z]{2}) +([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) ([0-9]{4})$/;

/**
 * Version rendue par `zVERSION`. La date est au format ctime, à l'heure locale du conteneur clamav :
 * elle est lue en UTC, ce qui suppose `TZ=UTC` pour clamav (docs/08). Une date impossible est refusée.
 */
export function signatureVersionOf(reply: string): SignatureVersion {
  const match = VERSION.exec(reply);
  if (match === null) throw badResponse('version illisible');
  const [, engine, database, monthName, ...fields] = match;
  const [day, hours, minutes, seconds, year] = fields.map(Number);
  const month = MONTHS.indexOf(monthName ?? '');
  if (engine === undefined || month < 0) throw badResponse('version illisible');
  const date = new Date(Date.UTC(year ?? 0, month, day, hours, minutes, seconds));
  if (!isSameUtcDate(date, [year, month, day, hours, minutes, seconds])) throw badResponse('date de base impossible');
  return { engine, databaseVersion: Number(database), databaseDate: date };
}

/** Vrai si `Date.UTC` n'a rien normalisé (31 février, 29 h, jour 0...). */
function isSameUtcDate(date: Date, expected: ReadonlyArray<number | undefined>): boolean {
  const actual = [
    date.getUTCFullYear(),
    date.getUTCMonth(),
    date.getUTCDate(),
    date.getUTCHours(),
    date.getUTCMinutes(),
    date.getUTCSeconds(),
  ];
  return actual.every((value, index) => value === expected[index]);
}
