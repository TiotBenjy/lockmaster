// Empreintes du payload inscrites dans l'en-tête principal (tags.md et signatures_digests.md de la
// documentation de rpm 6.0). La signature d'en-tête ne lie le payload que par elles, et rpm 4.16, 4.19 et 6.0
// (essais avec `rpmkeys -K`) acceptent un paquet dont PAYLOADDIGEST est faux si PAYLOADDIGESTALT est
// l'empreinte du fichier stocké, même pour la seconde de deux valeurs ; PAYLOADSHA512ALT rachète de même un
// PAYLOADSHA512 faux. Un en-tête signé vaudrait alors pour deux payloads : chaque empreinte présente est unique,
// bien formée et vérifiée.

import { createHash, type Hash } from 'node:crypto';
import { FormatError } from '../common/errors.js';
import type { RpmHeader } from './header.js';
import type { PayloadDigestName, PayloadDigests } from './payload-digests.types.js';
import { PGP_HASH_SHA256, TAG } from './tags.js';

interface DigestTag {
  readonly name: PayloadDigestName;
  readonly tag: number;
  readonly algorithm: 'sha256' | 'sha512' | 'sha3-256';
  readonly isDecompressed: boolean;
}

const DIGEST_TAGS: readonly DigestTag[] = [
  { name: 'sha256', tag: TAG.PAYLOADDIGEST, algorithm: 'sha256', isDecompressed: false },
  { name: 'sha256Alt', tag: TAG.PAYLOADDIGESTALT, algorithm: 'sha256', isDecompressed: true },
  { name: 'sha512', tag: TAG.PAYLOADSHA512, algorithm: 'sha512', isDecompressed: false },
  { name: 'sha512Alt', tag: TAG.PAYLOADSHA512ALT, algorithm: 'sha512', isDecompressed: true },
  { name: 'sha3_256', tag: TAG.PAYLOADSHA3_256, algorithm: 'sha3-256', isDecompressed: false },
  { name: 'sha3_256Alt', tag: TAG.PAYLOADSHA3_256ALT, algorithm: 'sha3-256', isDecompressed: true },
];
const HEX_LENGTH = { sha256: 64, sha512: 128, 'sha3-256': 64 } as const;
const HEX = /^[0-9a-f]+$/;

const invalid = (reason: string): FormatError => new FormatError('FORMAT_INVALID', `paquet RPM : ${reason}`);

/** Lit les empreintes sans les comparer au payload : au plus une valeur bien formée par tag. */
export function readPayloadDigests(header: RpmHeader): PayloadDigests {
  const digests: Partial<Record<PayloadDigestName, string>> = {};
  for (const { name, tag, algorithm } of DIGEST_TAGS) {
    if (!header.has(tag)) continue;
    const [value = '', ...others] = header.strings(tag);
    if (others.length > 0 || value.length !== HEX_LENGTH[algorithm] || !HEX.test(value)) {
      throw invalid(`empreinte de payload ${name} mal formée`);
    }
    digests[name] = value;
  }
  // PAYLOADDIGESTALGO décrit PAYLOADDIGEST et PAYLOADDIGESTALT : ils vont ensemble ou sont tous absents.
  const algorithms = header.uint32(TAG.PAYLOADDIGESTALGO);
  const hasSha256 = digests.sha256 !== undefined || digests.sha256Alt !== undefined;
  const isSha256Declared = algorithms.length === 1 && algorithms[0] === PGP_HASH_SHA256;
  if (hasSha256 !== isSha256Declared || algorithms.length > 1) throw invalid('algorithme de PAYLOADDIGEST');
  return digests;
}

/** Empreintes du payload stocké ou décompressé, calculées au fil de la lecture puis comparées à l'en-tête. */
export class PayloadDigestCheck {
  readonly #checks: readonly { name: PayloadDigestName; expected: string; hash: Hash }[];

  constructor(digests: PayloadDigests, form: 'stored' | 'decompressed') {
    this.#checks = DIGEST_TAGS.filter(({ isDecompressed }) => isDecompressed === (form === 'decompressed')).flatMap(
      ({ name, algorithm }) => {
        const expected = digests[name];
        return expected === undefined ? [] : [{ name, expected, hash: createHash(algorithm) }];
      },
    );
  }

  update(chunk: Uint8Array): void {
    for (const { hash } of this.#checks) hash.update(chunk);
  }

  /** À appeler une fois, quand tout le payload est lu. */
  finish(): void {
    for (const { name, expected, hash } of this.#checks) {
      if (hash.digest('hex') !== expected) throw invalid(`empreinte de payload ${name} fausse`);
    }
  }
}

/** Laisse passer le payload stocké en calculant ses empreintes ; l'appelant appelle `finish` une fois tout lu. */
export async function* observed(
  payload: AsyncIterable<Uint8Array>,
  check: PayloadDigestCheck,
): AsyncGenerator<Uint8Array> {
  for await (const chunk of payload) {
    check.update(chunk);
    yield chunk;
  }
}

/**
 * Magies cpio lues par rpm : newc, newc avec somme, et l'en-tête réduit des fichiers de plus de 4 Gio et du format
 * 6 (format_v4.md et format_v6.md, documentation de rpm). rpm2archive de rpm 4.16 et 4.19 lit les deux premières
 * et ne lit pas 070703 ni 070707.
 */
const CPIO_MAGICS: ReadonlySet<string> = new Set(['070701', '070702', '07070X']);
const CPIO_MAGIC_BYTES = 6;

/** Ne rend aucun octet avant d'avoir reconnu une archive cpio ; un paquet sans fichier en a une aussi. */
async function* requireCpio(payload: AsyncIterable<Uint8Array>): AsyncGenerator<Uint8Array> {
  let start = Buffer.alloc(0);
  let isCpio = false;
  for await (const chunk of payload) {
    if (isCpio) {
      yield chunk;
      continue;
    }
    start = Buffer.concat([start, chunk]);
    if (start.length < CPIO_MAGIC_BYTES) continue;
    if (!CPIO_MAGICS.has(start.toString('latin1', 0, CPIO_MAGIC_BYTES))) break;
    isCpio = true;
    yield start;
  }
  if (!isCpio) throw invalid('payload décompressé autre que cpio');
}

/**
 * Laisse passer le payload décompressé et compare ses empreintes à la fin, et celles du payload stocké (`stored`) : comme pour toute erreur de flux,
 * le paquet n'est admis que si le flux est lu en entier. L'archive cpio est exigée parce que rpm compare les
 * empreintes ALT au payload stocké : celle d'un payload compressé deux fois vaudrait pour un second paquet, dont
 * le payload stocké serait notre payload décompressé.
 */
export async function* checkedPayload(
  payload: AsyncIterable<Uint8Array>,
  digests: PayloadDigests,
  stored: PayloadDigestCheck,
): AsyncGenerator<Uint8Array> {
  const check = new PayloadDigestCheck(digests, 'decompressed');
  for await (const chunk of requireCpio(payload)) {
    check.update(chunk);
    yield chunk;
  }
  stored.finish();
  check.finish();
}
