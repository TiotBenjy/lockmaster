import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { apkFormat } from '../../../../src/formats/apk/format.js';
import { DEFAULT_LIMITS } from '../../../../src/formats/common/limits.js';
import { BufferSource } from '../../../../src/formats/common/source.js';
import { buildApk, DEFAULT_DATA, DEFAULT_PKGINFO, pkginfoText } from '../../../fixtures/builders/apk.js';
import { buildTar, type TarSpec } from '../../../fixtures/builders/tar.js';

// Outils communs aux tests du premier en-tête du membre contrôle APK (script forgé, ADR-0017).

const data = gzipSync(buildTar(DEFAULT_DATA));
const datahash = createHash('sha256').update(data).digest('hex');

export const pkginfo: TarSpec = { path: '.PKGINFO', data: pkginfoText(DEFAULT_PKGINFO, datahash) };
export const ELF = '\x7fELF\x02\x01\x01';

/** Code de l'erreur levée par le parseur, ou « aucune erreur ». */
export async function codeOf(bytes: Uint8Array): Promise<string> {
  try {
    await apkFormat.parse(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${String(error)}`;
  }
}

/** .apk dont le membre contrôle est `entries`, données par défaut. */
export const apkWith = (entries: readonly TarSpec[]) => buildApk({ controlEntries: entries });

/** Membre contrôle dont le premier en-tête reçoit chaque `[offset, octets latin1]`, somme de contrôle recalculée. */
export function patchedControl(patches: readonly (readonly [number, string])[]): Buffer {
  const tar = Buffer.from(buildTar([pkginfo], { endMarker: false }));
  for (const [offset, bytes] of patches) tar.write(bytes, offset, 'latin1');
  tar.fill(0x20, 148, 156);
  const sum = tar.subarray(0, 512).reduce((total, byte) => total + byte, 0);
  tar.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'latin1');
  return tar;
}

/** .apk sans signature formé du membre contrôle donné et des données par défaut. */
export const apkFromControl = (control: Buffer) => Buffer.concat([gzipSync(control), data]);

export const patchedFirstHeader = (offset: number, bytes: string) => apkFromControl(patchedControl([[offset, bytes]]));
