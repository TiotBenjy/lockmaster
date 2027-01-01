import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { eicarBytes, tarArchive, tarMember } from '../clamd-probe-streams.js';
import { CANARY_FILE, CANARY_NAME, CANARY_RELEASE, CANARY_VERSION } from './identity.js';
import type { CanarySample } from './types.js';

// Échantillon .apk v2 du canari (apk-v2(5)) : membre contrôle (.PKGINFO, sans blocs de fin), puis membre
// données qui contient le fichier de test. `datahash` est l'empreinte du membre données compressé, et la
// dernière ligne de .PKGINFO (docs/03 §4.1). Pas de membre de signature : le canari n'est jamais publié.

const TRAPPED_STREAM = 'data.tar';

function pkginfoText(datahash: string): string {
  const lines = [
    ['pkgname', CANARY_NAME],
    ['pkgver', `${CANARY_VERSION}-r${CANARY_RELEASE}`],
    ['arch', 'noarch'],
    ['datahash', datahash],
  ];
  return lines.map(([key, value]) => `${key} = ${value}\n`).join('');
}

export function apkSample(): CanarySample {
  const data = gzipSync(tarArchive([tarMember(CANARY_FILE, eicarBytes())]));
  const datahash = createHash('sha256').update(data).digest('hex');
  const control = gzipSync(tarMember('.PKGINFO', Buffer.from(pkginfoText(datahash), 'utf8')));
  return { bytes: Buffer.concat([control, data]), trappedStream: TRAPPED_STREAM };
}
