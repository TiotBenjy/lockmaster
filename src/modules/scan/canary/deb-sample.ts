import { gzipSync } from 'node:zlib';
import { eicarBytes, tarArchive, tarMember } from '../clamd-probe-streams.js';
import { arArchive } from './archives.js';
import { CANARY_FILE, CANARY_NAME, CANARY_SUMMARY, CANARY_VERSION } from './identity.js';
import type { CanarySample } from './types.js';

// Échantillon .deb du canari (deb(5)) : debian-binary, control.tar.gz, puis data.tar.gz qui contient le
// fichier de test. clamd n'ouvre pas l'archive ar : seul data.tar décompressé par le lecteur .deb le montre.

const TRAPPED_STREAM = 'data.tar';

function controlText(): string {
  const fields = [
    ['Package', CANARY_NAME],
    ['Version', CANARY_VERSION],
    ['Architecture', 'all'],
    ['Maintainer', 'Lockmaster <canary@lockmaster.invalid>'],
    ['Description', CANARY_SUMMARY],
  ];
  return fields.map(([name, value]) => `${name}: ${value}\n`).join('');
}

export function debSample(): CanarySample {
  const control = tarArchive([tarMember('./control', Buffer.from(controlText(), 'utf8'))]);
  const data = tarArchive([tarMember(`./${CANARY_FILE}`, eicarBytes())]);
  const bytes = arArchive([
    { name: 'debian-binary', data: Buffer.from('2.0\n', 'latin1') },
    { name: 'control.tar.gz', data: gzipSync(control) },
    { name: 'data.tar.gz', data: gzipSync(data) },
  ]);
  return { bytes, trappedStream: TRAPPED_STREAM };
}
