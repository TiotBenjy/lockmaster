import { randomBytes } from 'node:crypto';
import { chmodSync, copyFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { eicar } from '#test/helpers/malware-samples.js';
import { engine, engineRun, pinnedImage } from '../support/containers.js';

// Service clamav durci (SEC-14, docs/08 §ClamAV) avec l'image épinglée, tel que le définissent
// deploy/compose.yaml (compte 100:10103, socket du groupe 10103) et les quadlets (même UserNS que
// l'application) : aucune capacité, système en lecture seule, clamd sans réseau, freshclam seul à écrire la
// base. Les options reprennent celles des livrables ; test/integration/deploy-clamav-hardening.test.ts
// vérifie que les livrables les portent.

const CLAMAV = pinnedImage('CLAMAV');
const NGINX = pinnedImage('NGINX_UNPRIVILEGED');
const ROOT = join(import.meta.dirname, '../../..');
const suffix = randomBytes(4).toString('hex');
const work = mkdtempSync(join(tmpdir(), 'lockmaster-clamav-hardened-'));
const isPodman = engine === 'podman';
const APP_GROUP_OF_SOCKET = '10103';
const CLAMD_UID = '10003';

const HARDENING = ['--read-only', '--tmpfs', '/tmp', '--cap-drop=ALL', '--security-opt', 'no-new-privileges:true'];
const volumes: string[] = [];
const containers: string[] = [];

async function createVolume(name: string, options: string[] = []): Promise<string> {
  const volume = `lockmaster-e2e-${name}-${suffix}`;
  await engineRun(['volume', 'create', ...options.flatMap((option) => ['--opt', option]), volume]);
  volumes.push(volume);
  return volume;
}

async function startClamd(args: string[], db: string, sock: string): Promise<string> {
  const name = `lockmaster-e2e-clamav-${suffix}-${containers.length}`;
  await engineRun([
    'run',
    '-d',
    '--name',
    name,
    ...HARDENING,
    '--network',
    'none',
    ...args,
    '-v',
    `${db}:/var/lib/clamav:ro`,
    '-v',
    `${sock}:/run/clamav:z`,
    '-v',
    `${join(ROOT, 'deploy/clamav/clamd.conf')}:/etc/clamav/clamd.conf:ro,z`,
    '--entrypoint',
    '/usr/sbin/clamd',
    CLAMAV,
    '--foreground',
  ]);
  containers.push(name);
  return name;
}

/** Commande clamdscan lancée par un compte donné (l'application ou un voisin), avec le socket partagé. */
async function clamdscan(sock: string, clientArgs: string[], script: string, input?: Uint8Array): Promise<string> {
  return engineRun(
    [
      'run',
      '-i',
      '--rm',
      '--network',
      'none',
      ...clientArgs,
      '-v',
      `${sock}:/run/clamav:z`,
      '-v',
      `${join(work, 'client.conf')}:/client.conf:ro,z`,
      '--entrypoint',
      'sh',
      CLAMAV,
      '-c',
      script,
    ],
    input,
  );
}

const PING = 'clamdscan --ping 1 -c /client.conf >/dev/null 2>&1 && echo up || echo down';
const SCAN_STDIN = 'clamdscan --stream -c /client.conf - 2>&1; echo "exit=$?"';
const LIST_SOCKET = 'ls -ln /run/clamav';

async function waitUntilAnswering(sock: string, clientArgs: string[], container: string): Promise<void> {
  const deadline = Date.now() + 240_000;
  while (Date.now() < deadline) {
    if ((await clamdscan(sock, clientArgs, PING)).trim() === 'up') return;
    await new Promise((resolve) => setTimeout(resolve, 2000));
  }
  throw new Error(`clamd ne répond pas :\n${await engineRun(['logs', container]).catch(() => '')}`);
}

beforeAll(() => {
  writeFileSync(join(work, 'client.conf'), 'LocalSocket /run/clamav/clamd.sock\n', { mode: 0o644 });
  chmodSync(work, 0o755);
}, 30_000);

afterAll(async () => {
  for (const name of containers) await engineRun(['rm', '-f', '-t', '0', name]).catch(() => undefined);
  for (const volume of volumes) await engineRun(['volume', 'rm', '-f', volume]).catch(() => undefined);
  rmSync(work, { recursive: true, force: true });
}, 120_000);

/** Met à jour la base du volume avec freshclam durci (options de clamav-update) : rend la sortie de freshclam. */
async function updateDatabase(db: string): Promise<string> {
  copyFileSync(join(ROOT, 'deploy/clamav/freshclam.conf'), join(work, 'freshclam.conf'));
  return engineRun([
    'run',
    '--rm',
    ...HARDENING,
    '--user',
    '100:101',
    '-v',
    `${db}:/var/lib/clamav`,
    '-v',
    `${join(work, 'freshclam.conf')}:/etc/clamav/freshclam.conf:ro,z`,
    '--entrypoint',
    '/usr/bin/freshclam',
    CLAMAV,
    '--foreground',
    '--stdout',
  ]);
}

const listDatabase = (db: string) =>
  engineRun(['run', '--rm', '-v', `${db}:/db`, '--entrypoint', 'ls', CLAMAV, '-1', '/db']);

describe('freshclam durci (service clamav-update)', () => {
  it('met à jour la base dans le volume avec un système en lecture seule, sans capacité, sous le compte clamav', async () => {
    const db = await createVolume('db-update');
    const output = await updateDatabase(db);
    expect(output).toMatch(/daily\.c[lv]d (updated|database available)|daily\.c[lv]d database is up-to-date/);
    const listing = await listDatabase(db);
    expect(listing).toContain('freshclam.dat');
    expect(listing).toMatch(/^main\.c[lv]d$/m);
  }, 600_000);
});

describe('clamd durci, compose : compte 10003:10103, socket du groupe 10103', () => {
  const APPLICATION = ['--user', '10001:10101', '--group-add', APP_GROUP_OF_SOCKET];
  let sock: string;
  let clamd: string;
  let updatedListing = '';
  let database = '';

  beforeAll(async () => {
    // Base mise à jour par freshclam (fichiers .cld des mises à jour différentielles) : OfficialDatabaseOnly
    // de clamd.conf doit la charger.
    const db = await createVolume('db');
    await updateDatabase(db);
    database = db;
    updatedListing = await listDatabase(db);
    sock = await createVolume('sock', [
      'type=tmpfs',
      'device=tmpfs',
      `o=uid=${CLAMD_UID},gid=${APP_GROUP_OF_SOCKET},mode=0750`,
    ]);
    clamd = await startClamd(['--user', `${CLAMD_UID}:${APP_GROUP_OF_SOCKET}`, '--pids-limit', '512'], db, sock);
    await waitUntilAnswering(sock, APPLICATION, clamd);
  }, 300_000);

  it('charge la base mise à jour par freshclam (.cld) malgré OfficialDatabaseOnly', async () => {
    expect(updatedListing).toMatch(/^daily\.cld$/m);
    const info = await engineRun([
      'run',
      '--rm',
      '-v',
      `${database}:/db:ro`,
      '--entrypoint',
      'sigtool',
      CLAMAV,
      '--info=/db/daily.cld',
    ]);
    const fileVersion = /Version: (\d+)/.exec(info)?.[1];
    const daemonVersion = /^ClamAV [^/]+\/(\d+)\//m.exec(
      await clamdscan(sock, APPLICATION, 'clamdscan --version -c /client.conf'),
    )?.[1];
    expect(fileVersion).toBeDefined();
    expect(daemonVersion).toBe(fileVersion);
  });

  it("l'application (groupe ajouté) obtient FOUND sur EICAR par le socket", async () => {
    expect(await clamdscan(sock, APPLICATION, SCAN_STDIN, eicar())).toMatch(/FOUND[\s\S]*exit=1/);
    expect(await clamdscan(sock, APPLICATION, SCAN_STDIN, new TextEncoder().encode('contenu propre'))).toContain(
      'exit=0',
    );
  });

  it('le socket est en 660 au compte clamav et au groupe 10103 ; un compte hors groupe est refusé', async () => {
    expect(await clamdscan(sock, APPLICATION, LIST_SOCKET)).toMatch(/^srw-rw----\s+1\s+10003\s+10103\s.*clamd\.sock$/m);
    const outsider = ['--user', '10001:10101'];
    expect(await clamdscan(sock, outsider, PING)).toBe('down\n');
    expect(await clamdscan(sock, ['--user', '10002:10100'], PING)).toBe('down\n');
  });

  it('clamd tourne sans capacité, sans écriture possible hors /tmp, et ne crée aucun fichier dans la base', async () => {
    const status = await engineRun(['exec', clamd, 'grep', 'CapEff', '/proc/1/status']);
    expect(status).toMatch(/CapEff:\s+0{16}/);
    const write = await engineRun(['exec', clamd, 'sh', '-c', 'touch /etc/x 2>&1; touch /var/lib/clamav/x 2>&1; true']);
    expect(write).toMatch(/Read-only file system[\s\S]*Read-only file system/);
    const user = await engineRun(['exec', clamd, 'id', '-u']);
    expect(user.trim()).toBe(CLAMD_UID);
  });
});

// Identifiants du quadlet repo et du quadlet clamav : UID de subuid, seul le groupe hôte du compte est projeté.
const SUBUID_MAP = [
  '--uidmap',
  '0:1:65536',
  '--gidmap',
  '0:1:10101',
  '--gidmap',
  '10101:0:1',
  '--gidmap',
  '10102:10102:55434',
];

describe.skipIf(!isPodman)("clamd durci, quadlet : subuid et groupe hôte de l'application seulement", () => {
  const APPLICATION = ['--userns', 'keep-id:uid=10001,gid=10101'];
  let sock: string;
  let clamd: string;

  beforeAll(async () => {
    const db = await createVolume('db-quadlet');
    sock = await createVolume('sock-quadlet', ['type=tmpfs', 'device=tmpfs', 'o=uid=101,gid=0,mode=0750']);
    clamd = await startClamd(['--user', '100:10101', ...SUBUID_MAP], db, sock);
    await waitUntilAnswering(sock, APPLICATION, clamd);
  }, 300_000);

  it("l'application (keep-id, groupe hôte 10101) obtient FOUND ; le socket est en 660 au groupe 10101", async () => {
    expect(await clamdscan(sock, APPLICATION, SCAN_STDIN, eicar())).toMatch(/FOUND[\s\S]*exit=1/);
    expect(await clamdscan(sock, APPLICATION, LIST_SOCKET)).toMatch(/^srw-rw----\s+1\s+\d+\s+10101\s.*clamd\.sock$/m);
  });

  it('clamd ne tourne pas sous le compte hôte qui lance les quadlets', async () => {
    const hostUid = String(process.getuid?.());
    const top = (await engineRun(['top', clamd, 'huser']))
      .split('\n')
      .slice(1)
      .map((line) => line.trim());
    expect(top.filter((line) => line !== '')).not.toHaveLength(0);
    expect(top).not.toContain(hostUid);
    expect(top).not.toContain(userInfo().username);
    expect(top).not.toContain('root');
  });

  it("un conteneur d'un autre espace de noms (freshclam, nginx) ne peut pas s'y connecter", async () => {
    expect(await clamdscan(sock, ['--user', '100:101'], PING)).toBe('down\n');
    expect(await clamdscan(sock, ['--user', '150:150'], PING)).toBe('down\n');
  });
});

describe.skipIf(!isPodman)('quadlet repo : nginx en subuid, seul le groupe du compte lockmaster est projeté', () => {
  it('lit un fichier publié en 0640 par groupe (GIDMap + GroupAdd) ; sans la projection du groupe, accès refusé', async () => {
    const published = await createVolume('repo');
    const writer = ['run', '--rm', '--userns', 'keep-id:uid=10001,gid=10101', '-v', `${published}:/data:z`];
    // Le volume est créé vide : le dossier racine appartient à root de l'espace de noms, donc au compte hôte.
    const mountpoint = (await engineRun(['volume', 'inspect', published, '--format', '{{.Mountpoint}}'])).trim();
    await engineRun(['unshare', 'chown', '0:0', mountpoint]);
    await engineRun(['unshare', 'chmod', '2750', mountpoint]);
    await engineRun([...writer, '--entrypoint', 'sh', CLAMAV, '-c', 'umask 027 && echo publie > /data/fichier']);
    const reader = [
      'run',
      '--rm',
      '--network',
      'none',
      '-v',
      `${published}:/data:ro,z`,
      '--user',
      '101:101',
      '--entrypoint',
      'sh',
    ];
    const mapped = [...SUBUID_MAP, '--group-add', '10101'];
    const read = 'id -u; cat /data/fichier';
    expect(await engineRun([...reader, ...mapped, NGINX, '-c', read])).toBe('101\npublie\n');
    const withoutGroup = await engineRun([...reader, NGINX, '-c', `${read} 2>&1; true`]);
    expect(withoutGroup).toContain('Permission denied');
  }, 120_000);
});
