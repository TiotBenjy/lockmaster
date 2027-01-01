import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

// SEC-14 et docs/08 §ClamAV : le service clamav est épinglé et durci dans compose et dans les quadlets.
// clamd (socket seul) et freshclam (mises à jour) sont deux conteneurs : clamd n'a aucun accès à Internet,
// freshclam n'a pas le socket. Le comportement réel est éprouvé par test/e2e/scan/clamav-hardened.test.ts.

const ROOT = join(import.meta.dirname, '../..');
const read = (path: string) => readFileSync(join(ROOT, path), 'utf8');
const quadlet = (file: string) => read(`deploy/quadlet/lockmaster/${file}`);
/** Lignes sans commentaire, entier ou en fin de ligne. */
const codeLines = (text: string) =>
  text
    .split('\n')
    .filter((line) => !/^\s*#/.test(line))
    .map((line) => line.replace(/\s+#.*$/, ''));

const compose = codeLines(read('deploy/compose.yaml')).join('\n');

function serviceBlock(name: string): string {
  const found = new RegExp(`^ {2}${name}:.*\\n((?: {4}.*\\n|\\s*\\n)+)`, 'm').exec(compose)?.[1];
  if (found === undefined) throw new Error(`service ${name} absent de compose.yaml`);
  return found;
}

const pinned = /^docker\.io\/clamav\/clamav@sha256:[0-9a-f]{64}$/;
const versionsImage = /^CLAMAV_IMAGE=(\S+)$/m.exec(read('packaging/versions.env'))?.[1];

describe.each([['clamav'], ['clamav-update']])('compose : service %s durci', (name) => {
  const block = serviceBlock(name);

  it("image épinglée par digest, celle de versions.env, sans port publié ni capacité, système en lecture seule", () => {
    const image = /^ {4}image: (\S+)/m.exec(block)?.[1] ?? '';
    expect(image).toMatch(pinned);
    expect(image).toBe(versionsImage);
    expect(block).not.toMatch(/^ {4}ports:/m);
    expect(block).toMatch(/^ {4}read_only: true$/m);
    expect(block).toMatch(/^ {4}cap_drop: \[ALL\]$/m);
    expect(block).toMatch(/^ {4}security_opt: \["no-new-privileges:true"\]$/m);
    expect(block).toMatch(/^ {4}tmpfs: \[\/tmp\]$/m);
  });

  it("ne passe pas par le script d'init de l'image, qui exige root (chown, install)", () => {
    expect(block).toMatch(/^ {4}entrypoint: \["\/usr\/(s)?bin\/(clamd|freshclam)"\]$/m);
    expect(block).toMatch(/^ {4}user: "100:\d+"$/m);
  });
});

describe('compose : clamd', () => {
  const block = serviceBlock('clamav');

  it('sans accès à Internet : réseau interne scan seul, base en lecture seule, socket partagé', () => {
    expect(block).toMatch(/^ {4}networks: \[scan\]$/m);
    expect(block).toContain('- clamav-db:/var/lib/clamav:ro');
    expect(block).toContain('- clamav-sock:/run/clamav:z');
    expect(block).toContain('./clamav/clamd.conf:/etc/clamav/clamd.conf:ro,z');
  });

  it("socket du groupe 10103, que l'application rejoint par group_add", () => {
    expect(block).toMatch(/^ {4}user: "100:10103"$/m);
    expect(compose).toMatch(/^ {4}group_add: \["10100", "10103"\]$/m);
    expect(compose).toMatch(/^ {4}driver_opts: \{ type: tmpfs, device: tmpfs, o: "uid=100,gid=10103,mode=0750" \}$/m);
  });

  it('démarre après freshclam, qui initialise le volume de la base', () => {
    expect(block).toMatch(/^ {4}depends_on: \[clamav-update\]$/m);
  });
});

describe('compose : freshclam', () => {
  const block = serviceBlock('clamav-update');

  it("seul à écrire la base ; réseau de sortie, sans socket ni accès à l'application", () => {
    expect(block).toMatch(/^ {4}networks: \[egress\]$/m);
    expect(block).toContain('- clamav-db:/var/lib/clamav');
    expect(block).not.toContain('clamav-db:/var/lib/clamav:ro');
    expect(block).not.toContain('clamav-sock');
    expect(block).toContain('./clamav/freshclam.conf:/etc/clamav/freshclam.conf:ro,z');
  });
});

describe('configuration de clamd : socket du groupe seulement, rien à écrire hors du socket', () => {
  const conf = read('deploy/clamav/clamd.conf');

  it('socket en 660, sans fichier de journal ni changement de compte', () => {
    expect(conf).toMatch(/^LocalSocketMode 660$/m);
    expect(conf).not.toMatch(/^LogFile /m);
    expect(conf).not.toMatch(/^User /m);
  });
});

describe('quadlets : clamav et clamav-update', () => {
  const clamd = codeLines(quadlet('clamav.container')).join('\n');
  const update = codeLines(quadlet('clamav-update.container')).join('\n');

  it.each([
    ['clamav', clamd],
    ['clamav-update', update],
  ])('%s : épinglé, durci, sans port publié', (_name, unit) => {
    expect(/^Image=(\S+)$/m.exec(unit)?.[1]).toBe(versionsImage);
    expect(unit).toMatch(/^ReadOnly=true$/m);
    expect(unit).toMatch(/^DropCapability=ALL$/m);
    expect(unit).toMatch(/^NoNewPrivileges=true$/m);
    expect(unit).toMatch(/^Tmpfs=\/tmp$/m);
    expect(unit).not.toMatch(/^PublishPort=/m);
    expect(unit).toMatch(/^Entrypoint=\/usr\/(s)?bin\/(clamd|freshclam)$/m);
  });

  it("clamd tourne sous le compte hôte de l'application (même UserNS) : socket en 660, inaccessible aux autres", () => {
    expect(clamd).toMatch(/^UserNS=keep-id:uid=10001,gid=10101$/m);
    expect(clamd).toContain('Volume=clamav-db.volume:/var/lib/clamav:ro');
    expect(clamd).toMatch(/^Network=lockmaster\.network$/m);
    expect(clamd).toMatch(/^Requires=clamav-update\.service$/m);
    expect(quadlet('clamav-sock.volume')).toMatch(/^Options=mode=0750$/m);
  });

  it("freshclam écrit la base sous le compte clamav de l'image, sans socket, avec la sortie", () => {
    expect(update).toMatch(/^User=100$/m);
    expect(update).toMatch(/^Network=lockmaster-egress\.network$/m);
    expect(update).toContain('Volume=clamav-db.volume:/var/lib/clamav');
    expect(update).not.toContain('clamav-sock');
    expect(update).not.toContain('clamav-db.volume:/var/lib/clamav:ro');
  });
});

describe('quadlet repo : nginx ne reçoit que le groupe du compte lockmaster', () => {
  const repo = codeLines(quadlet('repo.container')).join('\n');

  it("nginx garde un UID de subuid (pas de keep-id) et rejoint le groupe 10101 projeté depuis le groupe hôte", () => {
    expect(repo).not.toMatch(/^UserNS=/m);
    expect(repo).toMatch(/^User=101$/m);
    expect(repo).toMatch(/^GIDMap=10101:0:1$/m);
    expect(repo).toMatch(/^GroupAdd=10101$/m);
    expect(repo).not.toMatch(/^UIDMap=\d+:0:/m);
  });
});
