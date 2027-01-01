import { createHash } from 'node:crypto';
import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { LocalTarget } from '#publish/targets/local.js';
import {
  describePublishTargetContract,
  describePublishTargetDriftContract,
} from '#test/contracts/publish-target.contract.js';

// Cible locale (ADR-0003) : contrat commun, plus les protections propres au système de fichiers : aucun
// lien planté sur la cible ne fait écrire, lire ni supprimer hors de la racine ; droits 0640/0750 ;
// aucun fichier temporaire laissé.

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function newRoot(): string {
  const root = mkdtempSync(join(tmpdir(), 'lockmaster-target-'));
  roots.push(root);
  return root;
}

describePublishTargetContract(() => new LocalTarget({ name: 'local', root: newRoot() }));
describePublishTargetDriftContract(() => {
  const root = newRoot();
  const outside = newRoot();
  writeFileSync(join(outside, 'prive'), '');
  writeFileSync(join(outside, 'prive.htpasswd'), 'tiers');
  return {
    target: new LocalTarget({ name: 'local', root }),
    linkState: () => {
      rmSync(join(root, '.lockmaster-target.json'));
      symlinkSync('/etc/hostname', join(root, '.lockmaster-target.json'));
    },
    linkInPrivate: () => symlinkSync('/etc/hostname', join(root, 'private/fuite')),
    linkPrivateDirectory: (name) => {
      rmSync(join(root, 'private', name), { recursive: true });
      symlinkSync(outside, join(root, 'private', name));
    },
    outsideFiles: () =>
      Object.fromEntries(readdirSync(outside).map((name) => [name, readFileSync(join(outside, name), 'utf8')])),
  };
});

const enc = (text: string) => new TextEncoder().encode(text);
const file = (path: string, content: string) => {
  const data = enc(content);
  return {
    path,
    sha256: createHash('sha256').update(data).digest('hex'),
    size: data.length,
    open: async function* () {
      yield data;
    },
  };
};

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? (error as Error).message;
  }
}

describe('cible locale : système de fichiers', () => {
  it('crée les fichiers en 0640 et les dossiers en 0750, sans fichier temporaire restant', async () => {
    const root = newRoot();
    const target = new LocalTarget({ name: 'local', root });
    await target.prepare();
    await target.putPackage(file('apt/r/pool/main/a/a/a_1_amd64.deb', 'x'));
    await target.putGeneration('apt/r/_gen/stable/000001', new Map([['InRelease', enc('g')]]));
    await target.switchLink('apt/r/dists/stable', '../_gen/stable/000001');
    expect(statSync(join(root, 'public/apt/r/pool/main/a/a/a_1_amd64.deb')).mode & 0o777).toBe(
      0o640 & ~process.umask(),
    );
    expect(statSync(join(root, 'public/apt/r/pool')).mode & 0o777).toBe(0o750 & ~process.umask());
    expect(lstatSync(join(root, 'public/apt/r/dists/stable')).isSymbolicLink()).toBe(true);
    const all = readdirSync(root, { recursive: true }) as string[];
    expect(all.filter((name) => name.includes('.tmp-'))).toEqual([]);
  });

  it("refuse d'écrire ou de supprimer à travers un dossier remplacé par un lien (TARGET_DRIFT)", async () => {
    const root = newRoot();
    const outside = newRoot();
    writeFileSync(join(outside, 'precious'), 'à garder');
    const target = new LocalTarget({ name: 'local', root });
    await target.prepare();
    mkdirSync(join(root, 'public/apt/r'), { recursive: true });
    symlinkSync(outside, join(root, 'public/apt/r/pool'));
    expect(await codeOf(() => target.putPackage(file('apt/r/pool/main/a/a/a_1_amd64.deb', 'x')))).toBe('TARGET_DRIFT');
    expect(await codeOf(() => target.remove(['apt/r/pool/precious']))).toBe('TARGET_DRIFT');
    expect(readdirSync(outside)).toEqual(['precious']);
  });

  it('ne lit pas un fichier hors de public/ à travers un lien planté', async () => {
    const root = newRoot();
    const outside = newRoot();
    writeFileSync(join(outside, 'secret'), 'secret');
    const target = new LocalTarget({ name: 'local', root });
    await target.prepare();
    mkdirSync(join(root, 'public/apt/r/dists'), { recursive: true });
    symlinkSync(outside, join(root, 'public/apt/r/dists/stable'));
    expect(await codeOf(() => target.readPublic('apt/r/dists/stable/secret'))).toBe('TARGET_DRIFT');
  });

  it('refuse de basculer un lien qui est devenu un dossier (dérive)', async () => {
    const root = newRoot();
    const target = new LocalTarget({ name: 'local', root });
    await target.prepare();
    await target.putGeneration('apt/r/_gen/stable/000001', new Map([['InRelease', enc('g')]]));
    mkdirSync(join(root, 'public/apt/r/dists/stable'), { recursive: true });
    expect(await codeOf(() => target.switchLink('apt/r/dists/stable', '../_gen/stable/000001'))).toBe('TARGET_DRIFT');
  });

  it('signale un lien planté dans private/ et refuse un état qui serait un lien', async () => {
    const root = newRoot();
    const target = new LocalTarget({ name: 'local', root });
    await target.prepare();
    symlinkSync('/etc/hostname', join(root, 'private/evil'));
    expect(await codeOf(() => target.readPrivate())).toBe('TARGET_DRIFT');
    symlinkSync('/etc/hostname', join(root, '.lockmaster-target.json'));
    expect(await codeOf(() => target.readState())).toBe('TARGET_DRIFT');
  });

  it('prépare une racine existante et refuse une racine absente', async () => {
    const root = newRoot();
    await new LocalTarget({ name: 'local', root }).prepare();
    expect(statSync(join(root, 'public')).isDirectory()).toBe(true);
    expect(await codeOf(() => new LocalTarget({ name: 'x', root: join(root, 'absent') }).prepare())).toBe('ENOENT');
  });

  it('supprime les marqueurs publics retirés avant toute écriture : un échec laisse le dépôt fermé', async () => {
    const root = newRoot();
    const target = new LocalTarget({ name: 'local', root });
    await target.prepare();
    await target.writePrivate(new Map([['public-repos/x', enc('')]]));
    // Dérive : le fichier htpasswd du dépôt est devenu un dossier, son écriture échouera.
    mkdirSync(join(root, 'private/htpasswd/x.htpasswd'), { recursive: true });
    expect(await codeOf(() => target.writePrivate(new Map([['htpasswd/x.htpasswd', enc('u:$6$h\n')]])))).not.toBe(
      'aucune erreur',
    );
    expect(readdirSync(join(root, 'private/public-repos'))).toEqual([]);
  });

  it('refuse une zone privée remplacée par un lien, sans rien écrire ni supprimer hors de la racine', async () => {
    const root = newRoot();
    const outside = newRoot();
    writeFileSync(join(outside, 'lockmaster.db'), 'base');
    const target = new LocalTarget({ name: 'local', root });
    await target.prepare();
    rmSync(join(root, 'private'), { recursive: true });
    symlinkSync(outside, join(root, 'private'));
    expect(await codeOf(() => target.writePrivate(new Map([['public-repos/x', enc('')]])))).toBe('TARGET_DRIFT');
    expect(await codeOf(() => target.readPrivate())).toBe('TARGET_DRIFT');
    expect(readdirSync(outside)).toEqual(['lockmaster.db']);
  });

  it('refuse une zone publique remplacée par un lien, pour écrire, lire, inventorier ou supprimer', async () => {
    const root = newRoot();
    const outside = newRoot();
    mkdirSync(join(outside, 'apt/r'), { recursive: true });
    writeFileSync(join(outside, 'apt/r/precious'), 'à garder');
    const target = new LocalTarget({ name: 'local', root });
    await target.prepare();
    rmSync(join(root, 'public'), { recursive: true });
    symlinkSync(outside, join(root, 'public'));
    expect(await codeOf(() => target.putPackage(file('apt/r/pool/main/a/a/a_1_amd64.deb', 'x')))).toBe('TARGET_DRIFT');
    expect(await codeOf(() => target.remove(['apt/r/precious']))).toBe('TARGET_DRIFT');
    expect(await codeOf(() => target.inventory('apt/r'))).toBe('TARGET_DRIFT');
    expect(await codeOf(() => target.readPublic('apt/r/precious'))).toBe('TARGET_DRIFT');
    expect(readdirSync(join(outside, 'apt/r'))).toEqual(['precious']);
  });

  it('refuse de basculer vers une génération qui est un lien planté', async () => {
    const root = newRoot();
    const outside = newRoot();
    const target = new LocalTarget({ name: 'local', root });
    await target.prepare();
    mkdirSync(join(root, 'public/apt/r/_gen/stable'), { recursive: true });
    symlinkSync(outside, join(root, 'public/apt/r/_gen/stable/000001'));
    expect(await codeOf(() => target.switchLink('apt/r/dists/stable', '../_gen/stable/000001'))).toBe('TARGET_DRIFT');
  });
});
